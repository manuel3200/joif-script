'use strict';

const os = require('node:os');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const WebSocket = require('ws');
const defaultSecurity = require('./backend-security');

const SCRIPT_VERSION = '2.2.0-auspex';
const UPDATE_BIN = '/usr/local/bin/joif-update';

function createAuspexClient({
  db,
  trafficCollector = null,
  security = defaultSecurity,
  env = process.env,
  system = null,
  readLinuxUsers = null,
  execUpdate = null,
  WebSocketCtor = WebSocket,
  nowFn = () => Date.now(),
  pingIntervalMs = 25000,
  heartbeatIntervalMs = 20000,
  presenceCheckMs = 5000,
  leaseCheckMs = 15000,
  telemetryIntervalMs = Number(env.AUSPEX_TELEMETRY_MS) || 12 * 60 * 1000,
  clockSkewMaxMs = 15000
} = {}) {
  const primaryUrl = String(env.AUSPEX_SYNC_URL || '').trim();
  const standbyUrl = String(env.AUSPEX_STANDBY_URL || '').trim();
  const nodeToken = String(env.AUSPEX_NODE_TOKEN || '').trim();
  const serverId = String(env.AUSPEX_SERVER_ID || os.hostname()).trim();
  const maxOfflineMs = typeof security.getMaxOfflineMs === 'function'
    ? security.getMaxOfflineMs(env)
    : 3600 * 1000;

  const runSys = system || security.run;
  const withMutex = typeof security.linuxMutex === 'function' ? security.linuxMutex : (fn) => fn();
  const listLinuxVpnUsers = readLinuxUsers || (() => security.inspectLinuxUsers('/etc/passwd'));
  const triggerUpdateExec = execUpdate || (() => new Promise((resolve, reject) => {
    execFile(UPDATE_BIN, [], { shell: false, timeout: 120000 }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  }));

  const urls = [primaryUrl, standbyUrl].filter(Boolean);
  let urlIndex = 0;
  let ws = null;
  let stopped = false;
  let lastLeaderEpoch = 0;
  let lastSyncSeq = 0;
  let nodeSequence = 0;
  let lastValidSyncMs = 0;
  let authLeaseExpiresAt = 0;
  let leaseExpired = false;
  let inFlightTelemetry = null;
  let tombstones = new Map(); // user_id / u:<username> -> entity_version
  let lastSessionKey = '';
  let pingTimer = null;
  let hbTimer = null;
  let presenceTimer = null;
  let telemetryTimer = null;
  let leaseTimer = null;
  let reconnectTimer = null;
  let messageQueue = Promise.resolve();
  let awaitingPong = false;
  let timedOutPong = false;
  let updateRunning = false;

  async function loadPersistedMeta() {
    if (!db || typeof db.getConfig !== 'function') return;
    try {
      const ep = Number(await db.getConfig('auspex_leader_epoch', '0'));
      const sq = Number(await db.getConfig('auspex_sync_seq', '0'));
      const ns = Number(await db.getConfig('auspex_node_sequence', '0'));
      const lvs = Number(await db.getConfig('auspex_last_valid_sync_ms', '0'));
      const lExp = (await db.getConfig('auspex_lease_expired', '0')) === '1';
      if (Number.isFinite(ep) && ep > lastLeaderEpoch) lastLeaderEpoch = ep;
      if (Number.isFinite(sq) && sq > lastSyncSeq) lastSyncSeq = sq;
      if (Number.isFinite(ns) && ns > nodeSequence) nodeSequence = ns;
      if (Number.isFinite(lvs) && lvs > 0) {
        lastValidSyncMs = lvs;
        authLeaseExpiresAt = maxOfflineMs > 0 ? lvs + maxOfflineMs : 0;
      }
      leaseExpired = lExp;

      const rawTomb = await db.getConfig('auspex_tombstones', '');
      if (rawTomb) {
        const parsed = JSON.parse(rawTomb);
        if (parsed && typeof parsed === 'object') {
          tombstones = new Map(Object.entries(parsed).map(([k, v]) => [k, Number(v) || 1]));
        }
      }

      const rawPendingTel = await db.getConfig('auspex_pending_telemetry', '');
      if (rawPendingTel) {
        const parsed = JSON.parse(rawPendingTel);
        if (parsed && parsed.event_id && Number.isFinite(Number(parsed.node_sequence))) {
          inFlightTelemetry = parsed;
        }
      }
    } catch (_) {}
  }

  async function persistMeta() {
    if (!db || typeof db.setConfig !== 'function') return;
    try {
      await db.setConfig('auspex_leader_epoch', String(lastLeaderEpoch));
      await db.setConfig('auspex_sync_seq', String(lastSyncSeq));
      await db.setConfig('auspex_node_sequence', String(nodeSequence));
      await db.setConfig('auspex_last_valid_sync_ms', String(lastValidSyncMs));
      await db.setConfig('auspex_auth_lease_expires_at', String(authLeaseExpiresAt));
      await db.setConfig('auspex_lease_expired', leaseExpired ? '1' : '0');
    } catch (_) {}
  }

  async function persistTombstones() {
    if (!db || typeof db.setConfig !== 'function') return;
    try {
      if (tombstones.size > 4000) {
        const entries = [...tombstones.entries()].slice(-2500);
        tombstones = new Map(entries);
      }
      await db.setConfig('auspex_tombstones', JSON.stringify(Object.fromEntries(tombstones)));
    } catch (_) {}
  }

  async function persistPendingTelemetry() {
    if (!db || typeof db.setConfig !== 'function') return;
    try {
      await db.setConfig('auspex_pending_telemetry', inFlightTelemetry ? JSON.stringify(inFlightTelemetry) : '');
    } catch (_) {}
  }

  function recordTombstone(userId, username, version) {
    const ver = Math.max(1, Number(version) || 1);
    if (userId) {
      const prev = tombstones.get(String(userId)) || 0;
      if (ver > prev) tombstones.set(String(userId), ver);
    }
    if (username) {
      const k = `u:${String(username).toLowerCase()}`;
      const prev = tombstones.get(k) || 0;
      if (ver > prev) tombstones.set(k, ver);
    }
  }

  function getPersistedVersion(userId, username, dbRowVersion = 0) {
    let maxVer = Number(dbRowVersion) || 0;
    if (userId && tombstones.has(String(userId))) {
      maxVer = Math.max(maxVer, tombstones.get(String(userId)) || 0);
    }
    if (username) {
      const k = `u:${String(username).toLowerCase()}`;
      if (tombstones.has(k)) {
        maxVer = Math.max(maxVer, tombstones.get(k) || 0);
      }
    }
    return maxVer;
  }

  async function refreshLease(now = nowFn(), { unlockLinuxOnRecovery = true } = {}) {
    const wasExpired = leaseExpired;
    lastValidSyncMs = now;
    authLeaseExpiresAt = maxOfflineMs > 0 ? now + maxOfflineMs : 0;
    if (wasExpired && unlockLinuxOnRecovery && (process.platform === 'linux' || system)) {
      await withMutex(async () => {
        try {
          const { rows } = await db.query("SELECT username FROM users WHERE status = 'active'");
          for (const r of rows) {
            try {
              const uname = security.linuxName(r.username);
              await runSys('sudo', ['-n', 'usermod', '-U', '--', uname]);
            } catch (_) {}
          }
        } catch (_) {}
      });
    }
    leaseExpired = false;
    await persistMeta();
  }

  async function checkOfflineLease(now = nowFn()) {
    if (maxOfflineMs <= 0 || lastValidSyncMs <= 0) return false;
    const isConnected = Boolean(ws && ws.readyState === 1);
    if (isConnected) return false;
    if (authLeaseExpiresAt > 0 && now > authLeaseExpiresAt && !leaseExpired) {
      leaseExpired = true;
      await persistMeta();
      console.warn(`[AUSPEX] Lease offline vencido (>${Math.round(maxOfflineMs / 1000)}s sin Auspex). Bloqueando nuevos logins sin cortar sesiones SSH activas.`);
      // Bloquear nuevos logins en Linux (usermod -L) sin ejecutar pkill sobre sesiones existentes
      if (process.platform === 'linux' || system) {
        try {
          const { rows } = await db.query("SELECT username FROM users WHERE status = 'active'");
          await withMutex(async () => {
            for (const r of rows) {
              try {
                const uname = security.linuxName(r.username);
                await runSys('sudo', ['-n', 'usermod', '-L', '--', uname]);
              } catch (_) {}
            }
          });
        } catch (_) {}
      }
    }
    return leaseExpired;
  }

  function validateEnvelope(msg) {
    if (!msg || typeof msg !== 'object') return { ok: false, reason: 'INVALID_MSG' };
    if (typeof msg.leader_epoch === 'number' && msg.leader_epoch < lastLeaderEpoch) {
      return { ok: false, reason: 'STALE_EPOCH' };
    }
    if (typeof msg.server_time_ms === 'number') {
      const skew = Math.abs(nowFn() - msg.server_time_ms);
      if (skew > clockSkewMaxMs) {
        console.error(`[AUSPEX] Desfase de reloj excede ±${Math.round(clockSkewMaxMs / 1000)}s (${Math.round(skew / 1000)}s). Mensaje rechazado.`);
        return { ok: false, reason: 'CLOCK_SKEW' };
      }
    }
    if (typeof msg.leader_epoch === 'number' && msg.leader_epoch > lastLeaderEpoch) {
      lastLeaderEpoch = msg.leader_epoch;
      lastSyncSeq = 0;
      persistMeta().catch(() => {});
    }
    return { ok: true };
  }

  async function getLiveSessions() {
    if (process.platform !== 'linux' && !system) return [];
    try {
      const psOut = await runSys('ps', ['-eo', 'user:32,pid,etimes,args']);
      return security.sessionPids(psOut).map((s) => ({
        username: s.user,
        pid: s.pid,
        etimes: s.etimes,
        client_ip: ''
      }));
    } catch (_) {
      return [];
    }
  }

  async function computeIntegritySnapshot() {
    return withMutex(async () => {
      const now = nowFn();
      const { rows } = await db.query(
        'SELECT username, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, max_connections, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, COALESCE(entity_version, 1) AS entity_version, status FROM users'
      );
      // Considerar conocidas en SQLite tanto cuentas 'active' como 'quota_exhausted' vigentes
      // para que nodeHash coincida con computeStateHashV2() de Auspex y evitar falsos positivos forenses
      const knownRows = rows.filter((r) => {
        const exp = Number(r.expires_at_ms) > 0 ? Number(r.expires_at_ms) : Date.parse(r.expiration_date);
        return (r.status === 'active' || r.status === 'quota_exhausted') && Number.isFinite(exp) && exp > now;
      });

      const knownByLower = new Map(knownRows.map((r) => [String(r.username).toLowerCase(), r]));
      const linuxUsers = (process.platform === 'linux' || readLinuxUsers) ? listLinuxVpnUsers() : knownRows.map((r) => r.username);
      const linuxSet = new Set(linuxUsers.map((u) => u.toLowerCase()));

      const unknownLinuxUsers = linuxUsers.filter((u) => !knownByLower.has(u.toLowerCase()));
      const materializedActive = knownRows.filter((r) => linuxSet.has(String(r.username).toLowerCase()));

      const stateHashV1 = security.computeStateHash(nodeToken, materializedActive);
      const stateHash = typeof security.computeStateHashV2 === 'function'
        ? security.computeStateHashV2(nodeToken, materializedActive, { syncSeq: lastSyncSeq, leaderEpoch: lastLeaderEpoch })
        : stateHashV1;
      return { stateHash, stateHashV1, unknownLinuxUsers, activeCount: materializedActive.length };
    });
  }

  function sendJson(obj) {
    if (!ws || ws.readyState !== 1) return false;
    try {
      ws.send(JSON.stringify({ ...obj, node_time_ms: nowFn() }));
      return true;
    } catch (_) {
      return false;
    }
  }

  function emitSyncAck(msg, { userId = null, entityVersion = 1, applied = true, error = null } = {}) {
    const payload = {
      type: 'SYNC_ACK',
      event_id: msg?.event_id || null,
      node_id: serverId,
      leader_epoch: lastLeaderEpoch,
      sync_seq: lastSyncSeq,
      user_id: userId,
      entity_version: Number(entityVersion) || 1,
      applied: Boolean(applied)
    };
    if (error) payload.error = String(error);
    return sendJson(payload);
  }

  async function sendHeartbeat(precomputedSessions = null) {
    try {
      const sessions = precomputedSessions || (await getLiveSessions());
      const { stateHash, unknownLinuxUsers } = await computeIntegritySnapshot();
      lastSessionKey = sessions.map((s) => `${s.username}:${s.pid}`).sort().join(',');
      return sendJson({
        type: 'HEARTBEAT',
        node_id: serverId,
        sync_seq: lastSyncSeq,
        state_hash: stateHash,
        unknown_linux_users: unknownLinuxUsers,
        sessions
      });
    } catch (err) {
      console.error('[AUSPEX] Error enviando HEARTBEAT:', err.message);
      return false;
    }
  }

  async function sendTelemetry() {
    try {
      if (trafficCollector && typeof trafficCollector.flushToDb === 'function') {
        await trafficCollector.flushToDb(db);
      }

      const sessions = await getLiveSessions();
      const { stateHash } = await computeIntegritySnapshot();
      const host = typeof security.getHostTelemetry === 'function' ? security.getHostTelemetry() : {};
      const cpuCores = Math.max(1, Number(host.cpu_cores) || 1);
      const load1 = Array.isArray(host.load_avg) ? Number(host.load_avg[0]) || 0 : 0;
      const cpuPct = Math.min(100, Number(((load1 / cpuCores) * 100).toFixed(1)));

      // Si existe un lote de telemetría aún sin TELEMETRY_ACK, reenviar exactamente el mismo evento para deduplicación
      if (!inFlightTelemetry) {
        const rawDeltas = (trafficCollector && typeof trafficCollector.peekTelemetryDeltas === 'function')
          ? trafficCollector.peekTelemetryDeltas()
          : ((trafficCollector && typeof trafficCollector.drainTelemetryDeltas === 'function') ? trafficCollector.drainTelemetryDeltas() : {});

        let userIdByName = new Map();
        try {
          const { rows } = await db.query('SELECT username, user_id FROM users');
          userIdByName = new Map(rows.map((r) => [String(r.username).toLowerCase(), r.user_id || null]));
        } catch (_) {}

        const events = [];
        for (const [uname, deltaBytes] of Object.entries(rawDeltas)) {
          const bytes = Number(deltaBytes) || 0;
          if (bytes <= 0) continue;
          const uid = userIdByName.get(String(uname).toLowerCase()) || null;
          events.push({ user_id: uid, username: uname, bytes_delta: Math.floor(bytes) });
        }

        nodeSequence += 1;
        const eventId = crypto.randomUUID();
        if (events.length > 0) {
          inFlightTelemetry = {
            event_id: eventId,
            node_sequence: nodeSequence,
            events,
            rawDeltas
          };
          await persistPendingTelemetry();
        }
        await persistMeta();

        if (!inFlightTelemetry) {
          return sendJson({
            type: 'TELEMETRY',
            event_id: eventId,
            node_id: serverId,
            node_sequence: nodeSequence,
            events: [],
            online_connections: sessions.length,
            cpu_pct: cpuPct,
            ram_pct: Number(host.ram_percent) || 0,
            script_version: SCRIPT_VERSION,
            sync_seq: lastSyncSeq,
            state_hash: stateHash
          });
        }
      }

      return sendJson({
        type: 'TELEMETRY',
        event_id: inFlightTelemetry.event_id,
        node_id: serverId,
        node_sequence: inFlightTelemetry.node_sequence,
        events: inFlightTelemetry.events,
        online_connections: sessions.length,
        cpu_pct: cpuPct,
        ram_pct: Number(host.ram_percent) || 0,
        script_version: SCRIPT_VERSION,
        sync_seq: lastSyncSeq,
        state_hash: stateHash
      });
    } catch (err) {
      console.error('[AUSPEX] Error enviando TELEMETRY:', err.message);
      return false;
    }
  }

  async function handleTelemetryAck(msg) {
    if (msg.node_id && msg.node_id !== serverId) return { ok: false, reason: 'WRONG_NODE' };
    if (!inFlightTelemetry) return { ok: true, handled: 'TELEMETRY_ACK_NOOP' };
    const eventMismatch = Boolean(msg.event_id && inFlightTelemetry.event_id && msg.event_id !== inFlightTelemetry.event_id);
    const seqMismatch = msg.node_sequence !== undefined && msg.node_sequence !== null &&
      inFlightTelemetry.node_sequence !== undefined && inFlightTelemetry.node_sequence !== null &&
      Number(msg.node_sequence) !== Number(inFlightTelemetry.node_sequence);
    const missingBoth = !msg.event_id && (msg.node_sequence === undefined || msg.node_sequence === null);
    if (eventMismatch || seqMismatch || missingBoth) {
      return { ok: false, reason: 'MISMATCHED_TELEMETRY_ACK' };
    }

    const appliedOk = msg.applied === true ||
      (typeof msg.applied === 'number' && Number.isFinite(msg.applied) && msg.applied >= 0) ||
      msg.deduplicated === true ||
      msg.applied === undefined;
    if (appliedOk) {
      if (trafficCollector && typeof trafficCollector.ackTelemetryDeltas === 'function') {
        trafficCollector.ackTelemetryDeltas(inFlightTelemetry.rawDeltas);
      }
      inFlightTelemetry = null;
      await persistPendingTelemetry();
      return { ok: true, handled: 'TELEMETRY_ACK' };
    }
    return { ok: false, reason: 'TELEMETRY_NOT_APPLIED' };
  }

  function sanitizeIncomingUser(rawUser) {
    const uname = security.linuxName(rawUser.username);
    const passHash = String(rawUser.pass_sha512 || rawUser.password || '');
    const isHashed = security.isSha512Crypt(passHash);
    if (!passHash || /[\r\n\0:]/.test(passHash)) {
      throw Error(`Credencial inválida para ${uname}`);
    }
    const expMs = Number(rawUser.expires_at_ms ?? rawUser.expires_at) || 0;
    const maxConn = Math.min(100, Math.max(1, Number(rawUser.max_connections) || 1));
    const quotaBytes = Math.max(0, Number(rawUser.quota_bytes ?? rawUser.data_limit_bytes) || 0);
    const status = String(rawUser.status || 'active').toLowerCase();
    const hwid = rawUser.hwid ? String(rawUser.hwid).trim() : null;
    const userId = rawUser.user_id ? String(rawUser.user_id).trim() : null;
    const entityVersion = Math.max(1, Number(rawUser.entity_version) || 1);
    const tier = String(rawUser.tier || 'VIP').trim().toUpperCase() || 'VIP';
    return { username: uname, userId, entityVersion, tier, passHash, isHashed, expMs, maxConn, quotaBytes, status, hwid };
  }

  async function ensureLinuxUserExists(uname, existingSet) {
    const grpArgs = typeof security.tunnelGroupArgs === 'function' ? security.tunnelGroupArgs() : [];
    if (existingSet && existingSet.has(uname.toLowerCase())) {
      if (grpArgs.length === 2) {
        try { await runSys('sudo', ['-n', 'usermod', '-g', grpArgs[1], '--', uname]); } catch (_) {}
      }
      return;
    }
    try {
      await runSys('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', ...grpArgs, '--badname', '--', uname]);
    } catch (_) {
      try {
        await runSys('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', ...grpArgs, '--', uname]);
      } catch (err2) {
        try {
          await runSys('getent', ['passwd', uname]);
          if (grpArgs.length === 2) {
            try { await runSys('sudo', ['-n', 'usermod', '-g', grpArgs[1], '--', uname]); } catch (_) {}
          }
        } catch (_) {
          throw err2;
        }
      }
    }
    if (existingSet) existingSet.add(uname.toLowerCase());
  }

  async function removeLinuxUser(uname) {
    try { await runSys('sudo', ['-n', 'pkill', '-KILL', '-u', uname]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
    try {
      await runSys('sudo', ['-n', 'userdel', '-f', '--', uname]);
    } catch (e) {
      if (e.exitCode === 6) return;
      if (e.exitCode === 8) {
        await new Promise((r) => setTimeout(r, 80));
        try { await runSys('sudo', ['-n', 'pkill', '-KILL', '-u', uname]); } catch (_) {}
        try { await runSys('sudo', ['-n', 'userdel', '-f', '--', uname]); } catch (e2) { if (e2.exitCode !== 6) throw e2; }
        return;
      }
      throw e;
    }
  }

  async function applySyncSnapshot(msg) {
    const now = nowFn();
    if (!Array.isArray(msg.users)) {
      return { ok: false, reason: 'INVALID_SNAPSHOT_USERS' };
    }
    const rawList = msg.users;
    const validActive = [];
    for (const raw of rawList) {
      try {
        const u = sanitizeIncomingUser(raw);
        if (u.status === 'active' && u.expMs > now) validActive.push(u);
      } catch (e) {
        console.error('[AUSPEX] Usuario inválido omitido en SYNC_SNAPSHOT:', e.message);
      }
    }

    const activeLowerSet = new Set(validActive.map((u) => u.username.toLowerCase()));

    await withMutex(async () => {
      // Leer estado actual de SQLite primero para preservar quota_exhausted sin desbloquear en bucle
      const existingDb = await db.query(
        'SELECT id, username, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, COALESCE(entity_version, 1) AS entity_version, status FROM users'
      );
      const existingByLower = new Map(existingDb.rows.map((r) => [String(r.username).toLowerCase(), r]));
      const keepQuotaExhaustedSet = new Set();
      for (const u of validActive) {
        const lower = u.username.toLowerCase();
        const prev = existingByLower.get(lower);
        if (!prev) continue;
        const prevStatus = String(prev.status || '').toLowerCase();
        const prevUsed = Number(prev.bytes_used) || 0;
        const prevLimit = Number(prev.data_limit_bytes) || 0;
        if (
          prevStatus === 'quota_exhausted' &&
          u.quotaBytes > 0 &&
          prevUsed >= u.quotaBytes &&
          (prevLimit === 0 || u.quotaBytes <= prevLimit)
        ) {
          keepQuotaExhaustedSet.add(lower);
        }
      }

      if (process.platform === 'linux' || system) {
        const existingLinux = listLinuxVpnUsers();
        const existingSet = new Set(existingLinux.map((u) => u.toLowerCase()));

        // 1. Eliminar usuarios locales que no están en el snapshot (sobrescribe cambios manuales)
        for (const localUser of existingLinux) {
          if (!activeLowerSet.has(localUser.toLowerCase())) {
            try {
              await removeLinuxUser(localUser);
              existingSet.delete(localUser.toLowerCase());
            } catch (delErr) {
              const detail = delErr.stderrDetail || delErr.message || delErr;
              console.error(`[AUSPEX] No se pudo eliminar usuario residual ${localUser} (exit=${delErr.exitCode ?? '?'}):`, detail);
            }
          }
        }

        // 2. Crear faltantes y preparar lote único de contraseñas
        const hashedLines = [];
        const plainLines = [];
        for (const u of validActive) {
          await ensureLinuxUserExists(u.username, existingSet);
          if (u.isHashed) hashedLines.push(`${u.username}:${u.passHash}`);
          else plainLines.push(`${u.username}:${u.passHash}`);
        }

        if (hashedLines.length > 0) {
          await runSys('sudo', ['-n', 'chpasswd', '-e'], hashedLines.join('\n') + '\n');
        }
        if (plainLines.length > 0) {
          await runSys('sudo', ['-n', 'chpasswd'], plainLines.join('\n') + '\n');
        }

        // 3. Fijar chage -E de respaldo (+2d para cortas) y desbloquear (excepto cuentas localmente en quota_exhausted)
        for (const u of validActive) {
          if (keepQuotaExhaustedSet.has(u.username.toLowerCase())) {
            await runSys('sudo', ['-n', 'chage', '-E', '0', '--', u.username]);
            try { await runSys('sudo', ['-n', 'usermod', '-L', '--', u.username]); } catch (_) {}
          } else {
            const chageDate = security.computeChageDate(u.expMs, now);
            await runSys('sudo', ['-n', 'chage', '-E', chageDate, '--', u.username]);
            try { await runSys('sudo', ['-n', 'usermod', '-U', '--', u.username]); } catch (_) {}
          }
        }
      }

      // 4. Sincronizar SQLite conservando bytes_used y quota_exhausted de cuentas vigentes
      for (const row of existingDb.rows) {
        if (!activeLowerSet.has(String(row.username).toLowerCase())) {
          await db.query('DELETE FROM users WHERE id = ?', [row.id]);
        }
      }

      for (const u of validActive) {
        const expIso = new Date(u.expMs).toISOString();
        const lower = u.username.toLowerCase();
        const prev = existingByLower.get(lower);
        const nextStatus = keepQuotaExhaustedSet.has(lower) ? 'quota_exhausted' : 'active';
        if (prev) {
          const shouldClearLock = u.entityVersion > (Number(prev.entity_version) || 0);
          await db.query(
            `UPDATE users SET password = ?, hwid = ?, expiration_date = ?, expires_at_ms = ?, max_connections = ?, data_limit_bytes = ?, user_id = ?, entity_version = ?, tier = ?, status = ?${shouldClearLock ? ', multilogin_locked_until_ms = 0' : ''} WHERE id = ?`,
            [u.passHash, u.hwid, expIso, u.expMs, u.maxConn, u.quotaBytes, u.userId, u.entityVersion, u.tier, nextStatus, prev.id]
          );
          if (shouldClearLock && typeof security.clearMultiloginLock === 'function') {
            security.clearMultiloginLock(u.username);
          }
        } else {
          await db.query(
            'INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, user_id, entity_version, tier, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [u.username, u.passHash, u.hwid, u.username, expIso, u.expMs, u.maxConn, u.quotaBytes, u.userId, u.entityVersion, u.tier, nextStatus]
          );
        }
        recordTombstone(u.userId, u.username, u.entityVersion);
      }

      if (typeof msg.sync_seq === 'number' && Number.isFinite(msg.sync_seq) && msg.sync_seq >= 0) {
        lastSyncSeq = msg.sync_seq;
      }
      await persistTombstones();
      await refreshLease(now, { unlockLinuxOnRecovery: false });
    });

    await sendHeartbeat();
  }

  async function applySyncDelta(msg) {
    const now = nowFn();
    const action = String(msg.action || 'UPSERT').toUpperCase();
    const rawUser = msg.user || {};
    const incomingVer = Math.max(1, Number(rawUser.entity_version) || 1);
    const incomingUserId = rawUser.user_id ? String(rawUser.user_id).trim() : null;

    let earlyReject = null;
    let ackUserId = incomingUserId;

    try {
      const uname = security.linuxName(rawUser.username);
      await withMutex(async () => {
        // Paso 1: Validar sync_seq >= lastSyncSeq dentro del flujo serializado (anti-reorden / anti-resurrección)
        if (typeof msg.sync_seq === 'number' && msg.sync_seq < lastSyncSeq) {
          earlyReject = { ok: false, reason: 'STALE_SYNC_SEQ' };
          return;
        }

        const found = await db.query(
          'SELECT id, user_id, COALESCE(entity_version, 1) AS entity_version, username, status, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes FROM users WHERE username = ? COLLATE NOCASE LIMIT 1',
          [uname]
        );
        const localRow = found.rowCount > 0 ? found.rows[0] : null;
        const localDbVer = localRow ? (Number(localRow.entity_version) || 1) : 0;
        const localUserId = localRow ? localRow.user_id : incomingUserId;
        ackUserId = incomingUserId || localUserId;
        const localVer = getPersistedVersion(localUserId || incomingUserId, uname, localDbVer);

        const shouldRemove = action === 'DELETE' ||
          String(rawUser.status || '').toUpperCase() === 'DELETED' ||
          String(rawUser.status || '').toLowerCase() !== 'active' ||
          (Number(rawUser.expires_at_ms ?? rawUser.expires_at) || 0) <= now;

        // Paso 2: Validar entity_version >= versión local en nodo para UPSERT (anti-resurrección de baneados/transferidos)
        if (!shouldRemove && incomingVer < localVer) {
          earlyReject = { ok: false, reason: 'STALE_ENTITY_VERSION' };
          return;
        }

        if (shouldRemove) {
          // Paso 4a: Retirar cuenta Linux
          if (process.platform === 'linux' || system) {
            await removeLinuxUser(uname);
          }
          // Paso 3a: Actualizar SQLite y guardar tombstone de versión
          await db.query('DELETE FROM users WHERE username = ? COLLATE NOCASE', [uname]);
          recordTombstone(localUserId || incomingUserId, uname, Math.max(localVer, incomingVer));
          if (typeof security.clearMultiloginLock === 'function') security.clearMultiloginLock(uname);
        } else {
          const u = sanitizeIncomingUser(rawUser);
          const keepQuotaExhausted = Boolean(
            localRow &&
            localRow.status === 'quota_exhausted' &&
            u.quotaBytes > 0 &&
            Number(localRow.bytes_used || 0) >= u.quotaBytes
          );
          const effectiveStatus = keepQuotaExhausted ? 'quota_exhausted' : 'active';
          // Paso 4b: Materializar cuenta Linux bajo Mutex
          if (process.platform === 'linux' || system) {
            await ensureLinuxUserExists(u.username, null);
            const chArgs = u.isHashed ? ['-n', 'chpasswd', '-e'] : ['-n', 'chpasswd'];
            await runSys('sudo', chArgs, `${u.username}:${u.passHash}\n`);
            if (keepQuotaExhausted) {
              await runSys('sudo', ['-n', 'chage', '-E', '0', '--', u.username]);
              try { await runSys('sudo', ['-n', 'usermod', '-L', '--', u.username]); } catch (_) {}
            } else {
              await runSys('sudo', ['-n', 'chage', '-E', security.computeChageDate(u.expMs, now), '--', u.username]);
              try { await runSys('sudo', ['-n', 'usermod', '-U', '--', u.username]); } catch (_) {}
            }
          }
          // Paso 3b: Upsert atómico en SQLite evitando SQLITE_CONSTRAINT: UNIQUE y usuarios fantasma
          const expIso = new Date(u.expMs).toISOString();
          const shouldClearLock = !localRow || u.entityVersion > localDbVer ||
            (rawUser.binding_version !== undefined && Number(rawUser.binding_version) > localDbVer);
          if (localRow && localRow.username && localRow.username !== u.username) {
            await db.query(
              `UPDATE users SET password = ?, hwid = ?, expiration_date = ?, expires_at_ms = ?, max_connections = ?, data_limit_bytes = ?, user_id = ?, entity_version = ?, tier = ?, status = ?${shouldClearLock ? ', multilogin_locked_until_ms = 0' : ''} WHERE id = ?`,
              [u.passHash, u.hwid, expIso, u.expMs, u.maxConn, u.quotaBytes, u.userId, u.entityVersion, u.tier, effectiveStatus, localRow.id]
            );
          } else {
            await db.query(
              `INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, user_id, entity_version, tier, status, multilogin_locked_until_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
               ON CONFLICT(username) DO UPDATE SET
                 password = excluded.password,
                 hwid = excluded.hwid,
                 expiration_date = excluded.expiration_date,
                 expires_at_ms = excluded.expires_at_ms,
                 max_connections = excluded.max_connections,
                 data_limit_bytes = excluded.data_limit_bytes,
                 user_id = excluded.user_id,
                 entity_version = excluded.entity_version,
                 tier = excluded.tier,
                 status = excluded.status,
                 multilogin_locked_until_ms = CASE
                   WHEN excluded.entity_version > COALESCE(users.entity_version, 0) THEN 0
                   ELSE COALESCE(users.multilogin_locked_until_ms, 0)
                 END`,
              [u.username, u.passHash, u.hwid, u.username, expIso, u.expMs, u.maxConn, u.quotaBytes, u.userId, u.entityVersion, u.tier, effectiveStatus]
            );
          }
          recordTombstone(u.userId, u.username, u.entityVersion);
          if (shouldClearLock && typeof security.clearMultiloginLock === 'function') {
            security.clearMultiloginLock(u.username);
          }
        }

        // Mantener lastSyncSeq dentro del flujo serializado
        if (typeof msg.sync_seq === 'number' && msg.sync_seq >= lastSyncSeq) {
          lastSyncSeq = msg.sync_seq;
        }
      });
    } catch (err) {
      if (msg.event_id) {
        emitSyncAck(msg, { userId: ackUserId, entityVersion: incomingVer, applied: false, error: err.message || 'APPLY_FAILED' });
      }
      throw err;
    }

    if (earlyReject) {
      if (msg.event_id) {
        emitSyncAck(msg, { userId: ackUserId, entityVersion: incomingVer, applied: false, error: earlyReject.reason });
      }
      return earlyReject;
    }

    // Paso 5: Persistir resultado (sync_seq, tombstones, lease) en disco ANTES de confirmar SYNC_ACK
    await persistTombstones();
    await refreshLease(now);

    emitSyncAck(msg, {
      userId: ackUserId,
      entityVersion: incomingVer,
      applied: true
    });
    await sendHeartbeat();
    return { ok: true, handled: 'SYNC_DELTA' };
  }

  async function applyKickUser(msg) {
    const uname = security.linuxName(msg.username);
    const reason = String(msg.reason || 'MULTILOGIN').toUpperCase();
    const targetPid = Number(msg.pid) || 0;
    const keepOldest = Boolean(msg.keep_oldest);
    const maxConn = Math.max(0, Number(msg.max_connections) || 0);
    const ver = Number(msg.entity_version) || 0;
    if (ver > 0) {
      recordTombstone(msg.user_id || null, uname, ver);
      await persistTombstones();
    }

    if (reason === 'MULTILOGIN_PINGPONG_LOCK' || Number(msg.lock_duration_ms) > 0) {
      const durationMs = Number(msg.lock_duration_ms) > 0 ? Number(msg.lock_duration_ms) : 5 * 60 * 1000;
      const nowMs = nowFn();
      if (typeof security.setMultiloginLock === 'function') {
        security.setMultiloginLock(uname, durationMs, nowMs);
      }
      if (db && typeof db.query === 'function') {
        try {
          await db.query(
            'UPDATE users SET multilogin_locked_until_ms = ? WHERE username = ? COLLATE NOCASE',
            [nowMs + durationMs, uname]
          );
        } catch (_) {}
      }
    }

    if (process.platform === 'linux' || system) {
      const live = await getLiveSessions();
      const userSessions = live.filter((s) => s.username.toLowerCase() === uname.toLowerCase());

      if (targetPid > 0) {
        const ownsPid = userSessions.some((s) => s.pid === targetPid);
        if (ownsPid) {
          try { await runSys('sudo', ['-n', 'kill', '-9', String(targetPid)]); } catch (_) {}
        }
      } else if (reason === 'BANNED' || reason === 'REVOKED' || !keepOldest || maxConn === 0) {
        try { await runSys('sudo', ['-n', 'pkill', '-KILL', '-u', uname]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
      } else {
        const sortedOldestFirst = [...userSessions].sort((a, b) => b.etimes - a.etimes);
        for (const victim of sortedOldestFirst.slice(maxConn)) {
          try { await runSys('sudo', ['-n', 'kill', '-9', String(victim.pid)]); } catch (_) {}
        }
      }
    }
  }

  async function processMessage(raw) {
    let msg;
    try {
      msg = JSON.parse(String(raw));
    } catch (_) {
      return { ok: false, reason: 'INVALID_JSON' };
    }

    const check = validateEnvelope(msg);
    if (!check.ok) return check;

    switch (msg.type) {
      case 'SYNC_SNAPSHOT': {
        const snapRes = await applySyncSnapshot(msg);
        if (snapRes && snapRes.ok === false) return snapRes;
        return { ok: true, handled: 'SYNC_SNAPSHOT' };
      }
      case 'SYNC_DELTA':
        return applySyncDelta(msg);
      case 'TELEMETRY_ACK':
        return handleTelemetryAck(msg);
      case 'KICK_USER':
        await applyKickUser(msg);
        return { ok: true, handled: 'KICK_USER' };
      case 'TRIGGER_UPDATE': {
        // Estrictamente /usr/local/bin/joif-update sin aceptar argumentos ni URLs externas
        if (!updateRunning) {
          updateRunning = true;
          try {
            Promise.resolve(triggerUpdateExec())
              .catch((err) => {
                console.error('[AUSPEX] Error ejecutando actualización:', err && err.message ? err.message : err);
              })
              .finally(() => {
                updateRunning = false;
              });
          } catch (err) {
            updateRunning = false;
            console.error('[AUSPEX] Error iniciando actualización:', err && err.message ? err.message : err);
          }
        }
        return { ok: true, handled: 'TRIGGER_UPDATE' };
      }
      default:
        return { ok: true, handled: 'IGNORED' };
    }
  }

  function handleMessage(raw) {
    const exec = () => processMessage(raw);
    const next = messageQueue.then(exec, exec);
    messageQueue = next.then(() => {}, () => {});
    return next;
  }

  function clearTimers() {
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (hbTimer) { clearInterval(hbTimer); hbTimer = null; }
    if (presenceTimer) { clearInterval(presenceTimer); presenceTimer = null; }
    if (telemetryTimer) { clearInterval(telemetryTimer); telemetryTimer = null; }
  }

  function scheduleReconnect(switchEndpoint = false) {
    if (stopped) return;
    if (switchEndpoint && urls.length > 1) {
      urlIndex = (urlIndex + 1) % urls.length;
    }
    const jitterMs = 1000 + Math.floor(Math.random() * 6000);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, jitterMs);
    if (typeof reconnectTimer.unref === 'function') reconnectTimer.unref();
  }

  function connect() {
    if (stopped || urls.length === 0) return;
    const targetUrl = urls[urlIndex];
    let socket;
    try {
      socket = new WebSocketCtor(targetUrl, {
        headers: {
          'x-auspex-server-id': serverId,
          'x-auspex-node-token': nodeToken
        },
        handshakeTimeout: 10000
      });
      ws = socket;
    } catch (err) {
      console.error('[AUSPEX] Error iniciando WebSocket:', err.message);
      scheduleReconnect(true);
      return;
    }

    let connMessageQueue = Promise.resolve();

    socket.on('open', () => {
      if (ws !== socket) return;
      console.log(`[AUSPEX] Conectado a ${targetUrl} como ${serverId}`);
      clearTimers();
      awaitingPong = false;
      timedOutPong = false;

      pingTimer = setInterval(() => {
        if (ws !== socket || socket.readyState !== 1) return;
        if (awaitingPong) {
          console.warn(`[AUSPEX] Timeout de pong en ${targetUrl}; terminando conexión zombi para failover.`);
          awaitingPong = false;
          timedOutPong = true;
          clearTimers();
          if (typeof socket.terminate === 'function') {
            try { socket.terminate(); } catch (_) {}
          } else {
            try { socket.close(); } catch (_) {}
          }
          return;
        }
        if (typeof socket.ping === 'function') {
          awaitingPong = true;
          try { socket.ping(); } catch (_) { awaitingPong = false; }
        }
      }, pingIntervalMs);
      if (typeof pingTimer.unref === 'function') pingTimer.unref();

      hbTimer = setInterval(() => {
        sendHeartbeat().catch(() => {});
      }, heartbeatIntervalMs);
      if (typeof hbTimer.unref === 'function') hbTimer.unref();

      let presenceBusy = false;
      presenceTimer = setInterval(async () => {
        if (presenceBusy || ws !== socket || socket.readyState !== 1) return;
        presenceBusy = true;
        try {
          const sessions = await getLiveSessions();
          const key = sessions.map((s) => `${s.username}:${s.pid}`).sort().join(',');
          if (key !== lastSessionKey) {
            await sendHeartbeat(sessions);
          }
        } catch (_) {
        } finally {
          presenceBusy = false;
        }
      }, presenceCheckMs);
      if (typeof presenceTimer.unref === 'function') presenceTimer.unref();

      telemetryTimer = setInterval(() => {
        sendTelemetry().catch(() => {});
      }, telemetryIntervalMs);
      if (typeof telemetryTimer.unref === 'function') telemetryTimer.unref();
    });

    socket.on('pong', () => {
      if (ws !== socket) return;
      awaitingPong = false;
      // Si el lease offline ya estaba vencido, no limpiar auspex_lease_expired hasta recibir SYNC_SNAPSHOT/SYNC_DELTA
      if (!leaseExpired) {
        refreshLease().catch(() => {});
      }
    });

    socket.on('message', (data) => {
      if (ws !== socket) return;
      awaitingPong = false;
      connMessageQueue = connMessageQueue
        .then(() => handleMessage(data))
        .catch((err) => {
          console.error('[AUSPEX] Error procesando comando:', err.message);
        });
    });

    socket.on('close', (code) => {
      if (ws !== socket) return;
      clearTimers();
      awaitingPong = false;
      ws = null;
      const shouldFailover = code === 4003 || code === 1006 || code === 1011 || timedOutPong;
      timedOutPong = false;
      scheduleReconnect(shouldFailover);
    });

    socket.on('error', (err) => {
      console.error('[AUSPEX] Error WSS:', err.message);
    });
  }

  async function start() {
    if (!primaryUrl || !nodeToken) return;
    stopped = false;
    await loadPersistedMeta();
    if (!leaseTimer && maxOfflineMs > 0) {
      leaseTimer = setInterval(() => {
        checkOfflineLease().catch(() => {});
      }, leaseCheckMs);
      if (typeof leaseTimer.unref === 'function') leaseTimer.unref();
    }
    connect();
  }

  function stop() {
    stopped = true;
    clearTimers();
    if (leaseTimer) { clearInterval(leaseTimer); leaseTimer = null; }
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
  }

  return {
    start,
    stop,
    handleMessage,
    sendHeartbeat,
    sendTelemetry,
    checkOfflineLease,
    computeIntegritySnapshot,
    isLeaseExpired: () => leaseExpired,
    getState: () => ({
      lastLeaderEpoch,
      lastSyncSeq,
      nodeSequence,
      lastValidSyncMs,
      authLeaseExpiresAt,
      leaseExpired,
      inFlightTelemetry,
      serverId
    })
  };
}

module.exports = { createAuspexClient, SCRIPT_VERSION, UPDATE_BIN };
