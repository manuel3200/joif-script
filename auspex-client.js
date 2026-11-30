'use strict';

const os = require('node:os');
const { execFile } = require('node:child_process');
const WebSocket = require('ws');
const defaultSecurity = require('./backend-security');

const SCRIPT_VERSION = '2.1.0-auspex';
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
  telemetryIntervalMs = Number(env.AUSPEX_TELEMETRY_MS) || 12 * 60 * 1000,
  clockSkewMaxMs = 15000
} = {}) {
  const primaryUrl = String(env.AUSPEX_SYNC_URL || '').trim();
  const standbyUrl = String(env.AUSPEX_STANDBY_URL || '').trim();
  const nodeToken = String(env.AUSPEX_NODE_TOKEN || '').trim();
  const serverId = String(env.AUSPEX_SERVER_ID || os.hostname()).trim();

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
  let lastSessionKey = '';
  let pingTimer = null;
  let hbTimer = null;
  let presenceTimer = null;
  let telemetryTimer = null;
  let reconnectTimer = null;

  async function loadPersistedMeta() {
    if (!db || typeof db.getConfig !== 'function') return;
    try {
      const ep = Number(await db.getConfig('auspex_leader_epoch', '0'));
      const sq = Number(await db.getConfig('auspex_sync_seq', '0'));
      if (Number.isFinite(ep) && ep > lastLeaderEpoch) lastLeaderEpoch = ep;
      if (Number.isFinite(sq) && sq > lastSyncSeq) lastSyncSeq = sq;
    } catch (_) {}
  }

  async function persistMeta() {
    if (!db || typeof db.setConfig !== 'function') return;
    try {
      await db.setConfig('auspex_leader_epoch', String(lastLeaderEpoch));
      await db.setConfig('auspex_sync_seq', String(lastSyncSeq));
    } catch (_) {}
  }

  function validateEnvelope(msg) {
    if (!msg || typeof msg !== 'object') return { ok: false, reason: 'INVALID_MSG' };
    if (typeof msg.leader_epoch === 'number') {
      if (msg.leader_epoch < lastLeaderEpoch) {
        return { ok: false, reason: 'STALE_EPOCH' };
      }
      if (msg.leader_epoch > lastLeaderEpoch) {
        lastLeaderEpoch = msg.leader_epoch;
        persistMeta().catch(() => {});
      }
    }
    if (typeof msg.server_time_ms === 'number') {
      const skew = Math.abs(nowFn() - msg.server_time_ms);
      if (skew > clockSkewMaxMs) {
        console.error(`[AUSPEX] Desfase de reloj excede ±${Math.round(clockSkewMaxMs / 1000)}s (${Math.round(skew / 1000)}s). Mensaje rechazado.`);
        return { ok: false, reason: 'CLOCK_SKEW' };
      }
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
    const now = nowFn();
    const { rows } = await db.query(
      'SELECT username, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, max_connections, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, status FROM users'
    );
    const activeRows = rows.filter((r) => {
      const exp = Number(r.expires_at_ms) > 0 ? Number(r.expires_at_ms) : Date.parse(r.expiration_date);
      return r.status === 'active' && Number.isFinite(exp) && exp > now;
    });

    const activeByLower = new Map(activeRows.map((r) => [String(r.username).toLowerCase(), r]));
    const linuxUsers = (process.platform === 'linux' || readLinuxUsers) ? listLinuxVpnUsers() : activeRows.map((r) => r.username);
    const linuxSet = new Set(linuxUsers.map((u) => u.toLowerCase()));

    const unknownLinuxUsers = linuxUsers.filter((u) => !activeByLower.has(u.toLowerCase()));
    const materializedActive = activeRows.filter((r) => linuxSet.has(String(r.username).toLowerCase()));

    const stateHash = security.computeStateHash(nodeToken, materializedActive);
    return { stateHash, unknownLinuxUsers, activeCount: materializedActive.length };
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

  async function sendHeartbeat(precomputedSessions = null) {
    try {
      const sessions = precomputedSessions || (await getLiveSessions());
      const { stateHash, unknownLinuxUsers } = await computeIntegritySnapshot();
      lastSessionKey = sessions.map((s) => `${s.username}:${s.pid}`).sort().join(',');
      return sendJson({
        type: 'HEARTBEAT',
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
      const bytesDelta = (trafficCollector && typeof trafficCollector.drainTelemetryDeltas === 'function')
        ? trafficCollector.drainTelemetryDeltas()
        : {};
      const sessions = await getLiveSessions();
      const { stateHash } = await computeIntegritySnapshot();
      const host = typeof security.getHostTelemetry === 'function' ? security.getHostTelemetry() : {};
      const cpuCores = Math.max(1, Number(host.cpu_cores) || 1);
      const load1 = Array.isArray(host.load_avg) ? Number(host.load_avg[0]) || 0 : 0;
      const cpuPct = Math.min(100, Number(((load1 / cpuCores) * 100).toFixed(1)));

      return sendJson({
        type: 'TELEMETRY',
        bytes_delta: bytesDelta,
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
    return { username: uname, passHash, isHashed, expMs, maxConn, quotaBytes, status, hwid };
  }

  async function ensureLinuxUserExists(uname, existingSet) {
    if (existingSet && existingSet.has(uname.toLowerCase())) return;
    try {
      await runSys('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', '--badname', '--', uname]);
    } catch (_) {
      try {
        await runSys('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', '--', uname]);
      } catch (err2) {
        // Si ya existe en /etc/passwd, continuar sin fallar
        try {
          await runSys('getent', ['passwd', uname]);
        } catch (_) {
          throw err2;
        }
      }
    }
    if (existingSet) existingSet.add(uname.toLowerCase());
  }

  async function removeLinuxUser(uname) {
    try { await runSys('sudo', ['-n', 'pkill', '-KILL', '-u', uname]); } catch (e) { if (e.exitCode !== 1) throw e; }
    try {
      await runSys('sudo', ['-n', 'userdel', '-f', '--', uname]);
    } catch (e) {
      if (e.exitCode === 6) return;
      // Exit code 8: proceso aún cerrando tras pkill; esperar brevemente y reintentar 1 vez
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
    const rawList = Array.isArray(msg.users) ? msg.users : [];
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

        // 3. Fijar chage -E de respaldo (+2d para cortas) y desbloquear si estaba bloqueado
        for (const u of validActive) {
          const chageDate = security.computeChageDate(u.expMs, now);
          await runSys('sudo', ['-n', 'chage', '-E', chageDate, '--', u.username]);
          try { await runSys('sudo', ['-n', 'usermod', '-U', '--', u.username]); } catch (_) {}
        }
      }

      // 4. Sincronizar SQLite conservando bytes_used de cuentas vigentes
      const existingDb = await db.query('SELECT id, username, COALESCE(bytes_used, 0) AS bytes_used FROM users');
      const existingByLower = new Map(existingDb.rows.map((r) => [String(r.username).toLowerCase(), r]));

      for (const row of existingDb.rows) {
        if (!activeLowerSet.has(String(row.username).toLowerCase())) {
          await db.query('DELETE FROM users WHERE id = ?', [row.id]);
        }
      }

      for (const u of validActive) {
        const expIso = new Date(u.expMs).toISOString();
        const prev = existingByLower.get(u.username.toLowerCase());
        if (prev) {
          await db.query(
            'UPDATE users SET password = ?, hwid = ?, expiration_date = ?, expires_at_ms = ?, max_connections = ?, data_limit_bytes = ?, status = ? WHERE id = ?',
            [u.passHash, u.hwid, expIso, u.expMs, u.maxConn, u.quotaBytes, 'active', prev.id]
          );
        } else {
          await db.query(
            'INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [u.username, u.passHash, u.hwid, u.username, expIso, u.expMs, u.maxConn, u.quotaBytes, 'active']
          );
        }
      }
    });

    if (typeof msg.sync_seq === 'number' && msg.sync_seq >= lastSyncSeq) {
      lastSyncSeq = msg.sync_seq;
      await persistMeta();
    }
    await sendHeartbeat();
  }

  async function applySyncDelta(msg) {
    const now = nowFn();
    const action = String(msg.action || 'UPSERT').toUpperCase();
    const rawUser = msg.user || {};
    const uname = security.linuxName(rawUser.username);

    await withMutex(async () => {
      const shouldRemove = action === 'DELETE' ||
        String(rawUser.status || '').toUpperCase() === 'DELETED' ||
        String(rawUser.status || '').toLowerCase() !== 'active' ||
        (Number(rawUser.expires_at_ms ?? rawUser.expires_at) || 0) <= now;

      if (shouldRemove) {
        if (process.platform === 'linux' || system) {
          await removeLinuxUser(uname);
        }
        await db.query('DELETE FROM users WHERE username = ? COLLATE NOCASE', [uname]);
        if (typeof security.clearMultiloginLock === 'function') security.clearMultiloginLock(uname);
      } else {
        const u = sanitizeIncomingUser(rawUser);
        if (process.platform === 'linux' || system) {
          await ensureLinuxUserExists(u.username, null);
          const chArgs = u.isHashed ? ['-n', 'chpasswd', '-e'] : ['-n', 'chpasswd'];
          await runSys('sudo', chArgs, `${u.username}:${u.passHash}\n`);
          await runSys('sudo', ['-n', 'chage', '-E', security.computeChageDate(u.expMs, now), '--', u.username]);
          try { await runSys('sudo', ['-n', 'usermod', '-U', '--', u.username]); } catch (_) {}
        }
        const expIso = new Date(u.expMs).toISOString();
        const found = await db.query('SELECT id FROM users WHERE username = ? COLLATE NOCASE LIMIT 1', [u.username]);
        if (found.rowCount > 0) {
          await db.query(
            'UPDATE users SET password = ?, hwid = ?, expiration_date = ?, expires_at_ms = ?, max_connections = ?, data_limit_bytes = ?, status = ? WHERE id = ?',
            [u.passHash, u.hwid, expIso, u.expMs, u.maxConn, u.quotaBytes, 'active', found.rows[0].id]
          );
        } else {
          await db.query(
            'INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [u.username, u.passHash, u.hwid, u.username, expIso, u.expMs, u.maxConn, u.quotaBytes, 'active']
          );
        }
        if (typeof security.clearMultiloginLock === 'function') security.clearMultiloginLock(u.username);
      }
    });

    if (typeof msg.sync_seq === 'number' && msg.sync_seq >= lastSyncSeq) {
      lastSyncSeq = msg.sync_seq;
      await persistMeta();
    }
    await sendHeartbeat();
  }

  async function applyKickUser(msg) {
    const uname = security.linuxName(msg.username);
    const reason = String(msg.reason || 'MULTILOGIN').toUpperCase();
    const targetPid = Number(msg.pid) || 0;
    const keepOldest = Boolean(msg.keep_oldest);
    const maxConn = Math.max(0, Number(msg.max_connections) || 0);

    if (reason.startsWith('MULTILOGIN') && typeof security.setMultiloginLock === 'function') {
      security.setMultiloginLock(uname, 5 * 60 * 1000, nowFn());
    }

    if (process.platform === 'linux' || system) {
      const live = await getLiveSessions();
      const userSessions = live.filter((s) => s.username.toLowerCase() === uname.toLowerCase());

      if (targetPid > 0) {
        const ownsPid = userSessions.some((s) => s.pid === targetPid);
        if (ownsPid) {
          try { await runSys('sudo', ['-n', 'kill', '-9', String(targetPid)]); } catch (_) {}
        }
      } else if (reason === 'BANNED' || !keepOldest || maxConn === 0) {
        try { await runSys('sudo', ['-n', 'pkill', '-KILL', '-u', uname]); } catch (e) { if (e.exitCode !== 1) throw e; }
      } else {
        const sortedOldestFirst = [...userSessions].sort((a, b) => b.etimes - a.etimes);
        for (const victim of sortedOldestFirst.slice(maxConn)) {
          try { await runSys('sudo', ['-n', 'kill', '-9', String(victim.pid)]); } catch (_) {}
        }
      }
    }
  }

  async function handleMessage(raw) {
    let msg;
    try {
      msg = JSON.parse(String(raw));
    } catch (_) {
      return { ok: false, reason: 'INVALID_JSON' };
    }

    const check = validateEnvelope(msg);
    if (!check.ok) return check;

    switch (msg.type) {
      case 'SYNC_SNAPSHOT':
        await applySyncSnapshot(msg);
        return { ok: true, handled: 'SYNC_SNAPSHOT' };
      case 'SYNC_DELTA':
        await applySyncDelta(msg);
        return { ok: true, handled: 'SYNC_DELTA' };
      case 'KICK_USER':
        await applyKickUser(msg);
        return { ok: true, handled: 'KICK_USER' };
      case 'TRIGGER_UPDATE':
        // Estrictamente /usr/local/bin/joif-update sin aceptar argumentos ni URLs externas
        await triggerUpdateExec();
        return { ok: true, handled: 'TRIGGER_UPDATE' };
      default:
        return { ok: true, handled: 'IGNORED' };
    }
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
    try {
      ws = new WebSocketCtor(targetUrl, {
        headers: {
          'x-auspex-server-id': serverId,
          'x-auspex-node-token': nodeToken
        },
        handshakeTimeout: 10000
      });
    } catch (err) {
      console.error('[AUSPEX] Error iniciando WebSocket:', err.message);
      scheduleReconnect(true);
      return;
    }

    ws.on('open', () => {
      console.log(`[AUSPEX] Conectado a ${targetUrl} como ${serverId}`);
      clearTimers();

      pingTimer = setInterval(() => {
        if (ws && ws.readyState === 1 && typeof ws.ping === 'function') {
          try { ws.ping(); } catch (_) {}
        }
      }, pingIntervalMs);
      if (typeof pingTimer.unref === 'function') pingTimer.unref();

      hbTimer = setInterval(() => {
        sendHeartbeat().catch(() => {});
      }, heartbeatIntervalMs);
      if (typeof hbTimer.unref === 'function') hbTimer.unref();

      presenceTimer = setInterval(async () => {
        try {
          const sessions = await getLiveSessions();
          const key = sessions.map((s) => `${s.username}:${s.pid}`).sort().join(',');
          if (key !== lastSessionKey) {
            await sendHeartbeat(sessions);
          }
        } catch (_) {}
      }, presenceCheckMs);
      if (typeof presenceTimer.unref === 'function') presenceTimer.unref();

      telemetryTimer = setInterval(() => {
        sendTelemetry().catch(() => {});
      }, telemetryIntervalMs);
      if (typeof telemetryTimer.unref === 'function') telemetryTimer.unref();
    });

    ws.on('message', (data) => {
      handleMessage(data).catch((err) => {
        console.error('[AUSPEX] Error procesando comando:', err.message);
      });
    });

    ws.on('close', (code) => {
      clearTimers();
      ws = null;
      const shouldFailover = code === 4003 || code === 1006 || code === 1011;
      scheduleReconnect(shouldFailover);
    });

    ws.on('error', (err) => {
      console.error('[AUSPEX] Error WSS:', err.message);
    });
  }

  async function start() {
    if (!primaryUrl || !nodeToken) return;
    stopped = false;
    await loadPersistedMeta();
    connect();
  }

  function stop() {
    stopped = true;
    clearTimers();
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
    computeIntegritySnapshot,
    getState: () => ({ lastLeaderEpoch, lastSyncSeq, serverId })
  };
}

module.exports = { createAuspexClient, SCRIPT_VERSION, UPDATE_BIN };
