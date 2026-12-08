'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const reserved = new Set([
  'root', 'daemon', 'bin', 'sys', 'nobody', 'sshd', 'www-data',
  'postgres', 'mysql', 'ubuntu', 'opc', 'debian', 'admin', 'systemd-network'
]);
const BASE_OS_USERS = new Set(['ubuntu', 'opc', 'debian', 'admin', 'nobody', 'systemd-network']);

function getOperatingMode(env = process.env) {
  const url = String(env.AUSPEX_SYNC_URL || '').trim();
  const token = String(env.AUSPEX_NODE_TOKEN || '').trim();
  return (url && token) ? 'MANAGED' : 'STANDALONE';
}

function getMaxOfflineMs(env = process.env) {
  const raw = env.AUSPEX_MAX_OFFLINE_SEC;
  if (raw !== undefined && raw !== null && String(raw).trim() !== '') {
    const sec = Number(raw);
    if (Number.isFinite(sec) && sec >= 0) return Math.floor(sec * 1000);
  }
  const tier = String(env.AUSPEX_NODE_TIER || 'VIP').trim().toUpperCase();
  if (tier === 'FREE') return 900 * 1000;
  if (tier === 'ALL') return 1800 * 1000;
  return 3600 * 1000;
}

function tunnelGroupArgs(groupFilePath = '/etc/group') {
  if (process.platform !== 'linux') return [];
  try {
    const content = fs.readFileSync(groupFilePath, 'utf8');
    if (/^joif_tunnels:/m.test(content)) return ['-g', 'joif_tunnels'];
  } catch (_) {}
  return [];
}

function deriveSeatUsername(seatId) {
  const clean = String(seatId || '').trim();
  if (!clean || clean.length > 256) throw Error('Seat ID inválido.');
  if (/^v_[0-9a-f]{24}$/.test(clean)) return clean;
  const digest = crypto.createHash('sha256').update(`joif_seat_v1:${clean}`).digest('hex').slice(0, 24);
  return `v_${digest}`;
}

function deriveHwidUsername(hwid) {
  const clean = String(hwid || '').trim();
  if (!clean || clean.length > 256) throw Error('HWID inválido.');
  if (/^h_[0-9a-f]{24}$/.test(clean)) return clean;
  const digest = crypto.createHash('sha256').update(`joif_hwid_v1:${clean}`).digest('hex').slice(0, 24);
  return `h_${digest}`;
}

function isSha512Crypt(value) {
  return typeof value === 'string' && /^\$6\$(rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$/.test(value);
}

function computeChageDate(expiresAtMs, now = Date.now()) {
  const ts = Number(expiresAtMs);
  if (!Number.isFinite(ts) || ts <= now) return '1970-01-02';
  // Para cuentas de horas/minutos (<= 48h), fijar chage -E a +2 días UTC como respaldo;
  // el corte exacto al segundo lo ejecuta el reconciliador con expires_at_ms.
  const minFloor = now + 2 * 86400000;
  const effective = (ts - now <= 48 * 3600 * 1000) ? Math.max(ts, minFloor) : ts;
  return new Date(Math.ceil(effective / 86400000) * 86400000).toISOString().slice(0, 10);
}

function createLinuxMutex() {
  let chain = Promise.resolve();
  return function withLock(fn) {
    const next = chain.then(() => fn(), () => fn());
    chain = next.then(() => {}, () => {});
    return next;
  };
}
const linuxMutex = createLinuxMutex();

function safeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function proxyIpSecret(dir, env = process.env) {
  const base = sessionSecret(dir, env);
  return crypto.createHmac('sha256', base).update('joif-proxy-client-ip-v1').digest('hex');
}

function signProxyClientIp(secret, ip, tsMs = Date.now()) {
  const cleanIp = String(ip || '').replace(/^::ffff:/i, '').trim() || 'unknown';
  const ts = String(Math.floor(Number(tsMs) || Date.now()));
  const sig = crypto.createHmac('sha256', String(secret)).update(`${cleanIp}|${ts}`).digest('hex');
  return { ip: cleanIp, ts, sig };
}

function verifyProxyClientIp(secret, ip, ts, sig, now = Date.now(), maxSkewMs = 30000) {
  const tsNum = Number(ts);
  if (!ip || !Number.isFinite(tsNum) || Math.abs(now - tsNum) > maxSkewMs) return null;
  const cleanIp = String(ip).replace(/^::ffff:/i, '').trim();
  if (!cleanIp || /[\r\n\s]/.test(cleanIp)) return null;
  const expected = crypto.createHmac('sha256', String(secret)).update(`${cleanIp}|${Math.floor(tsNum)}`).digest('hex');
  if (!safeEqualStr(String(sig || ''), expected)) return null;
  return cleanIp;
}

function verifyHmacRequest(secret, timestampSec, rawBody, signature, maxSkewSec = 300, nowMs = Date.now()) {
  const ts = Number(timestampSec);
  const nowSec = Math.floor(nowMs / 1000);
  if (!secret || !Number.isFinite(ts) || Math.abs(nowSec - ts) > maxSkewSec) return false;
  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${rawBody}`).digest('hex');
  return safeEqualStr(String(signature || ''), expected);
}

// Fórmula exacta compatible 1:1 con auspex-sync/src/crypto-utils.js (v1 y v2)
function computeStateHash(secret, activeUsers) {
  const canonical = (Array.isArray(activeUsers) ? activeUsers : [])
    .map((u) => {
      const exp = Number(u.expires_at_ms ?? u.expires_at ?? (u.expiration_date ? Date.parse(u.expiration_date) : 0)) || 0;
      const maxC = Number(u.max_connections) || 1;
      const quota = Number(u.quota_bytes ?? u.data_limit_bytes) || 0;
      return `${u.username}|${exp}|${maxC}|${quota}`;
    })
    .sort()
    .join('\n');
  return 'sha256:' + crypto.createHmac('sha256', String(secret)).update(canonical).digest('hex');
}

function computeStateHashV2(secret, activeUsers, { syncSeq = 0, leaderEpoch = 0 } = {}) {
  const header = `v2|${Number(leaderEpoch) || 0}|${Number(syncSeq) || 0}`;
  const rows = (Array.isArray(activeUsers) ? activeUsers : [])
    .map((u) => {
      const exp = Number(u.expires_at_ms ?? u.expires_at ?? (u.expiration_date ? Date.parse(u.expiration_date) : 0)) || 0;
      const maxC = Number(u.max_connections) || 1;
      const quota = Number(u.quota_bytes ?? u.data_limit_bytes) || 0;
      const bindingVer = Number(u.entity_version ?? u?.meta?.binding_version) || 1;
      return `${u.username}|${exp}|${maxC}|${quota}|${bindingVer}`;
    })
    .sort()
    .join('\n');
  const canonical = rows ? `${header}\n${rows}` : header;
  return 'sha256v2:' + crypto.createHmac('sha256', String(secret)).update(canonical).digest('hex');
}

function parseEtcPasswdVpnUsers(passwdContent) {
  const found = [];
  if (typeof passwdContent !== 'string') return found;
  for (const line of passwdContent.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(':');
    if (parts.length < 7) continue;
    const uname = parts[0];
    const uid = Number(parts[2]);
    if (!Number.isInteger(uid) || uid < 1000 || uid >= 65534) continue;
    if (reserved.has(uname.toLowerCase()) || BASE_OS_USERS.has(uname.toLowerCase())) continue;
    found.push(uname);
  }
  return found.sort();
}

function inspectLinuxUsers(passwdPath = '/etc/passwd') {
  try {
    return parseEtcPasswdVpnUsers(fs.readFileSync(passwdPath, 'utf8'));
  } catch (_) {
    return [];
  }
}

const multiloginLocks = new Map();
function setMultiloginLock(username, ttlMs = 5 * 60 * 1000, now = Date.now()) {
  if (!username) return;
  multiloginLocks.set(String(username).toLowerCase(), now + ttlMs);
}
function isMultiloginLocked(username, now = Date.now()) {
  if (!username) return false;
  const key = String(username).toLowerCase();
  const until = multiloginLocks.get(key);
  if (!until) return false;
  if (until <= now) {
    multiloginLocks.delete(key);
    return false;
  }
  return true;
}
function clearMultiloginLock(username) {
  if (username) multiloginLocks.delete(String(username).toLowerCase());
}

function isUserMultiloginLocked(user, now = Date.now()) {
  if (!user) return false;
  const dbLockUntil = Number(user.multilogin_locked_until_ms) > 0 ? Number(user.multilogin_locked_until_ms) : 0;
  return isMultiloginLocked(user.username, now) || dbLockUntil > now;
}

function selectBestMatchingUser(rows, target, derived = null, now = Date.now()) {
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const targetLower = String(target || '').trim().toLowerCase();
  const derivedLower = derived ? String(derived).trim().toLowerCase() : '';

  const evaluated = rows.map((user) => {
    const rawExpires = Number(user.expires_at_ms) > 0
      ? Number(user.expires_at_ms)
      : (user.expiration_date ? Date.parse(user.expiration_date) : NaN);
    const hasFiniteExpiry = Number.isFinite(rawExpires);
    const expiresAtMs = hasFiniteExpiry ? rawExpires : 0;
    const limitBytes = Number(user.data_limit_bytes) > 0 ? Number(user.data_limit_bytes) : 0;
    const usedBytes = Number(user.bytes_used) > 0 ? Number(user.bytes_used) : 0;
    const isLocked = isUserMultiloginLocked(user, now);
    const quotaExceeded = user.status === 'quota_exhausted' || (limitBytes > 0 && usedBytes >= limitBytes);
    const isExpired = !hasFiniteExpiry || expiresAtMs <= now;
    const activeValid = user.status === 'active' && !isExpired && !quotaExceeded && !isLocked;
    const unameLower = String(user.username || '').toLowerCase();
    return {
      user,
      expiresAtMs,
      hasFiniteExpiry,
      limitBytes,
      usedBytes,
      isLocked,
      quotaExceeded,
      isExpired,
      activeValid,
      isExactTargetUsername: Boolean(targetLower) && unameLower === targetLower,
      isExactDerivedUsername: Boolean(derivedLower) && unameLower === derivedLower,
      isVipSeat: /^v_/i.test(unameLower),
      isUnlimited: limitBytes === 0
    };
  });

  // 1. Priorizar coincidencia exacta de username con el identificador consultado si está activa
  const exactActive = evaluated.find((e) => e.isExactTargetUsername && e.activeValid);
  if (exactActive) return exactActive;

  // 2. Entre todas las filas coincidentes (hwid / derived), elegir la activa de mayor vigencia
  //    (expires_at_ms descendente, prefiriendo asientos VIP v_* y cuentas sin límite de cuota)
  const validRows = evaluated.filter((e) => e.activeValid);
  if (validRows.length > 0) {
    validRows.sort((a, b) => {
      if (b.expiresAtMs !== a.expiresAtMs) return b.expiresAtMs - a.expiresAtMs;
      if (a.isVipSeat !== b.isVipSeat) return b.isVipSeat ? 1 : -1;
      if (a.isUnlimited !== b.isUnlimited) return b.isUnlimited ? 1 : -1;
      if (a.isExactDerivedUsername !== b.isExactDerivedUsername) return b.isExactDerivedUsername ? 1 : -1;
      return 0;
    });
    return validRows[0];
  }

  // 3. Ninguna fila activa y válida: elegir la más representativa para reportar estado en /check o rechazar en proxy
  const exactAny = evaluated.find((e) => e.isExactTargetUsername);
  if (exactAny) return exactAny;
  const lockedAny = evaluated.find((e) => e.isLocked);
  if (lockedAny) return lockedAny;
  const quotaAny = evaluated.find((e) => e.quotaExceeded && !e.isExpired);
  if (quotaAny) return quotaAny;
  const derivedAny = evaluated.find((e) => e.isExactDerivedUsername);
  if (derivedAny) return derivedAny;
  evaluated.sort((a, b) => b.expiresAtMs - a.expiresAtMs);
  return evaluated[0];
}

function internalError(res, tag, err) {
  const code = 'ERR-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  console.error(`[${tag}] ${code}:`, err && err.message ? err.message : err);
  return res.status(500).json({ error: 'Error interno del servidor.', code });
}

function linuxName(name) {
  if (typeof name !== 'string' || !/^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/.test(name) || reserved.has(name.toLowerCase())) throw Error('Nombre de cuenta Linux inválido.');
  return name;
}
function validateAccount(body) {
  let hwid = null;
  if (body.hwid && typeof body.hwid === 'string') {
    const trimmed = body.hwid.trim();
    if (trimmed.length > 0 && trimmed.length <= 128 && /^[A-Za-z0-9_-]+$/.test(trimmed)) {
      hwid = trimmed;
    }
  }

  const alias = typeof body.alias === 'string' && body.alias.trim() 
    ? body.alias.trim() 
    : (typeof body.client_name === 'string' && body.client_name.trim() ? body.client_name.trim() : (typeof body.username === 'string' ? body.username.trim() : null));

  const username = hwid ? (hwid.length > 32 ? deriveHwidUsername(hwid) : linuxName(hwid)) : linuxName(body.username);
  const nativeName = username;
  const password = body.pass_sha512 ? body.pass_sha512 : (hwid ? hwid : body.password);

  if (typeof password !== 'string' || !password || password.length > 256 || /[\r\n\0:]/.test(password)) throw Error('Contraseña inválida.');
  let timestamp;
  if (body.expires_at_ms !== undefined && body.expires_at_ms !== null && Number.isFinite(Number(body.expires_at_ms))) {
    timestamp = Number(body.expires_at_ms);
    if (timestamp <= Date.now()) throw Error('El vencimiento debe ser una fecha futura válida.');
  } else {
    if (typeof body.expiration_date !== 'string' || !/^\d{4}-\d{2}-\d{2}(T.*)?$/.test(body.expiration_date)) throw Error('Fecha inválida.');
    const date = body.expiration_date.slice(0, 10);
    timestamp = Date.parse(body.expiration_date.length === 10 ? date + 'T00:00:00Z' : body.expiration_date);
    if (!Number.isFinite(timestamp) || new Date(Date.parse(date + 'T00:00:00Z')).toISOString().slice(0, 10) !== date || timestamp <= Date.now()) throw Error('El vencimiento debe ser una fecha futura válida.');
  }
  const connections = body.max_connections === undefined ? 1 : Number(body.max_connections);
  if (!Number.isInteger(connections) || connections < 1 || connections > 100) throw Error('El límite de conexiones debe estar entre 1 y 100.');

  return {
    username,
    nativeName,
    password,
    isHashed: isSha512Crypt(password),
    date: computeChageDate(timestamp),
    expiresAt: new Date(timestamp).toISOString(),
    expiresAtMs: timestamp,
    connections,
    hwid,
    alias: alias || username
  };
}
function hashPassword(value) {
  const salt = crypto.randomBytes(16).toString('hex');
  return 'scrypt$' + salt + '$' + crypto.scryptSync(value, salt, 64).toString('hex');
}
function verifyPassword(value, saved) {
  if (typeof value !== 'string' || value.length > 256 || typeof saved !== 'string') return false;
  if (!saved.startsWith('scrypt$')) {
    const hash = s => crypto.createHash('sha256').update(s).digest(); return crypto.timingSafeEqual(hash(value), hash(saved));
  }
  const [, salt, digest] = saved.split('$');
  if (!salt || !digest || !/^[a-f0-9]{128}$/.test(digest)) return false;
  return crypto.timingSafeEqual(crypto.scryptSync(value, salt, 64), Buffer.from(digest, 'hex'));
}
function sessionSecret(dir, env = process.env) {
  if (env.SESSION_SECRET) { if (env.SESSION_SECRET.length < 32 || env.SESSION_SECRET === 'default_secret_key') throw Error('SESSION_SECRET debe tener al menos 32 caracteres.'); return env.SESSION_SECRET; }
  const file = path.join(dir, '.session-secret');
  if (!fs.existsSync(file)) {
    try {
      fs.writeFileSync(file, crypto.randomBytes(48).toString('base64url'), { mode: 0o600, flag: 'wx' });
    } catch (err) {
      if (!err || err.code !== 'EEXIST') throw err;
    }
  }
  return fs.readFileSync(file, 'utf8').trim();
}
function run(file, args, input = '') {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { shell: false, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '', error = ''; const timeout = setTimeout(() => child.kill(), 15000);
    child.stdout.on('data', d => { output += d; }); child.stderr.on('data', d => { error += d; });
    child.on('error', e => { clearTimeout(timeout); reject(e); });
    child.on('close', code => { clearTimeout(timeout); if (code === 0) resolve(output); else { const err = Error('No se pudo completar la operación del sistema.'); err.exitCode = code; err.stderrDetail = String(error || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 200); reject(err); } });
    child.stdin.on('error', () => {}); child.stdin.end(input);
  });
}
function sessions(output, username) {
  linuxName(username); let count = 0, elapsed = 0;
  for (const line of output.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Formato 1: ps -eo user:32,etimes,args (detecta sshd, sshd-session con o sin @notty, y dropbear)
    const ownerMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\s+(\d+)\s+(.+)$/);
    if (ownerMatch) {
      const owner = ownerMatch[1], secs = Number(ownerMatch[2]), args = ownerMatch[3];
      if (owner === username && /\b(sshd(?:-session)?|dropbear)\b/i.test(args) && !/\[(priv|net|accepted)\]|listener/i.test(args)) {
        count++; elapsed = Math.max(elapsed, secs);
      }
      continue;
    }
    // Formato 2 (legacy): ps -eo etimes,args
    const legacyMatch = trimmed.match(/^(\d+)\s+sshd(?:-session)?:\s+([^\s@]+)(?:@|$)/);
    if (legacyMatch && legacyMatch[2] === username) { count++; elapsed = Math.max(elapsed, Number(legacyMatch[1])); }
  }
  const h = Math.floor(elapsed / 3600), m = Math.floor(elapsed % 3600 / 60), s = elapsed % 60;
  return { count, time: `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}` };
}
function formatTrafficBytes(bytes) {
  const safe = Number.isFinite(Number(bytes)) && Number(bytes) > 0 ? Number(bytes) : 0;
  const gb = 1024 * 1024 * 1024;
  const mb = 1024 * 1024;
  if (safe >= gb) return `${(safe / gb).toFixed(2)} GB`;
  return `${(safe / mb).toFixed(2)} MB`;
}
function parseProcIoBytes(ioContent) {
  if (typeof ioContent !== 'string' || !ioContent) return 0;
  const rMatch = ioContent.match(/^rchar:\s*(\d+)/m);
  const wMatch = ioContent.match(/^wchar:\s*(\d+)/m);
  const rchar = rMatch ? Number(rMatch[1]) : 0;
  const wchar = wMatch ? Number(wMatch[1]) : 0;
  if (!Number.isFinite(rchar) || !Number.isFinite(wchar)) return 0;
  // sshd-session / dropbear lee del socket entrante y escribe al saliente (2x); dividir por 2 da el tráfico real RX+TX
  return Math.floor((rchar + wchar) / 2);
}
function sessionPids(psOutput) {
  const list = [];
  if (typeof psOutput !== 'string' || !psOutput) return list;
  for (const line of psOutput.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = trimmed.match(/^([A-Za-z0-9_.-]+)\s+(\d+)\s+(\d+)\s+(.+)$/);
    if (!match) continue;
    const owner = match[1], pid = Number(match[2]), etimes = Number(match[3]), args = match[4];
    if (owner === 'root' || owner === 'USER' || reserved.has(owner.toLowerCase())) continue;
    if (/\b(sshd(?:-session)?|dropbear)\b/i.test(args) && !/\[(priv|net|accepted)\]|listener/i.test(args)) {
      list.push({ user: owner, pid, etimes });
    }
  }
  return list;
}
function createTrafficCollector(options = {}) {
  const lastByPid = new Map();
  const telemetryDeltas = new Map();
  const listFn = options.listSessions || (async () => sessionPids(await run('ps', ['-eo', 'user:32,pid,etimes,args'])));
  const readIoFn = options.readProcIo || (pid => {
    try { return fs.readFileSync(`/proc/${pid}/io`, 'utf8'); } catch (_) { return ''; }
  });
  let inFlightSample = null;
  let inFlightFlush = null;
  let lastFlushAt = 0;

  async function runSampleDeltas() {
    const active = await listFn();
    const seenPids = new Set();
    const deltas = new Map();
    for (const item of active) {
      seenPids.add(item.pid);
      let ioRaw = '';
      try {
        ioRaw = readIoFn(item.pid);
      } catch (_) {
        ioRaw = '';
      }
      // Si readProcIo falla o devuelve vacío, conservar lastByPid previo para no duplicar tráfico histórico
      if (typeof ioRaw !== 'string' || !ioRaw.trim()) {
        continue;
      }
      const current = parseProcIoBytes(ioRaw);
      const hasPrev = lastByPid.has(item.pid);
      const prev = hasPrev ? lastByPid.get(item.pid) : 0;
      if (current > prev) {
        const diff = current - prev;
        deltas.set(item.user, (deltas.get(item.user) || 0) + diff);
        telemetryDeltas.set(item.user, (telemetryDeltas.get(item.user) || 0) + diff);
      }
      if (!hasPrev || current >= prev) {
        lastByPid.set(item.pid, current);
      }
    }
    for (const pid of lastByPid.keys()) {
      if (!seenPids.has(pid)) lastByPid.delete(pid);
    }
    return deltas;
  }

  function sampleDeltas() {
    if (inFlightSample) return inFlightSample;
    inFlightSample = runSampleDeltas().finally(() => {
      inFlightSample = null;
    });
    return inFlightSample;
  }

  async function flushToDb(database, opts = {}) {
    if (!database || typeof database.query !== 'function') return 0;
    const minIntervalMs = Number(opts && opts.minIntervalMs) || 0;
    if (minIntervalMs > 0 && lastFlushAt > 0 && (Date.now() - lastFlushAt) < minIntervalMs) {
      return 0;
    }
    if (inFlightFlush) return inFlightFlush;
    inFlightFlush = (async () => {
      const deltas = await sampleDeltas();
      let updated = 0;
      for (const [uname, deltaBytes] of deltas.entries()) {
        if (deltaBytes > 0) {
          await database.query('UPDATE users SET bytes_used = COALESCE(bytes_used, 0) + ? WHERE username = ? COLLATE NOCASE', [deltaBytes, uname]);
          updated++;
        }
      }
      lastFlushAt = Date.now();
      return updated;
    })().finally(() => {
      inFlightFlush = null;
    });
    return inFlightFlush;
  }
  function peekTelemetryDeltas() {
    const out = {};
    for (const [uname, bytes] of telemetryDeltas.entries()) {
      if (bytes > 0) out[uname] = bytes;
    }
    return out;
  }
  function ackTelemetryDeltas(ackedMap) {
    if (!ackedMap || typeof ackedMap !== 'object') return;
    for (const [uname, acked] of Object.entries(ackedMap)) {
      const ackBytes = Number(acked) || 0;
      if (ackBytes <= 0) continue;
      const cur = telemetryDeltas.get(uname) || 0;
      const remaining = cur - ackBytes;
      if (remaining > 0) telemetryDeltas.set(uname, remaining);
      else telemetryDeltas.delete(uname);
    }
  }
  function drainTelemetryDeltas() {
    const out = peekTelemetryDeltas();
    telemetryDeltas.clear();
    return out;
  }
  return { sampleDeltas, flushToDb, peekTelemetryDeltas, ackTelemetryDeltas, drainTelemetryDeltas };
}
function allSessions(psOutput) {
  const map = new Map();
  for (const item of sessionPids(psOutput)) {
    const key = item.user.toLowerCase();
    const cur = map.get(key) || { count: 0, elapsed: 0 };
    cur.count += 1;
    cur.elapsed = Math.max(cur.elapsed, item.etimes);
    map.set(key, cur);
  }
  const result = new Map();
  for (const [key, val] of map.entries()) {
    const h = Math.floor(val.elapsed / 3600), m = Math.floor(val.elapsed % 3600 / 60), s = val.elapsed % 60;
    result.set(key, { count: val.count, time: `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}` });
  }
  return result;
}
function createRateLimiter({ windowMs = 60000, max = 60, maxEntries = 10000 } = {}) {
  const cap = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : 10000;
  const sweepIntervalMs = Math.max(5000, Number(windowMs) > 0 ? Number(windowMs) : 60000);
  const buckets = new Map();
  let lastSweepAt = null;

  function pruneExpired(now) {
    for (const [k, entry] of buckets.entries()) {
      if (entry.resetAt <= now) buckets.delete(k);
    }
    lastSweepAt = now;
  }

  function check(key, now = Date.now()) {
    const id = String(key || 'unknown');
    if (lastSweepAt === null) lastSweepAt = now;

    let entry = buckets.get(id);
    if (entry && entry.resetAt > now) {
      // LRU ligero: mover la entrada activa al final del Map
      buckets.delete(id);
      buckets.set(id, entry);
      if ((now - lastSweepAt) >= sweepIntervalMs) {
        pruneExpired(now);
      }
    } else {
      if (entry) buckets.delete(id);
      if (buckets.size >= cap || (now - lastSweepAt) >= sweepIntervalMs) {
        pruneExpired(now);
      }
      while (buckets.size >= cap) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey === undefined) break;
        buckets.delete(oldestKey);
      }
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(id, entry);
    }

    entry.count += 1;
    const allowed = entry.count <= max;
    return {
      allowed,
      remaining: Math.max(0, max - entry.count),
      retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
    };
  }

  Object.defineProperty(check, 'size', { get: () => buckets.size });
  return check;
}
function validateUserPatch(body, existingUser, now = Date.now()) {
  const patch = {};
  if (body.max_connections !== undefined) {
    const conn = Number(body.max_connections);
    if (!Number.isInteger(conn) || conn < 1 || conn > 100) throw Error('El límite de conexiones debe estar entre 1 y 100.');
    patch.max_connections = conn;
  }
  if (body.alias !== undefined && body.alias !== null) {
    const alias = String(body.alias).trim();
    if (!alias || alias.length > 64 || /[\r\n\0]/.test(alias)) throw Error('Alias inválido.');
    patch.alias = alias;
  }
  if (body.password !== undefined && body.password !== null && body.password !== '') {
    const pass = String(body.password);
    if (pass.length > 256 || /[\r\n\0:]/.test(pass)) throw Error('Contraseña inválida.');
    patch.password = pass;
  }
  if (body.hwid !== undefined && body.hwid !== null && body.hwid !== '') {
    const trimmed = String(body.hwid).trim();
    if (!trimmed || trimmed.length > 128 || !/^[A-Za-z0-9_-]+$/.test(trimmed)) throw Error('HWID inválido.');
    patch.hwid = trimmed;
    patch.nativeUsername = trimmed.length > 32 ? deriveHwidUsername(trimmed) : linuxName(trimmed);
  }
  if (body.add_days !== undefined || body.set_days !== undefined || body.expiration_date !== undefined) {
    let targetMs;
    if (body.add_days !== undefined) {
      const delta = Number(body.add_days);
      if (!Number.isInteger(delta) || delta < -3650 || delta > 3650 || delta === 0) throw Error('Cantidad de días inválida.');
      const baseMs = Number.isFinite(Date.parse(existingUser.expiration_date)) ? Math.max(Date.parse(existingUser.expiration_date), now) : now;
      targetMs = baseMs + delta * 86400000;
    } else if (body.set_days !== undefined) {
      const days = Number(body.set_days);
      if (!Number.isInteger(days) || days < 1 || days > 3650) throw Error('Los días deben estar entre 1 y 3650.');
      targetMs = now + days * 86400000;
    } else {
      const raw = String(body.expiration_date || '');
      if (!/^\d{4}-\d{2}-\d{2}(T.*)?$/.test(raw)) throw Error('Fecha inválida.');
      const datePart = raw.slice(0, 10);
      targetMs = Date.parse(raw.length === 10 ? datePart + 'T00:00:00Z' : raw);
      if (!Number.isFinite(targetMs) || new Date(Date.parse(datePart + 'T00:00:00Z')).toISOString().slice(0, 10) !== datePart) throw Error('Fecha inválida.');
    }
    if (!Number.isFinite(targetMs)) throw Error('Fecha inválida.');
    patch.expiresAt = new Date(targetMs).toISOString();
    patch.expiresAtMs = targetMs;
    patch.chageDate = computeChageDate(targetMs, now);
    patch.isFuture = targetMs > now;
  }
  if (body.reset_traffic === true) {
    patch.reset_traffic = true;
  }
  if (body.data_limit_gb !== undefined || body.data_limit_bytes !== undefined) {
    patch.data_limit_bytes = parseDataLimitBytes(body);
  }
  if (Object.keys(patch).length === 0) throw Error('No se enviaron campos válidos para actualizar.');
  return patch;
}
function parseDataLimitBytes(body) {
  if (!body || typeof body !== 'object') return 0;
  if (body.data_limit_bytes !== undefined && body.data_limit_bytes !== '' && body.data_limit_bytes !== null) {
    const b = Number(body.data_limit_bytes);
    if (!Number.isFinite(b) || b < 0 || b > 100 * 1024 * 1024 * 1024 * 1024) throw Error('Cuota de datos inválida.');
    return Math.floor(b);
  }
  if (body.data_limit_gb !== undefined && body.data_limit_gb !== '' && body.data_limit_gb !== null) {
    const gb = Number(body.data_limit_gb);
    if (!Number.isFinite(gb) || gb < 0 || gb > 100000) throw Error('Cuota en GB inválida (usa 0 para ilimitado).');
    return Math.round(gb * 1024 * 1024 * 1024);
  }
  return 0;
}
function formatDataLimit(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return 'Ilimitado';
  return formatTrafficBytes(n);
}
function getHostTelemetry() {
  const totalMb = Math.round(os.totalmem() / (1024 * 1024));
  let freeMb = Math.round(os.freemem() / (1024 * 1024));
  let osName = `${os.type()} ${os.release()}`;
  if (process.platform === 'linux') {
    try {
      const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
      const avail = meminfo.match(/^MemAvailable:\s+(\d+)/m);
      if (avail) freeMb = Math.round(Number(avail[1]) / 1024);
    } catch (_) {}
    try {
      const rel = fs.readFileSync('/etc/os-release', 'utf8');
      const pretty = rel.match(/^PRETTY_NAME="([^"]+)"/m);
      if (pretty) osName = pretty[1];
    } catch (_) {}
  }
  const usedMb = Math.max(0, totalMb - freeMb);
  const ramPercent = totalMb > 0 ? Number(((usedMb / totalMb) * 100).toFixed(1)) : 0;
  return {
    hostname: os.hostname(),
    os: osName,
    arch: os.arch(),
    uptime_sec: Math.floor(os.uptime()),
    cpu_cores: os.cpus().length,
    load_avg: os.loadavg().map(v => Number(v.toFixed(2))),
    ram_total_mb: totalMb,
    ram_used_mb: usedMb,
    ram_free_mb: freeMb,
    ram_percent: ramPercent
  };
}
module.exports = {
  linuxName, validateAccount, hashPassword, verifyPassword, sessionSecret, run,
  sessions, formatTrafficBytes, parseProcIoBytes, sessionPids, createTrafficCollector,
  allSessions, createRateLimiter, validateUserPatch, getHostTelemetry,
  parseDataLimitBytes, formatDataLimit,
  getOperatingMode, getMaxOfflineMs, tunnelGroupArgs,
  deriveHwidUsername, deriveSeatUsername, isSha512Crypt, computeChageDate,
  createLinuxMutex, linuxMutex, safeEqualStr,
  proxyIpSecret, signProxyClientIp, verifyProxyClientIp, verifyHmacRequest,
  computeStateHash, computeStateHashV2, parseEtcPasswdVpnUsers, inspectLinuxUsers,
  setMultiloginLock, isMultiloginLocked, isUserMultiloginLocked, clearMultiloginLock,
  selectBestMatchingUser, internalError,
  RESERVED_USERS: reserved, BASE_OS_USERS
};
