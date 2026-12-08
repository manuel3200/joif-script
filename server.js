const express = require('express');
const cors = require('cors');
const crypto = require('node:crypto');
const db = require('./db');
const path = require('path');
const jwt = require('jsonwebtoken');
require('dotenv').config();
const security = require('./backend-security');
const SESSION_SECRET = security.sessionSecret(__dirname);
const PROXY_IP_SECRET = typeof security.proxyIpSecret === 'function'
  ? security.proxyIpSecret(__dirname, process.env)
  : SESSION_SECRET;
const withLinuxMutex = typeof security.linuxMutex === 'function' ? security.linuxMutex : (fn) => fn();
const sendInternalError = (res, tag, err) => (
  typeof security.internalError === 'function'
    ? security.internalError(res, tag, err)
    : res.status(500).json({ error: 'Error interno del servidor.' })
);

const app = express();
if (typeof app.disable === 'function') app.disable('x-powered-by');
app.use((req, res, next) => {
  if (typeof res.setHeader === 'function') {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
  }
  next();
});
app.use(['/health', '/api/health', '/check', '/api/check', '/checkUser', '/api/checkUser'], cors());
app.use(express.json({ limit: '100kb' }));
if (typeof express.urlencoded === 'function') app.use(express.urlencoded({ extended: false, limit: '100kb' }));

// En modo MANAGED, bloquear el panel web local (defensa en profundidad frente a acceso directo a :3000)
const MANAGED_PANEL_DISABLED_ERROR = {
  error: 'Panel web local deshabilitado en modo MANAGED. Usa panel.joif.net.'
};
const MANAGED_USER_MUTATION_ERROR = {
  error: 'Operación deshabilitada en modo MANAGED. Gestiona las cuentas desde panel.joif.net / Auspex.'
};
function rejectIfManaged(res) {
  const mode = typeof security.getOperatingMode === 'function' ? security.getOperatingMode(process.env) : 'STANDALONE';
  if (mode !== 'MANAGED') return false;
  res.status(403).json(MANAGED_USER_MUTATION_ERROR);
  return true;
}
function isLocalPanelPath(reqPath) {
  let clean = String(reqPath || '/');
  try { clean = decodeURIComponent(clean); } catch (_) {}
  clean = clean.replace(/\/{2,}/g, '/').toLowerCase();
  return clean === '/' ||
    clean === '/panel' ||
    clean.startsWith('/panel/') ||
    clean === '/login.html' ||
    clean === '/index.html' ||
    clean === '/change-password.html' ||
    clean === '/styles.css';
}
app.use((req, res, next) => {
  const mode = typeof security.getOperatingMode === 'function' ? security.getOperatingMode(process.env) : 'STANDALONE';
  if (mode === 'MANAGED' && isLocalPanelPath(req.path)) {
    return res.status(403).json(MANAGED_PANEL_DISABLED_ERROR);
  }
  next();
});

// Servir el panel web ligero estático solo en modo STANDALONE (en :3000 raíz y en /panel para acceso por puerto 80)
const publicDir = path.join(__dirname, 'public');
const initialOperatingMode = typeof security.getOperatingMode === 'function' ? security.getOperatingMode(process.env) : 'STANDALONE';
if (initialOperatingMode === 'MANAGED') {
  app.get(['/', '/panel', '/login.html', '/index.html', '/change-password.html'], (req, res) => {
    return res.status(403).json(MANAGED_PANEL_DISABLED_ERROR);
  });
  app.use('/panel', (req, res) => res.status(403).json(MANAGED_PANEL_DISABLED_ERROR));
} else {
  app.use(express.static(publicDir));
  app.get('/panel', (req, res) => res.redirect(302, '/panel/'));
  app.use('/panel', express.static(publicDir));
}

const loginLimiter = typeof security.createRateLimiter === 'function'
  ? security.createRateLimiter({ windowMs: 15 * 60 * 1000, max: 12 })
  : () => ({ allowed: true, retryAfterSec: 1 });
const checkLimiter = typeof security.createRateLimiter === 'function'
  ? security.createRateLimiter({ windowMs: 60 * 1000, max: 180 })
  : () => ({ allowed: true, retryAfterSec: 1 });

function isLoopbackIp(ip) {
  const clean = String(ip || '').replace(/^::ffff:/i, '').trim();
  return clean === '127.0.0.1' || clean === '::1';
}

function clientIp(req) {
  const rawSocketIp = (req && (req.socket?.remoteAddress || req.ip)) || 'unknown';
  if (req && req.headers && isLoopbackIp(rawSocketIp) && typeof security.verifyProxyClientIp === 'function') {
    const verified = security.verifyProxyClientIp(
      PROXY_IP_SECRET,
      req.headers['x-joif-client-ip'],
      req.headers['x-joif-client-ts'],
      req.headers['x-joif-client-sig']
    );
    if (verified) return verified;
  }
  return String(rawSocketIp).replace(/^::ffff:/i, '').trim() || 'unknown';
}

// ============================================
// MIDDLEWARE DE AUTENTICACIÓN JWT & API KEY
// ============================================
const authMiddleware = (req, res, next) => {
  const apiKey = req.headers['x-api-key'];
  const expectedApiKey = process.env.API_KEY || process.env.NODE_API_SECRET;
  if (typeof apiKey === 'string' && typeof expectedApiKey === 'string' && expectedApiKey.length > 0) {
    if (security.safeEqualStr(apiKey, expectedApiKey)) {
      req.user = { username: 'central_hub' };
      return next();
    }
  }

  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Acceso denegado' });

  jwt.verify(token, SESSION_SECRET, { algorithms: ['HS256'] }, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token inválido o expirado' });
    const reqPath = String(req.path || '').replace(/\/+$/, '') || '/';
    if (user && user.pwdChangeRequired && reqPath !== '/api/auth/change-password') {
      return res.status(403).json({ error: 'Debes cambiar la contraseña inicial antes de operar.' });
    }
    req.user = user;
    next();
  });
};

// ============================================
// ENDPOINTS DE GESTIÓN (API)
// ============================================

// Autenticación del Panel Web (con rate-limit anti fuerza bruta)
app.post('/api/auth/login', async (req, res) => {
  try {
    const rate = loginLimiter(clientIp(req));
    if (!rate.allowed) {
      res.set('Retry-After', String(rate.retryAfterSec));
      return res.status(429).json({ error: 'Demasiados intentos de acceso. Intenta nuevamente más tarde.' });
    }
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }
    const userRes = await db.query("SELECT value FROM admin_config WHERE key = 'admin_user'");
    const passRes = await db.query("SELECT value FROM admin_config WHERE key = 'admin_pass'");
    const needsChangeRes = await db.query("SELECT value FROM admin_config WHERE key = 'needs_password_change'");

    const adminUser = userRes.rows[0]?.value || 'admin';
    const adminPass = passRes.rows[0]?.value;
    const needsChange = needsChangeRes.rows[0]?.value === 'true';

    if (username === adminUser && security.verifyPassword(password, adminPass)) {
      if (!adminPass.startsWith('scrypt$')) await db.query("UPDATE admin_config SET value = ? WHERE key = 'admin_pass'", [security.hashPassword(password)]);
      const secret = SESSION_SECRET;
      const token = jwt.sign({ username: adminUser, pwdChangeRequired: needsChange }, secret, { expiresIn: '12h' });
      res.json({ token, needsChange });
    } else {
      res.status(401).json({ error: 'Credenciales incorrectas' });
    }
  } catch (err) {
    return sendInternalError(res, 'API', err);
  }
});

// Cambio de contraseña obligatorio
app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    if (req.user && req.user.pwdChangeRequired) {
      const needsRes = await db.query("SELECT value FROM admin_config WHERE key = 'needs_password_change'");
      if ((needsRes.rows[0]?.value || 'false') !== 'true') {
        return res.status(403).json({ error: 'Este token temporal ya fue utilizado. Inicia sesión nuevamente.' });
      }
    }
    const { newPassword } = req.body || {};
    if (typeof newPassword !== 'string' || newPassword.length < 12 || newPassword.length > 256) return res.status(400).json({ error: 'La contraseña debe tener entre 12 y 256 caracteres.' });
    await db.query("UPDATE admin_config SET value = ? WHERE key = 'admin_pass'", [security.hashPassword(newPassword)]);
    await db.query("UPDATE admin_config SET value = 'false' WHERE key = 'needs_password_change'");
    const userRes = await db.query("SELECT value FROM admin_config WHERE key = 'admin_user'");
    const adminUser = userRes.rows[0]?.value || (req.user && req.user.username) || 'admin';
    const token = jwt.sign({ username: adminUser }, SESSION_SECRET, { expiresIn: '12h' });
    res.json({ success: true, token });
  } catch (err) {
    return sendInternalError(res, 'API', err);
  }
});

app.post('/api/users/:username/config', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const host = (req.body || {}).host;
    if (typeof host !== 'string' || host.length > 253 || !/^[A-Za-z0-9.-]+$/.test(host)) return res.status(400).json({ error: 'Host SSH inválido.' });
    const result = await db.query('SELECT username, password, hwid, status, expiration_date FROM users WHERE username = ?', [req.params.username]);
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Cuenta inexistente.' });
    if (user.status !== 'active' || !Number.isFinite(Date.parse(user.expiration_date)) || Date.parse(user.expiration_date) <= Date.now()) return res.status(403).json({ error: 'Cuenta vencida o revocada.' });
    if (security.isSha512Crypt(user.password) || String(user.password || '').startsWith('$6$')) {
      return res.status(400).json({ error: 'Las cuentas sincronizadas no admiten exportación de archivo .joif.' });
    }
    const nativeName = security.linuxName(user.username);
    const config = { schema_version: 1, protocol: 'ssh', server_string: host + ':22@' + nativeName + ':' + user.password, udpgw_ports: '7300', payload: '', sni_host: '', use_payload: false, use_ssl: false, is_locked: true, author_note: 'Cuenta SSH', hwid: user.hwid || '', use_hwid_auth: false, auth_user: nativeName, auth_pass: user.password };
    res.set('Cache-Control', 'no-store').json({ data: require('./joif').encrypt(config) });
  } catch (err) { return sendInternalError(res, 'POST /api/users/:username/config', err); }
});

// Obtener todos los usuarios (enriquecidos con conexiones en vivo y tráfico formateado)
app.get('/api/users', authMiddleware, async (req, res) => {
  try {
    if (trafficCollector) {
      try { await trafficCollector.flushToDb(db); } catch (_) {}
    }
    const result = await db.query('SELECT id, username, expiration_date, hwid, alias, max_connections, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, status, created_at FROM users');
    let sessionMap = new Map();
    if (process.platform === 'linux' && typeof security.allSessions === 'function') {
      try {
        sessionMap = security.allSessions(await security.run('ps', ['-eo', 'user:32,pid,etimes,args']));
      } catch (_) {}
    }
    const enriched = result.rows.map(row => {
      const live = sessionMap.get(String(row.username || '').toLowerCase()) || { count: 0, time: '00:00:00' };
      const bytes = Number(row.bytes_used) > 0 ? Number(row.bytes_used) : 0;
      const limitBytes = Number(row.data_limit_bytes) > 0 ? Number(row.data_limit_bytes) : 0;
      return {
        ...row,
        bytes_used: bytes,
        data_limit_bytes: limitBytes,
        gb_used: typeof security.formatTrafficBytes === 'function' ? security.formatTrafficBytes(bytes) : '0.00 MB',
        limit_data: typeof security.formatDataLimit === 'function' ? security.formatDataLimit(limitBytes) : 'Ilimitado',
        active_connections: live.count,
        time_online: live.time
      };
    });
    res.json(enriched);
  } catch (err) {
    return sendInternalError(res, 'API', err);
  }
});

// Crear usuario (Registra en DB y ejecuta comando en Linux)
const ALLOWED_TUNNEL_SHELLS = new Set(['/bin/false', '/usr/sbin/nologin', '/sbin/nologin']);
app.post('/api/users', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  let account, dataLimitBytes = 0;
  try {
    account = security.validateAccount(req.body || {});
    dataLimitBytes = typeof security.parseDataLimitBytes === 'function' ? security.parseDataLimitBytes(req.body || {}) : 0;
  } catch (e) { return res.status(400).json({ error: e.message }); }
  try {
    const out = await withLinuxMutex(async () => {
      const exists = await db.query(
        'SELECT id FROM users WHERE username = ? COLLATE NOCASE OR (hwid IS NOT NULL AND hwid = ? COLLATE NOCASE)',
        [account.username, account.hwid || account.username]
      );
      if (exists.rowCount) return { conflict: true };

      let created = false;
      try {
        if (process.platform === 'linux') {
          const grpArgs = typeof security.tunnelGroupArgs === 'function' ? security.tunnelGroupArgs() : [];
          try {
            await security.run('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', ...grpArgs, '--badname', '--', account.nativeName]);
            created = true;
          } catch (err) {
            try {
              await security.run('sudo', ['-n', 'useradd', '-M', '-s', '/bin/false', ...grpArgs, '--', account.nativeName]);
              created = true;
            } catch (_) {}
            let existsOnLinux = false;
            let passwdLine = '';
            try {
              passwdLine = await security.run('getent', ['passwd', account.nativeName]);
              existsOnLinux = true;
            } catch (_) {}
            if (existsOnLinux && !created) {
              const fields = String(passwdLine || '').trim().split(':');
              const uid = Number(fields[2]);
              const shell = String(fields[6] || '').trim();
              if (!(Number.isInteger(uid) && uid >= 1000 && uid < 65534) || !ALLOWED_TUNNEL_SHELLS.has(shell)) {
                const sysErr = new Error('Nombre de usuario reservado por el sistema operativo.');
                sysErr.statusCode = 403;
                throw sysErr;
              }
            }
            if (!existsOnLinux && !created) throw err;
          }
          const chpasswdArgs = account.isHashed ? ['-n', 'chpasswd', '-e'] : ['-n', 'chpasswd'];
          await security.run('sudo', chpasswdArgs, account.nativeName + ':' + account.password + '\n');
          await security.run('sudo', ['-n', 'chage', '-E', account.date, '--', account.nativeName]);
        }
        const result = await db.query(
          'INSERT INTO users (username, password, expiration_date, expires_at_ms, max_connections, hwid, alias, data_limit_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [account.username, account.password, account.expiresAt, account.expiresAtMs || Date.parse(account.expiresAt), account.connections, account.hwid, account.alias, dataLimitBytes]
        );
        return { conflict: false, result };
      } catch (innerErr) {
        if (created) {
          try { await security.run('sudo', ['-n', 'userdel', '-f', '--', account.nativeName]); } catch (_) { console.error('Requiere reconciliar cuenta Linux después de un alta fallida.'); }
        }
        throw innerErr;
      }
    });

    if (out.conflict) return res.status(409).json({ error: 'La cuenta ya existe.' });
    const result = out.result;
    res.status(201).json({ message: 'Usuario creado con éxito', id: result.lastID, username: account.username, alias: account.alias, data_limit_bytes: dataLimitBytes });
  } catch (e) {
    if (e && e.statusCode === 403) {
      return res.status(403).json({ error: e.message });
    }
    return sendInternalError(res, 'POST /api/users', e);
  }
});

app.delete('/api/users/:username', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const target = req.params.username;
    const result = await db.query('SELECT id, username, hwid, alias FROM users WHERE username = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE LIMIT 1', [target, target]);
    if (!result.rowCount) return res.status(404).json({ error: 'Usuario no encontrado.' });
    const row = result.rows[0];
    const nativeName = security.linuxName(row.username);
    if (process.platform === 'linux') {
      await withLinuxMutex(async () => {
        try { await security.run('sudo', ['-n', 'pkill', '-KILL', '-u', nativeName]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
        let exists = true;
        try { await security.run('getent', ['passwd', nativeName]); } catch (e) { if (e.exitCode === 2) exists = false; else throw e; }
        if (exists) await security.run('sudo', ['-n', 'userdel', '-f', '--', nativeName]);
      });
    }
    await db.query('DELETE FROM users WHERE id = ?', [row.id]);
    if (typeof security.clearMultiloginLock === 'function') security.clearMultiloginLock(row.username);
    res.json({ message: 'Usuario eliminado con éxito.' });
  } catch (e) { return sendInternalError(res, 'DELETE /api/users/:username', e); }
});

app.delete('/api/users', authMiddleware, async (req, res) => {
  try {
    const mode = typeof security.getOperatingMode === 'function' ? security.getOperatingMode(process.env) : 'STANDALONE';
    if (mode === 'MANAGED') {
      const ts = req.headers && req.headers['x-auspex-timestamp'];
      const sig = req.headers && req.headers['x-auspex-signature'];
      const valid = typeof security.verifyHmacRequest === 'function' &&
        security.verifyHmacRequest(process.env.AUSPEX_NODE_TOKEN, ts, 'DELETE /api/users', sig);
      if (!valid) {
        return res.status(403).json({ error: 'Borrado masivo deshabilitado en modo MANAGED sin firma válida de Auspex.' });
      }
    }
    const result = await db.query('SELECT id, username, hwid, alias FROM users');
    if (process.platform === 'linux') {
      await withLinuxMutex(async () => {
        for (const row of result.rows) {
          const nativeName = security.linuxName(row.username);
          try { await security.run('sudo', ['-n', 'pkill', '-KILL', '-u', nativeName]); } catch (_) {}
          try { await security.run('sudo', ['-n', 'userdel', '-f', '--', nativeName]); } catch (_) {}
        }
      });
    }
    await db.query('DELETE FROM users');
    res.json({ message: 'Todos los usuarios han sido eliminados por completo.' });
  } catch (e) { return sendInternalError(res, 'DELETE /api/users', e); }
});

app.post('/api/users/:username/revoke', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const target = req.params.username;
    const result = await db.query('SELECT id, username, hwid, alias FROM users WHERE username = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE LIMIT 1', [target, target]);
    if (!result.rowCount) return res.status(404).json({ error: 'Usuario no encontrado.' });
    const row = result.rows[0];
    const nativeName = security.linuxName(row.username);
    if (process.platform === 'linux') {
      await withLinuxMutex(async () => {
        await security.run('sudo', ['-n', 'usermod', '-L', '--', nativeName]);
        await security.run('sudo', ['-n', 'chage', '-E', '0', '--', nativeName]);
        try { await security.run('sudo', ['-n', 'pkill', '-KILL', '-u', nativeName]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
      });
    }
    await db.query("UPDATE users SET status = 'revoked' WHERE id = ?", [row.id]);
    res.json({ message: 'Cuenta revocada.' });
  } catch (e) { return sendInternalError(res, 'POST /api/users/:username/revoke', e); }
});

app.post('/api/users/:username/unlock', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const target = req.params.username;
    const result = await db.query(
      'SELECT id, username, hwid, alias, status, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes FROM users WHERE username = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE LIMIT 1',
      [target, target]
    );
    if (!result.rowCount) return res.status(404).json({ error: 'Usuario no encontrado.' });
    const row = result.rows[0];
    const nativeName = security.linuxName(row.username);
    const expMs = Number(row.expires_at_ms) > 0 ? Number(row.expires_at_ms) : Date.parse(row.expiration_date);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return res.status(400).json({ error: 'La cuenta está vencida; renueva su fecha antes de desbloquearla.' });
    }
    const bytesUsed = Number(row.bytes_used) > 0 ? Number(row.bytes_used) : 0;
    const dataLimitBytes = Number(row.data_limit_bytes) > 0 ? Number(row.data_limit_bytes) : 0;
    if (dataLimitBytes > 0 && bytesUsed >= dataLimitBytes) {
      return res.status(400).json({ error: 'La cuenta alcanzó su límite de datos; reinicia el tráfico o amplía la cuota antes de reactivarla.' });
    }
    const chageDate = typeof security.computeChageDate === 'function'
      ? security.computeChageDate(expMs)
      : new Date(Math.ceil(expMs / 86400000) * 86400000).toISOString().slice(0, 10);
    if (process.platform === 'linux') {
      await withLinuxMutex(async () => {
        await security.run('sudo', ['-n', 'usermod', '-U', '--', nativeName]);
        await security.run('sudo', ['-n', 'chage', '-E', chageDate, '--', nativeName]);
      });
    }
    await db.query("UPDATE users SET status = 'active', multilogin_locked_until_ms = 0 WHERE id = ?", [row.id]);
    if (typeof security.clearMultiloginLock === 'function') security.clearMultiloginLock(row.username);
    res.json({ message: 'Cuenta reactivada con éxito.' });
  } catch (e) { return sendInternalError(res, 'POST /api/users/:username/unlock', e); }
});

const handlePatchUser = async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const target = req.params.username;
    const result = await db.query('SELECT id, username, password, hwid, alias, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, max_connections, status, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes FROM users WHERE username = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE LIMIT 1', [target, target]);
    if (!result.rowCount) return res.status(404).json({ error: 'Usuario no encontrado.' });
    const row = result.rows[0];
    let patch;
    try { patch = security.validateUserPatch(req.body || {}, row); } catch (e) { return res.status(400).json({ error: e.message }); }

    const out = await withLinuxMutex(async () => {
      const patchNative = patch.nativeUsername || patch.hwid;
      const hwidChanged = Boolean(patch.hwid && (patchNative !== row.username || patch.hwid !== row.hwid));
      if (hwidChanged) {
        const dup = await db.query(
          'SELECT id FROM users WHERE (username = ? COLLATE NOCASE OR username = ? COLLATE NOCASE OR (hwid IS NOT NULL AND (hwid = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE))) AND id != ?',
          [patchNative, patch.hwid, patchNative, patch.hwid, row.id]
        );
        if (dup.rowCount) return { conflict: true };
      }

      const origNative = security.linuxName(row.username);
      const origExpMs = Number(row.expires_at_ms) > 0 ? Number(row.expires_at_ms) : Date.parse(row.expiration_date);
      const origChageDate = (row.status === 'revoked' || row.status === 'quota_exhausted')
        ? '0'
        : (Number.isFinite(origExpMs)
          ? (typeof security.computeChageDate === 'function' ? security.computeChageDate(origExpMs) : new Date(Math.ceil(origExpMs / 86400000) * 86400000).toISOString().slice(0, 10))
          : '1970-01-02');

      let currentNative = origNative;
      let nextUsername = row.username;
      let nextPassword = row.password;
      let nextHwid = row.hwid;
      const nextAlias = patch.alias !== undefined ? patch.alias : row.alias;
      const nextMax = patch.max_connections !== undefined ? patch.max_connections : row.max_connections;
      const nextExp = patch.expiresAt !== undefined ? patch.expiresAt : row.expiration_date;
      const nextExpMs = patch.expiresAtMs !== undefined ? patch.expiresAtMs : (Number(row.expires_at_ms) || Date.parse(row.expiration_date) || 0);
      const nextLimitBytes = patch.data_limit_bytes !== undefined ? patch.data_limit_bytes : (Number(row.data_limit_bytes) || 0);
      const nextBytesUsed = patch.reset_traffic ? 0 : (Number(row.bytes_used) || 0);
      let nextStatus = row.status;

      const quotaOkNow = nextLimitBytes === 0 || nextBytesUsed < nextLimitBytes;
      const dateFutureNow = Number.isFinite(nextExpMs) && nextExpMs > Date.now();
      const shouldUnlock = quotaOkNow && dateFutureNow && ((patch.expiresAt !== undefined && patch.isFuture && row.status !== 'revoked') || row.status === 'quota_exhausted');

      let renamed = false;
      let passwordChanged = false;
      let chageChanged = false;
      let unlockedInLinux = false;

      try {
        if (hwidChanged) {
          if (process.platform === 'linux') {
            if (patchNative !== currentNative) {
              try { await security.run('sudo', ['-n', 'pkill', '-KILL', '-u', currentNative]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
              await security.run('sudo', ['-n', 'usermod', '-l', patchNative, '--', currentNative]);
              currentNative = patchNative;
              renamed = true;
            }
            await security.run('sudo', ['-n', 'chpasswd'], `${patchNative}:${patch.hwid}\n`);
            passwordChanged = true;
          } else {
            currentNative = patchNative;
          }
          nextUsername = patchNative;
          nextPassword = patch.hwid;
          nextHwid = patch.hwid;
        } else if (patch.password !== undefined) {
          if (process.platform === 'linux') {
            const chArgs = typeof security.isSha512Crypt === 'function' && security.isSha512Crypt(patch.password)
              ? ['-n', 'chpasswd', '-e']
              : ['-n', 'chpasswd'];
            await security.run('sudo', chArgs, currentNative + ':' + patch.password + '\n');
            passwordChanged = true;
          }
          nextPassword = patch.password;
        }

        if ((patch.expiresAt !== undefined && row.status === 'active') || shouldUnlock) {
          if (process.platform === 'linux') {
            const chageDate = patch.chageDate || (typeof security.computeChageDate === 'function' ? security.computeChageDate(nextExpMs) : new Date(Math.ceil(nextExpMs / 86400000) * 86400000).toISOString().slice(0, 10));
            await security.run('sudo', ['-n', 'chage', '-E', chageDate, '--', currentNative]);
            chageChanged = true;
            if (shouldUnlock) {
              await security.run('sudo', ['-n', 'usermod', '-U', '--', currentNative]);
              unlockedInLinux = true;
            }
          }
          if (shouldUnlock && row.status !== 'active') {
            nextStatus = 'active';
          }
        }

        await db.query(
          'UPDATE users SET username = ?, password = ?, hwid = ?, alias = ?, max_connections = ?, expiration_date = ?, expires_at_ms = ?, status = ?, bytes_used = ?, data_limit_bytes = ? WHERE id = ?',
          [nextUsername, nextPassword, nextHwid, nextAlias, nextMax, nextExp, nextExpMs, nextStatus, nextBytesUsed, nextLimitBytes, row.id]
        );

        return {
          conflict: false,
          user: {
            id: row.id,
            username: nextUsername,
            hwid: nextHwid,
            alias: nextAlias,
            max_connections: nextMax,
            expiration_date: nextExp,
            expires_at_ms: nextExpMs,
            data_limit_bytes: nextLimitBytes,
            status: nextStatus
          }
        };
      } catch (innerErr) {
        if (process.platform === 'linux' && (renamed || passwordChanged || chageChanged || unlockedInLinux)) {
          if (renamed && currentNative !== origNative) {
            try {
              try { await security.run('sudo', ['-n', 'pkill', '-KILL', '-u', currentNative]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
              await security.run('sudo', ['-n', 'usermod', '-l', origNative, '--', currentNative]);
              currentNative = origNative;
            } catch (rbErr) {
              console.error('[PATCH /api/users/:username] Rollback usermod falló:', rbErr && rbErr.message ? rbErr.message : rbErr);
            }
          }
          if (passwordChanged && typeof row.password === 'string' && row.password.length > 0 && !/[\r\n\0:]/.test(row.password)) {
            try {
              const origChArgs = typeof security.isSha512Crypt === 'function' && security.isSha512Crypt(row.password)
                ? ['-n', 'chpasswd', '-e']
                : ['-n', 'chpasswd'];
              await security.run('sudo', origChArgs, `${currentNative}:${row.password}\n`);
            } catch (rbErr) {
              console.error('[PATCH /api/users/:username] Rollback chpasswd falló:', rbErr && rbErr.message ? rbErr.message : rbErr);
            }
          }
          if (chageChanged) {
            try {
              await security.run('sudo', ['-n', 'chage', '-E', origChageDate, '--', currentNative]);
            } catch (rbErr) {
              console.error('[PATCH /api/users/:username] Rollback chage falló:', rbErr && rbErr.message ? rbErr.message : rbErr);
            }
          }
          if (unlockedInLinux && row.status !== 'active') {
            try {
              await security.run('sudo', ['-n', 'usermod', '-L', '--', currentNative]);
            } catch (rbErr) {
              console.error('[PATCH /api/users/:username] Rollback usermod -L falló:', rbErr && rbErr.message ? rbErr.message : rbErr);
            }
          }
        }
        throw innerErr;
      }
    });

    if (out.conflict) return res.status(409).json({ error: 'El nuevo HWID ya está asignado a otra cuenta.' });
    res.json({ message: 'Cuenta actualizada con éxito.', user: out.user });
  } catch (e) { return sendInternalError(res, 'PATCH /api/users/:username', e); }
};
if (typeof app.patch === 'function') app.patch('/api/users/:username', authMiddleware, handlePatchUser);
app.post('/api/users/:username/update', authMiddleware, handlePatchUser);

// Purga manual de cuentas Demo vencidas (24h por defecto, o grace_hours=0 para limpiar todas las vencidas ahora)
app.post('/api/users/purge-demos', authMiddleware, async (req, res) => {
  if (rejectIfManaged(res)) return;
  try {
    const reconciler = require('./account-reconciler');
    if (typeof reconciler.purgeExpiredDemos !== 'function') {
      return res.status(501).json({ error: 'Purga de demos no disponible.' });
    }
    const rawHours = req.body && req.body.grace_hours !== undefined ? Number(req.body.grace_hours) : 24;
    const graceHours = Number.isFinite(rawHours) && rawHours >= 0 ? rawHours : 24;
    const summary = await reconciler.purgeExpiredDemos(db, security.run, Date.now(), graceHours * 60 * 60 * 1000);
    res.json({ message: `Purga completada: ${summary.purged} cuentas Demo eliminadas.`, ...summary });
  } catch (e) {
    return sendInternalError(res, 'POST /api/users/purge-demos', e);
  }
});

// Telemetría real y estado de servicios del nodo (para Panel Web y monitoreo)
const DEFAULT_SYSTEM_SERVICES = {
  ssh: false,
  joif_api: true,
  ws_proxy: false,
  stunnel: false,
  badvpn_7300: false,
  badvpn_7200: false,
  limitador: false,
  bbr: false,
  smartdns: false,
  firewall: false
};
let systemProbeCache = { at: 0, onlineConnections: 0, services: { ...DEFAULT_SYSTEM_SERVICES } };
let systemProbePending = null;

async function probeLinuxSystemStatus() {
  if (Date.now() - systemProbeCache.at <= 5000) {
    return systemProbeCache;
  }
  if (systemProbePending) return systemProbePending;

  systemProbePending = (async () => {
    const isActive = async (svc) => {
      try { await security.run('systemctl', ['is-active', '--quiet', svc]); return true; } catch (_) { return false; }
    };
    const checkIptables = async (args) => {
      try { await security.run('iptables', args); return true; } catch (_) { return false; }
    };
    const [
      onlineConnections,
      sshOk,
      sshdOk,
      wsProxyOk,
      stunnelOk,
      badvpn7300Ok,
      badvpn7200Ok,
      limitadorOk,
      bbrOk,
      smartdnsOk,
      fwChecks
    ] = await Promise.all([
      security.run('ps', ['-eo', 'user:32,pid,etimes,args'])
        .then((psOut) => (typeof security.sessionPids === 'function' ? security.sessionPids(psOut).length : 0))
        .catch(() => 0),
      isActive('ssh'),
      isActive('sshd'),
      isActive('joif-proxy'),
      isActive('stunnel4'),
      isActive('badvpn-7300'),
      isActive('badvpn-7200'),
      isActive('joif-limitador'),
      security.run('sysctl', ['-n', 'net.ipv4.tcp_congestion_control'])
        .then((cc) => String(cc).trim() === 'bbr')
        .catch(() => false),
      checkIptables(['-t', 'nat', '-C', 'OUTPUT', '-j', 'JOIF_SMARTDNS_OUT']),
      Promise.all(['JOIF_FW_TORRENT', 'JOIF_FW_SPAM', 'JOIF_FW_SSRF', 'JOIF_FW_CUSTOM'].map((fwChain) =>
        checkIptables(['-C', 'OUTPUT', '-j', fwChain])
      ))
    ]);

    systemProbeCache = {
      at: Date.now(),
      onlineConnections,
      services: {
        ssh: sshOk || sshdOk,
        joif_api: true,
        ws_proxy: wsProxyOk,
        stunnel: stunnelOk,
        badvpn_7300: badvpn7300Ok,
        badvpn_7200: badvpn7200Ok,
        limitador: limitadorOk,
        bbr: bbrOk,
        smartdns: smartdnsOk,
        firewall: fwChecks.some(Boolean)
      }
    };
    return systemProbeCache;
  })().finally(() => {
    systemProbePending = null;
  });

  return systemProbePending;
}

app.get('/api/system/status', authMiddleware, async (req, res) => {
  try {
    if (trafficCollector) {
      try { await trafficCollector.flushToDb(db); } catch (_) {}
    }
    const telemetry = typeof security.getHostTelemetry === 'function' ? security.getHostTelemetry() : {};
    const usersRes = await db.query('SELECT status, expiration_date, expires_at_ms, COALESCE(bytes_used, 0) AS bytes_used FROM users');
    const now = Date.now();
    let activeUsers = 0, expiredUsers = 0, revokedUsers = 0, quotaExhaustedUsers = 0, totalBytes = 0;
    for (const u of usersRes.rows) {
      totalBytes += Number(u.bytes_used) > 0 ? Number(u.bytes_used) : 0;
      const exp = Number(u.expires_at_ms) || Date.parse(u.expiration_date);
      if (u.status === 'revoked') revokedUsers++;
      else if (u.status === 'quota_exhausted') quotaExhaustedUsers++;
      else if (u.status !== 'active' || !Number.isFinite(exp) || exp <= now) expiredUsers++;
      else activeUsers++;
    }

    let onlineConnections = 0;
    let services = { ...DEFAULT_SYSTEM_SERVICES };

    if (process.platform === 'linux') {
      const probed = await probeLinuxSystemStatus();
      onlineConnections = probed.onlineConnections;
      services = { ...probed.services };
    }

    res.json({
      ...telemetry,
      port: Number(process.env.PORT || 3000),
      total_users: usersRes.rows.length,
      active_users: activeUsers,
      expired_users: expiredUsers,
      revoked_users: revokedUsers,
      quota_exhausted_users: quotaExhaustedUsers,
      online_connections: onlineConnections,
      total_bytes_used: totalBytes,
      total_gb_used: typeof security.formatTrafficBytes === 'function' ? security.formatTrafficBytes(totalBytes) : '0.00 MB',
      services
    });
  } catch (err) {
    return sendInternalError(res, 'API', err);
  }
});

// Healthcheck público extendido (con caché de 5s y single-flight para soportar cientos de pings simultáneos)
let healthCache = { at: 0, online: 0, smartdnsAr: false };
let healthInFlight = null;

async function probeHealthStatus() {
  if (process.platform !== 'linux') return healthCache;
  if (healthCache.at > 0 && Date.now() - healthCache.at <= 5000) {
    return healthCache;
  }
  if (healthInFlight) return healthInFlight;

  healthInFlight = (async () => {
    let online = 0;
    let smartdnsAr = false;
    await Promise.all([
      security.run('ps', ['-eo', 'user:32,pid,etimes,args'])
        .then((psOut) => {
          online = typeof security.sessionPids === 'function' ? security.sessionPids(psOut).length : 0;
        })
        .catch(() => {}),
      security.run('iptables', ['-t', 'nat', '-C', 'OUTPUT', '-j', 'JOIF_SMARTDNS_OUT'])
        .then(() => { smartdnsAr = true; })
        .catch(() => {})
    ]);
    healthCache = { at: Date.now(), online, smartdnsAr };
    return healthCache;
  })().finally(() => {
    healthInFlight = null;
  });

  return healthInFlight;
}

app.get(['/health', '/api/health'], async (req, res) => {
  try {
    const maxCapacity = Math.max(1, Number(process.env.NODE_CAPACITY) || 100);
    const snapshot = await probeHealthStatus();
    const loadPercent = Math.min(100, Math.round((snapshot.online / maxCapacity) * 100));
    const loadLevel = loadPercent >= 85 ? 'high' : loadPercent >= 60 ? 'medium' : 'low';
    res.json({
      status: 'ok',
      service: 'joif-checkuser',
      port: Number(process.env.PORT || 3000),
      online_connections: snapshot.online,
      max_capacity: maxCapacity,
      load_percent: loadPercent,
      load_level: loadLevel,
      smartdns_ar: snapshot.smartdnsAr
    });
  } catch (err) {
    return sendInternalError(res, 'GET /health', err);
  }
});

// Obtener todos los usuarios array simple (CheckUser Global - Protegido para evitar enumeración pública)
app.get(['/check', '/api/check'], authMiddleware, async (req, res) => {
  try {
    const userRes = await db.query(
      "SELECT username FROM users WHERE status = 'active' AND (COALESCE(expires_at_ms, 0) > ? OR (COALESCE(expires_at_ms, 0) <= 0 AND julianday(expiration_date) > julianday('now')))",
      [Date.now()]
    );
    const userList = userRes.rows.map(row => row.username);
    res.json(userList);
  } catch (err) {
    return sendInternalError(res, 'API', err);
  }
});

const trafficCollector = (process.platform === 'linux' && typeof security.createTrafficCollector === 'function')
  ? security.createTrafficCollector()
  : null;

async function handleCheckUser(id, req, res) {
  const rate = checkLimiter(clientIp(req));
  if (!rate.allowed) {
    res.set('Retry-After', String(rate.retryAfterSec));
    return res.status(429).json({ error: 'Demasiadas consultas. Intenta en unos segundos.' });
  }
  if (typeof id !== 'string' || !id.trim()) {
    return res.status(400).json({ error: 'Usuario requerido' });
  }
  const target = id.trim();
  try {
    if (trafficCollector) {
      try { await trafficCollector.flushToDb(db, { minIntervalMs: 5000 }); } catch (_) {}
    }
    let derivedHwid = target;
    if (typeof security.deriveHwidUsername === 'function') {
      try { derivedHwid = security.deriveHwidUsername(target); } catch (_) {}
    }
    const userRes = await db.query(
      'SELECT username, hwid, alias, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, max_connections, status, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, COALESCE(multilogin_locked_until_ms, 0) AS multilogin_locked_until_ms FROM users WHERE username = ? COLLATE NOCASE OR hwid = ? COLLATE NOCASE OR username = ? COLLATE NOCASE LIMIT 50',
      [target, target, derivedHwid]
    );
    if (!userRes || userRes.rowCount === 0 || !Array.isArray(userRes.rows) || userRes.rows.length === 0) {
      return res.status(404).json({ error: 'Usuario no encontrado' });
    }

    const selected = typeof security.selectBestMatchingUser === 'function'
      ? security.selectBestMatchingUser(userRes.rows, target, derivedHwid)
      : null;
    const user = selected ? selected.user : userRes.rows[0];
    const isLocked = selected
      ? selected.isLocked
      : ((typeof security.isMultiloginLocked === 'function' && security.isMultiloginLocked(user.username)) || Number(user.multilogin_locked_until_ms || 0) > Date.now());

    if (isLocked) {
      return res.status(403).json({
        error: 'Sesión bloqueada temporalmente por multilogin.',
        status: 'multilogin_locked',
        username: user.username
      });
    }

    const bytesUsed = selected ? selected.usedBytes : (Number(user.bytes_used) > 0 ? Number(user.bytes_used) : 0);
    const limitBytes = selected ? selected.limitBytes : (Number(user.data_limit_bytes) > 0 ? Number(user.data_limit_bytes) : 0);
    const formattedUsage = typeof security.formatTrafficBytes === 'function' ? security.formatTrafficBytes(bytesUsed) : '0.00 MB';
    const formattedLimit = typeof security.formatDataLimit === 'function' ? security.formatDataLimit(limitBytes) : 'Ilimitado';

    const quotaExceeded = selected ? selected.quotaExceeded : (user.status === 'quota_exhausted' || (limitBytes > 0 && bytesUsed >= limitBytes));
    if (quotaExceeded) {
      return res.status(403).json({
        error: 'Cuota de datos agotada',
        status: 'quota_exhausted',
        username: user.username,
        bytes_used: bytesUsed,
        limit_bytes: limitBytes,
        gb_used: formattedUsage,
        limit_data: formattedLimit
      });
    }

    const expiresAtMs = selected ? selected.expiresAtMs : (Number(user.expires_at_ms) > 0 ? Number(user.expires_at_ms) : Date.parse(user.expiration_date));
    const activeValid = selected ? selected.activeValid : (user.status === 'active' && Number.isFinite(expiresAtMs) && expiresAtMs > Date.now());
    if (!activeValid) {
      return res.status(403).json({ error: 'Cuenta vencida o revocada.' });
    }
    const linuxUser = user.username;

    // Calcular días restantes
    const expDate = new Date(expiresAtMs);
    const now = new Date();
    const diffTime = expDate - now;
    const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));

    // Obtener conexiones activas y tiempo en línea
    let activeConnections = 0;
    let timeOnline = "00:00:00";
    if (process.platform === 'linux') {
      try {
        const current = security.sessions(await security.run('ps', ['-eo', 'user:32,etimes,args']), linuxUser);
        activeConnections = current.count; timeOnline = current.time;
      } catch (_) { console.error('[CheckUser] No se pudieron consultar las conexiones.'); }
    }

    const expDateStr = expDate.toISOString().split('T')[0];
    const [year, month, day] = expDateStr.split('-');
    const formattedDate = `${day}/${month}/${year}`;

    res.json({
      count_connections: activeConnections,
      expiration_date: formattedDate,
      expiration_days: diffDays > 0 ? diffDays : 0,
      expires_at_ms: expiresAtMs,
      limit_connections: user.max_connections,
      time_online: timeOnline,
      username: user.username,
      uuid: user.hwid || null,
      bytes_used: bytesUsed,
      gb_used: formattedUsage,
      data_used: formattedUsage,
      limit_bytes: limitBytes,
      limit_data: formattedLimit
    });
  } catch (err) {
    return sendInternalError(res, 'CheckUser', err);
  }
}

// Validar Cuenta (CheckUser API) - Compatible con SSHPLUS, MiVPNApp, DTunnel, Conecta4G y GLTunnel
app.get(['/api/check/:id', '/check/:id', '/checkUser/:id', '/checkuser/:id'], (req, res) => {
  return handleCheckUser(req.params.id, req, res);
});

app.get(['/checkUser', '/checkuser'], (req, res) => {
  const id = req.query.user || req.query.username || req.query.id;
  return handleCheckUser(id, req, res);
});

app.post(['/checkUser', '/checkuser', '/api/checkUser', '/api/checkuser'], (req, res) => {
  const id = req.body?.user || req.body?.username || req.body?.id || req.query.user || req.query.username;
  return handleCheckUser(id, req, res);
});

// Middleware global de errores: no exponer stack traces ni detalles internos en respuestas HTTP
app.use((err, req, res, next) => {
  if (!err) return next();
  if ((err instanceof SyntaxError || err.type === 'entity.parse.failed') && (err.status === 400 || err.statusCode === 400)) {
    return res.status(400).json({ error: 'JSON inválido.' });
  }
  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({ error: 'Cuerpo de petición demasiado grande.' });
  }
  if (err.status === 400 || err.statusCode === 400) {
    return res.status(400).json({ error: 'Solicitud inválida.' });
  }
  return sendInternalError(res, 'EXPRESS', err);
});

// BadVPN UDPGW es gestionado de forma modular e independiente por systemd (badvpn-7300 / badvpn-7200)
require('./account-reconciler').startReconciler(db);

if (trafficCollector && typeof setInterval === 'function') {
  const trafficTimer = setInterval(() => {
    trafficCollector.flushToDb(db).catch(() => {});
  }, 15000);
  if (typeof trafficTimer.unref === 'function') trafficTimer.unref();
}

const PORT = process.env.PORT || 3000;
const isMainModule = typeof module === 'undefined' || (typeof require !== 'undefined' && require.main === module);
if (isMainModule) {
  const mode = typeof security.getOperatingMode === 'function' ? security.getOperatingMode(process.env) : 'STANDALONE';
  const bindHost = process.env.BIND_HOST
    ? String(process.env.BIND_HOST).trim()
    : (mode === 'MANAGED' ? '127.0.0.1' : '0.0.0.0');
  (db.ready || Promise.resolve()).then(() => app.listen(PORT, bindHost, () => {
    const displayHost = bindHost === '0.0.0.0' ? 'localhost' : bindHost;
    console.log(`Edge Node Manager & Web Panel Backend ejecutándose en http://${displayHost}:${PORT} (Modo: ${mode})`);
    if (mode === 'MANAGED') {
      try {
        const { createAuspexClient } = require('./auspex-client');
        const client = createAuspexClient({ db, trafficCollector, security, env: process.env });
        client.start();
      } catch (e) {
        console.error('[AUSPEX] No se pudo iniciar cliente WSS:', e.message);
      }
    }
  })).catch(() => { console.error("La base de datos no está lista. El servidor no se inició."); process.exitCode = 1; });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { app, handleCheckUser };
}
