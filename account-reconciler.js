'use strict';
const security = require('./backend-security');

function isDemoAccount(account) {
  const u = String(account.username || '').toLowerCase();
  const a = String(account.alias || '').toLowerCase();
  return u.startsWith('demo') || a.startsWith('demo');
}

function resolveExpiresAtMs(account) {
  const ms = Number(account.expires_at_ms);
  if (Number.isFinite(ms) && ms > 0) return ms;
  return Date.parse(account.expiration_date);
}

async function removeLinuxAccount(system, name) {
  try { await system('sudo', ['-n', 'pkill', '-KILL', '-u', name]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
  try {
    await system('sudo', ['-n', 'userdel', '-f', '--', name]);
  } catch (e) {
    if (e.exitCode === 6) return;
    if (e.exitCode === 8) {
      await new Promise((r) => setTimeout(r, 80));
      try { await system('sudo', ['-n', 'pkill', '-KILL', '-u', name]); } catch (_) {}
      try { await system('sudo', ['-n', 'userdel', '-f', '--', name]); } catch (e2) { if (e2.exitCode !== 6) throw e2; }
      return;
    }
    throw e;
  }
}

async function lockLinuxAccount(system, name) {
  await system('sudo', ['-n', 'usermod', '-L', '--', name]);
  await system('sudo', ['-n', 'chage', '-E', '0', '--', name]);
  try { await system('sudo', ['-n', 'pkill', '-KILL', '-u', name]); } catch (e) { if (e.exitCode !== 1 && e.exitCode !== 2) throw e; }
}

async function reloadAccount(db, account) {
  const res = await db.query(
    'SELECT id, status, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes FROM users WHERE id = ? LIMIT 1',
    [account.id]
  );
  if (!res || !Array.isArray(res.rows) || res.rows.length === 0) return null;
  const exact = res.rows.find((r) => r.id === account.id);
  if (exact) return exact;
  if (res.rows.length === 1 && res.rows[0].id === undefined) return res.rows[0];
  return null;
}

async function readLeaseExpired(db, isManaged, now) {
  if (!isManaged || !db || typeof db.getConfig !== 'function') return false;
  try {
    const leaseExpAt = Number(await db.getConfig('auspex_auth_lease_expires_at', '0'));
    const leaseFlag = (await db.getConfig('auspex_lease_expired', '0')) === '1';
    return leaseFlag || (Number.isFinite(leaseExpAt) && leaseExpAt > 0 && leaseExpAt <= now);
  } catch (_) {
    return false;
  }
}

async function reconcileAccounts(db, system = security.run, now = Date.now(), lockedCache = null) {
  const { rows } = await db.query(
    "SELECT id, username, hwid, alias, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, status, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, COALESCE(tier, 'VIP') AS tier FROM users"
  );
  const summary = { expired: 0, quota_exhausted: 0, missing: 0, errors: 0 };
  const withMutex = typeof security.linuxMutex === 'function' ? security.linuxMutex : (fn) => fn();
  const isManaged = typeof security.getOperatingMode === 'function'
    ? security.getOperatingMode(process.env) === 'MANAGED'
    : false;
  const leaseExpired = await readLeaseExpired(db, isManaged, now);

  for (const account of rows) {
    try {
      const name = security.linuxName(account.username);
      const cacheKey = name.toLowerCase();
      const expires = resolveExpiresAtMs(account);
      const limitBytes = Number(account.data_limit_bytes) > 0 ? Number(account.data_limit_bytes) : 0;
      const usedBytes = Number(account.bytes_used) > 0 ? Number(account.bytes_used) : 0;
      const quotaExceeded = limitBytes > 0 && usedBytes >= limitBytes;
      const isDateExpired = Number.isFinite(expires) && expires <= now;

      if (lockedCache && Number.isFinite(expires) && !isDateExpired && account.status === 'active' && !quotaExceeded && !leaseExpired) {
        lockedCache.delete(cacheKey);
      }

      const alreadyCachedLock = Boolean(
        lockedCache &&
        lockedCache.has(cacheKey) &&
        Number.isFinite(expires) &&
        !isDateExpired &&
        (account.status === 'revoked' || account.status === 'quota_exhausted' || (account.status === 'active' && !quotaExceeded && leaseExpired))
      );
      if (alreadyCachedLock) {
        continue;
      }

      let passwd;
      try {
        passwd = await system('getent', ['passwd', name]);
      } catch (e) {
        if (e.exitCode === 2) {
          summary.missing++;
          if (lockedCache) lockedCache.delete(cacheKey);
          if (account.status === 'active' && Number.isFinite(expires) && expires <= now) {
            await withMutex(async () => {
              const fresh = await reloadAccount(db, account);
              if (!fresh) return;
              const freshExpires = resolveExpiresAtMs(fresh);
              if (fresh.status === 'active' && Number.isFinite(freshExpires) && freshExpires <= now) {
                await db.query('UPDATE users SET status = ? WHERE id = ?', ['expired', account.id]);
                summary.expired++;
              }
            });
          }
          continue;
        }
        throw e;
      }
      const fields = passwd.trim().split(':');
      if (fields[0] !== name || Number(fields[2]) < 1000) throw Error('Cuenta del sistema: no se modifica.');

      if (!Number.isFinite(expires)) throw Error('Fecha inválida en base de datos.');

      if (isDateExpired || account.status !== 'active' || quotaExceeded || leaseExpired) {
        await withMutex(async () => {
          // Re-leer fila fresca desde SQLite dentro del mutex para no pisar renovaciones llegadas por SYNC_DELTA
          const fresh = await reloadAccount(db, account);
          if (!fresh) {
            if (lockedCache) lockedCache.delete(cacheKey);
            return;
          }

          const freshExpires = resolveExpiresAtMs(fresh);
          if (!Number.isFinite(freshExpires)) throw Error('Fecha inválida en base de datos.');
          const freshLimit = Number(fresh.data_limit_bytes) > 0 ? Number(fresh.data_limit_bytes) : 0;
          const freshUsed = Number(fresh.bytes_used) > 0 ? Number(fresh.bytes_used) : 0;
          const freshQuotaExceeded = freshLimit > 0 && freshUsed >= freshLimit;
          const freshDateExpired = freshExpires <= now;

          if (freshDateExpired) {
            // Corte exacto al segundo + eliminación de Linux para no acumular cuentas muertas en /etc/passwd
            await removeLinuxAccount(system, name);
            if (fresh.status === 'active') {
              await db.query('UPDATE users SET status = ? WHERE id = ?', ['expired', account.id]);
              summary.expired++;
            }
            if (lockedCache) lockedCache.delete(cacheKey);
          } else if (fresh.status !== 'active' || freshQuotaExceeded) {
            // Cuenta revocada manualmente o con cuota agotada (ej. FREE en nodo ALL) pero fecha vigente: bloquear sin afectar otras cuentas
            await lockLinuxAccount(system, name);
            if (fresh.status === 'active' && freshQuotaExceeded) {
              await db.query('UPDATE users SET status = ? WHERE id = ?', ['quota_exhausted', account.id]);
              summary.quota_exhausted++;
            }
            if (lockedCache) lockedCache.add(cacheKey);
          } else {
            // Re-leer estado del lease dentro de withMutex por si Auspex recuperó el lease concurrentemente
            const freshLeaseExpired = await readLeaseExpired(db, isManaged, now);
            if (freshLeaseExpired) {
              // Lease offline vencido en modo MANAGED: bloquear únicamente nuevos logins (usermod -L) sin matar sesiones SSH activas
              await system('sudo', ['-n', 'usermod', '-L', '--', name]);
              if (lockedCache) lockedCache.add(cacheKey);
            } else if (lockedCache) {
              lockedCache.delete(cacheKey);
            }
          }
        });
      }
    } catch (_) {
      summary.errors++;
    }
  }
  return summary;
}

async function purgeExpiredDemos(db, system = security.run, now = Date.now(), graceMs = 24 * 60 * 60 * 1000) {
  const { rows } = await db.query('SELECT id, username, alias, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, status FROM users');
  const summary = { purged: 0, errors: 0, users: [] };
  const withMutex = typeof security.linuxMutex === 'function' ? security.linuxMutex : (fn) => fn();

  for (const account of rows) {
    if (!isDemoAccount(account)) continue;
    const expires = resolveExpiresAtMs(account);
    if (!Number.isFinite(expires) || expires > now - graceMs) continue;
    try {
      const name = security.linuxName(account.username);
      if (process.platform === 'linux' || system !== security.run) {
        await withMutex(async () => {
          await removeLinuxAccount(system, name);
        });
      }
      await db.query('DELETE FROM users WHERE id = ?', [account.id]);
      summary.purged++;
      summary.users.push(account.username);
    } catch (_) {
      summary.errors++;
    }
  }
  return summary;
}

function startReconciler(db) {
  if (process.platform !== 'linux') return;
  let busy = false;
  const lockedCache = new Set();
  let wasLeaseExpired = false;
  const isManagedMode = () => (typeof security.getOperatingMode === 'function'
    ? security.getOperatingMode(process.env) === 'MANAGED'
    : false);

  const tick = async () => {
    if (busy) return;
    busy = true;
    try {
      const now = Date.now();
      const leaseNow = await readLeaseExpired(db, isManagedMode(), now);
      if (wasLeaseExpired && !leaseNow) {
        lockedCache.clear();
      }
      wasLeaseExpired = leaseNow;
      const result = await reconcileAccounts(db, security.run, now, lockedCache);
      if (result.expired || result.quota_exhausted || result.missing || result.errors) {
        console.log('[Accounts] Reconciliación:', result);
      }
    } catch (_) {
      console.error('[Accounts] No se pudo reconciliar la base de datos.');
    } finally {
      busy = false;
    }
  };
  const purgeTick = async () => {
    if (isManagedMode()) return;
    try {
      const res = await purgeExpiredDemos(db);
      if (res.purged) console.log(`[PURGA] ${res.purged} cuentas Demo eliminadas tras 24h de expiración:`, res.users.join(', '));
    } catch (_) {}
  };
  setTimeout(tick, 2000).unref();
  setInterval(tick, 15000).unref();
  if (!isManagedMode()) {
    setTimeout(purgeTick, 10000).unref();
    setInterval(purgeTick, 6 * 60 * 60 * 1000).unref();
  }
}

module.exports = { reconcileAccounts, purgeExpiredDemos, startReconciler, isDemoAccount, resolveExpiresAtMs };
