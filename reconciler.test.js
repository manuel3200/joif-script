const { test } = require('node:test');
const assert = require('node:assert/strict');
const { reconcileAccounts, purgeExpiredDemos } = require('./account-reconciler');

test('Linux reconciliation locks expired and quota-exhausted accounts, records status only after success and does not create missing users', async () => {
  const writes = [], commands = [];
  const rows = [
    { id: 1, username: 'expired', expiration_date: '2020-01-01', status: 'active', bytes_used: 0, data_limit_bytes: 0 },
    { id: 2, username: 'valid', expiration_date: '2099-01-01', status: 'active', bytes_used: 500, data_limit_bytes: 1000 },
    { id: 3, username: 'missing', expiration_date: '2020-01-01', status: 'active', bytes_used: 0, data_limit_bytes: 0 },
    { id: 4, username: 'root', expiration_date: '2020-01-01', status: 'active', bytes_used: 0, data_limit_bytes: 0 },
    { id: 5, username: 'capped', expiration_date: '2099-01-01', status: 'active', bytes_used: 2048, data_limit_bytes: 1024 }
  ];
  const db = { async query(sql, params) { if (sql.startsWith('SELECT')) return { rows }; writes.push({ sql, params }); } };
  const system = async (cmd, args) => {
    commands.push([cmd, args]);
    if (cmd === 'getent') {
      if (args[1] === 'missing') { const e = Error(); e.exitCode = 2; throw e; }
      return args[1] + ':x:1001:1001::/home/u:/bin/false';
    }
    return '';
  };
  assert.deepEqual(
    await reconcileAccounts(db, system, Date.parse('2026-10-11')),
    { expired: 2, quota_exhausted: 1, missing: 1, errors: 1 }
  );
  assert.equal(writes.length, 3);
  assert.deepEqual(writes[0].params, ['expired', 1]);
  assert.deepEqual(writes[1].params, ['expired', 3]);
  assert.deepEqual(writes[2].params, ['quota_exhausted', 5]);
  assert.ok(commands.some(([cmd, args]) => cmd === 'sudo' && args.includes('usermod')));
  assert.ok(!commands.some(([cmd, args]) => args.includes('useradd') || args.includes('root')));
});

test('failed system revocation leaves DB active for retry', async () => {
  const writes = [];
  const db = { async query(sql) { if (sql.startsWith('SELECT')) return { rows: [{ id: 1, username: 'test', expiration_date: '2020-01-01', status: 'active', bytes_used: 0, data_limit_bytes: 0 }] }; writes.push(sql); } };
  const system = async (cmd) => { if (cmd === 'getent') return 'test:x:1001:1001::/:/bin/false'; throw Error('system denied'); };
  assert.equal((await reconcileAccounts(db, system)).errors, 1);
  assert.equal(writes.length, 0);
});

test('purgeExpiredDemos deletes only demos expired past 24h grace period', async () => {
  const deletedIds = [];
  const now = Date.parse('2026-11-27T12:00:00Z');
  const rows = [
    { id: 10, username: 'demo-old', alias: null, expiration_date: '2026-11-25T10:00:00Z', status: 'expired' },
    { id: 11, username: 'demo-recent', alias: null, expiration_date: '2026-11-27T06:00:00Z', status: 'expired' },
    { id: 12, username: 'cliente1', alias: 'Juan', expiration_date: '2026-11-20T00:00:00Z', status: 'expired' }
  ];
  const db = {
    async query(sql, params) {
      if (sql.startsWith('SELECT')) return { rows };
      if (sql.startsWith('DELETE')) deletedIds.push(params[0]);
    }
  };
  const system = async () => '';
  const summary = await purgeExpiredDemos(db, system, now);
  assert.equal(summary.purged, 1);
  assert.deepEqual(summary.users, ['demo-old']);
  assert.deepEqual(deletedIds, [10]);
});

test('VPS-09: reconciler ignores MANAGED offline lease flags when running in STANDALONE mode', async () => {
  const prevUrl = process.env.AUSPEX_SYNC_URL;
  const prevTok = process.env.AUSPEX_NODE_TOKEN;
  delete process.env.AUSPEX_SYNC_URL;
  delete process.env.AUSPEX_NODE_TOKEN;
  try {
    const now = Date.parse('2026-12-02T12:00:00Z');
    const cmds = [];
    const db = {
      async getConfig(k) {
        if (k === 'auspex_lease_expired') return '1';
        if (k === 'auspex_auth_lease_expires_at') return String(now - 60000);
        return '0';
      },
      async query(sql) {
        if (sql.startsWith('SELECT')) {
          return {
            rows: [{
              id: 1,
              username: 'standalone_user',
              expiration_date: '2099-01-01T00:00:00Z',
              expires_at_ms: now + 86400000,
              status: 'active',
              bytes_used: 0,
              data_limit_bytes: 0
            }]
          };
        }
        return { rowCount: 1 };
      }
    };
    const system = async (cmd, args) => {
      cmds.push([cmd, ...args].join(' '));
      if (cmd === 'getent') return 'standalone_user:x:1001:1001::/home/standalone_user:/bin/false';
      return '';
    };
    const summary = await reconcileAccounts(db, system, now);
    assert.deepEqual(summary, { expired: 0, quota_exhausted: 0, missing: 0, errors: 0 });
    assert.ok(!cmds.some((c) => c.includes('usermod -L')), 'STANDALONE no debe bloquear usuarios por lease MANAGED');
  } finally {
    if (prevUrl !== undefined) process.env.AUSPEX_SYNC_URL = prevUrl;
    if (prevTok !== undefined) process.env.AUSPEX_NODE_TOKEN = prevTok;
  }
});

test('VPS-29: reconciler re-reads SQLite row inside linuxMutex and skips deletion if SYNC_DELTA renewed account', async () => {
  const security = require('./backend-security');
  const now = Date.parse('2026-12-02T12:00:00Z');
  const rowState = {
    id: 42,
    username: 'renewed_vip',
    expiration_date: '2026-12-02T11:59:00Z',
    expires_at_ms: now - 60000,
    status: 'active',
    bytes_used: 0,
    data_limit_bytes: 0
  };
  const writes = [];
  const cmds = [];
  const db = {
    async query(sql, params) {
      if (sql.startsWith('SELECT')) {
        return { rows: [{ ...rowState }] };
      }
      writes.push({ sql, params });
      return { rowCount: 1 };
    }
  };
  const system = async (cmd, args) => {
    cmds.push([cmd, ...args].join(' '));
    if (cmd === 'getent') return 'renewed_vip:x:1005:1005::/home/renewed_vip:/bin/false';
    return '';
  };

  // Simular SYNC_DELTA reteniendo linuxMutex y renovando expires_at_ms en SQLite justo antes de que reconciler ejecute userdel
  let releaseDelta;
  const deltaLockPromise = security.linuxMutex(async () => {
    await new Promise((resolve) => { releaseDelta = resolve; });
    rowState.expiration_date = '2027-01-01T00:00:00Z';
    rowState.expires_at_ms = now + 30 * 86400000;
    rowState.status = 'active';
  });

  const reconcilePromise = reconcileAccounts(db, system, now);
  await new Promise((resolve) => setTimeout(resolve, 20));
  releaseDelta();
  await deltaLockPromise;
  const summary = await reconcilePromise;

  assert.equal(summary.expired, 0);
  assert.equal(writes.length, 0);
  assert.ok(!cmds.some((c) => c.includes('userdel')), 'No debe borrar una cuenta renovada concurrentemente');
  assert.ok(!cmds.some((c) => c.includes('pkill')), 'No debe matar sesiones de una cuenta renovada concurrentemente');
});

test('reconciler marks expired missing active account as expired in SQLite without touching non-expired missing account', async () => {
  const now = Date.parse('2026-12-07T12:00:00Z');
  const rows = [
    { id: 101, username: 'missing_expired', expiration_date: '2026-12-06T00:00:00Z', expires_at_ms: now - 10000, status: 'active', bytes_used: 0, data_limit_bytes: 0 },
    { id: 102, username: 'missing_valid', expiration_date: '2026-12-10T00:00:00Z', expires_at_ms: now + 86400000, status: 'active', bytes_used: 0, data_limit_bytes: 0 }
  ];
  const writes = [];
  const db = {
    async query(sql, params) {
      if (sql.startsWith('SELECT')) return { rows };
      writes.push({ sql, params });
      return { rowCount: 1 };
    }
  };
  const system = async (cmd) => {
    if (cmd === 'getent') {
      const err = new Error('not found');
      err.exitCode = 2;
      throw err;
    }
    return '';
  };

  const summary = await reconcileAccounts(db, system, now);
  assert.deepEqual(summary, { expired: 1, quota_exhausted: 0, missing: 2, errors: 0 });
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].params, ['expired', 101]);
});

test('reconciler re-checks offline lease inside withMutex and skips usermod -L if Auspex recovered concurrently', async () => {
  const security = require('./backend-security');
  const prevUrl = process.env.AUSPEX_SYNC_URL;
  const prevTok = process.env.AUSPEX_NODE_TOKEN;
  process.env.AUSPEX_SYNC_URL = 'wss://sync.joif.invalid/ws/node';
  process.env.AUSPEX_NODE_TOKEN = 'test-token-recheck-lease';
  try {
    const now = Date.parse('2026-12-07T12:00:00Z');
    const config = new Map([
      ['auspex_lease_expired', '1'],
      ['auspex_auth_lease_expires_at', String(now - 5000)]
    ]);
    const cmds = [];
    const db = {
      async getConfig(k, def = '0') { return config.has(k) ? config.get(k) : def; },
      async query(sql) {
        if (sql.startsWith('SELECT')) {
          return {
            rows: [{
              id: 55,
              username: 'lease_race_user',
              expiration_date: '2099-01-01T00:00:00Z',
              expires_at_ms: now + 86400000,
              status: 'active',
              bytes_used: 0,
              data_limit_bytes: 0
            }]
          };
        }
        return { rowCount: 1 };
      }
    };
    const system = async (cmd, args) => {
      cmds.push([cmd, ...args].join(' '));
      if (cmd === 'getent') return 'lease_race_user:x:1010:1010::/home/lease_race_user:/bin/false';
      return '';
    };

    let releaseLock;
    const holder = security.linuxMutex(async () => {
      await new Promise((resolve) => { releaseLock = resolve; });
      // Auspex recupera el lease mientras reconcileAccounts esperaba por withMutex
      config.set('auspex_lease_expired', '0');
      config.set('auspex_auth_lease_expires_at', String(now + 60000));
    });

    const reconcilePromise = reconcileAccounts(db, system, now);
    await new Promise((r) => setTimeout(r, 20));
    releaseLock();
    await holder;
    const summary = await reconcilePromise;

    assert.deepEqual(summary, { expired: 0, quota_exhausted: 0, missing: 0, errors: 0 });
    assert.ok(!cmds.some((c) => c.includes('usermod -L')), 'No debe ejecutar usermod -L tras recuperación concurrente del lease');
  } finally {
    if (prevUrl === undefined) delete process.env.AUSPEX_SYNC_URL;
    else process.env.AUSPEX_SYNC_URL = prevUrl;
    if (prevTok === undefined) delete process.env.AUSPEX_NODE_TOKEN;
    else process.env.AUSPEX_NODE_TOKEN = prevTok;
  }
});

test('reconciler lockedCache avoids repeated sudo locks and clears entry when account becomes active', async () => {
  const now = Date.parse('2026-12-07T12:00:00Z');
  const row = {
    id: 77,
    username: 'cached_revoked',
    expiration_date: '2099-01-01T00:00:00Z',
    expires_at_ms: now + 86400000,
    status: 'revoked',
    bytes_used: 0,
    data_limit_bytes: 0
  };
  let sudoCount = 0;
  const db = {
    async query(sql) {
      if (sql.startsWith('SELECT')) return { rows: [{ ...row }] };
      return { rowCount: 1 };
    }
  };
  const system = async (cmd) => {
    if (cmd === 'getent') return 'cached_revoked:x:1020:1020::/:/bin/false';
    if (cmd === 'sudo') sudoCount++;
    return '';
  };

  const cache = new Set();
  await reconcileAccounts(db, system, now, cache);
  const firstCount = sudoCount;
  assert.ok(firstCount >= 2);
  assert.equal(cache.has('cached_revoked'), true);

  // Segunda pasada con la cuenta aún bloqueada -> 0 comandos sudo adicionales
  await reconcileAccounts(db, system, now, cache);
  assert.equal(sudoCount, firstCount);

  // Cuenta vuelve a active -> se limpia cache
  row.status = 'active';
  await reconcileAccounts(db, system, now, cache);
  assert.equal(cache.has('cached_revoked'), false);
  assert.equal(sudoCount, firstCount);

  // Si vuelve a revoked, vuelve a ejecutar bloqueo Linux
  row.status = 'revoked';
  await reconcileAccounts(db, system, now, cache);
  assert.ok(sudoCount > firstCount);
});
