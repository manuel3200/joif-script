'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');
const { WebSocketServer } = require('ws');
const security = require('./backend-security');
const { createProxyServer } = require('./proxy');
const { createAuspexClient } = require('./auspex-client');
const { reconcileAccounts } = require('./account-reconciler');

const SAMPLE_SHA512 = '$6$abcdefghijklmnop$' + 'A'.repeat(86);

test('dual mode detection, h_<24hex> derivation, SHA-512 validation, and +2d chage floor for short accounts', () => {
  assert.equal(security.getOperatingMode({}), 'STANDALONE');
  assert.equal(security.getOperatingMode({ AUSPEX_SYNC_URL: 'wss://sync.joif.net/ws/node' }), 'STANDALONE');
  assert.equal(
    security.getOperatingMode({ AUSPEX_SYNC_URL: 'wss://sync.joif.net/ws/node', AUSPEX_NODE_TOKEN: 'tok-123' }),
    'MANAGED'
  );

  const derived = security.deriveHwidUsername('android-pixel-9-uuid');
  assert.match(derived, /^h_[0-9a-f]{24}$/);
  assert.equal(derived.length, 26);
  assert.equal(security.linuxName(derived), derived);
  assert.equal(security.deriveHwidUsername(derived), derived);

  assert.equal(security.isSha512Crypt(SAMPLE_SHA512), true);
  assert.equal(security.isSha512Crypt('plaintext123'), false);

  const now = Date.parse('2026-11-29T12:00:00Z');
  const in45Min = now + 45 * 60 * 1000;
  const chageShort = security.computeChageDate(in45Min, now);
  assert.ok(Date.parse(chageShort + 'T00:00:00Z') >= now + 2 * 86400000);
});

test('proxy.js in MANAGED mode blocks /api/* and /panel on port 80 while forwarding /check and /health with signed client IP', async (t) => {
  const secret = 'test-proxy-signing-secret-32-chars-minimum';
  let capturedHeaders = '';
  const mockApi = net.createServer((sock) => {
    sock.on('data', (d) => {
      capturedHeaders = d.toString('latin1');
      sock.write('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}');
    });
  });
  const apiPort = await new Promise((res) => mockApi.listen(0, '127.0.0.1', () => res(mockApi.address().port)));
  const proxy = createProxyServer({ apiPort, sshPort: 22, managed: true, proxyIpSecret: secret });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));

  t.after(() => { proxy.close(); mockApi.close(); });

  const sendRaw = (raw) => new Promise((resolve, reject) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('error', reject);
    c.on('connect', () => c.write(raw));
    c.on('data', (d) => { out += d.toString(); if (out.includes('\r\n\r\n')) { c.destroy(); resolve(out); } });
  });

  // 1. Admin /api/users y /panel bloqueados con 403 en modo MANAGED
  const resAdmin = await sendRaw('GET /api/users HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(resAdmin.startsWith('HTTP/1.1 403 Forbidden'));

  const resPanel = await sendRaw('GET /panel/login.html HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(resPanel.startsWith('HTTP/1.1 403 Forbidden'));

  // 2. /check/:id permitido, elimina X-Joif-Client-IP falsificado e inyecta firma HMAC válida
  const resCheck = await sendRaw(
    'GET /check/joif01 HTTP/1.1\r\nHost: node\r\nX-Joif-Client-IP: 9.9.9.9\r\nX-Joif-Client-Sig: fake\r\n\r\n'
  );
  assert.ok(resCheck.startsWith('HTTP/1.1 200 OK'));
  assert.ok(!capturedHeaders.includes('9.9.9.9'));

  const ipMatch = capturedHeaders.match(/X-Joif-Client-IP:\s*([^\r\n]+)/i);
  const tsMatch = capturedHeaders.match(/X-Joif-Client-Ts:\s*([^\r\n]+)/i);
  const sigMatch = capturedHeaders.match(/X-Joif-Client-Sig:\s*([^\r\n]+)/i);
  assert.ok(ipMatch && tsMatch && sigMatch);
  const verifiedIp = security.verifyProxyClientIp(secret, ipMatch[1].trim(), tsMatch[1].trim(), sigMatch[1].trim());
  assert.equal(verifiedIp, '127.0.0.1');
});

test('server.js blocks DELETE /api/users in MANAGED without HMAC, avoids alias collisions, and returns multilogin_locked on CheckUser', async () => {
  const routes = new Map();
  const queries = [];
  const nodeToken = 'auspex-node-token-super-secret-32chars';
  const app = {
    use() {},
    listen() {},
    post(r, ...h) { for (const k of [r].flat()) routes.set('POST ' + k, h.at(-1)); },
    patch(r, ...h) { for (const k of [r].flat()) routes.set('PATCH ' + k, h.at(-1)); },
    get(r, ...h) { for (const k of [r].flat()) routes.set('GET ' + k, h.at(-1)); },
    delete(r, ...h) { for (const k of [r].flat()) routes.set('DELETE ' + k, h.at(-1)); }
  };
  const db = {
    async query(sql, params) {
      queries.push({ sql, params });
      if (sql.includes('SELECT')) {
        return {
          rowCount: 1,
          rows: [{
            id: 1,
            username: 'vip_juan',
            password: SAMPLE_SHA512,
            hwid: null,
            alias: 'vip_juan',
            expiration_date: '2099-01-01T00:00:00.000Z',
            expires_at_ms: Date.parse('2099-01-01T00:00:00.000Z'),
            max_connections: 1,
            bytes_used: 0,
            data_limit_bytes: 0,
            status: 'active'
          }]
        };
      }
      return { rowCount: 1, rows: [] };
    }
  };
  const deps = {
    express: () => app,
    cors: () => () => {},
    'node:crypto': crypto,
    './db': db,
    path: require('node:path'),
    jsonwebtoken: {},
    dotenv: { config() {} },
    './joif': require('./joif'),
    './account-reconciler': { startReconciler() {} },
    './backend-security': { ...security, sessionSecret: () => 'test-secret-'.repeat(4) }
  };
  deps.express.json = () => () => {};
  deps.express.static = () => () => {};

  vm.runInNewContext(fs.readFileSync(__dirname + '/server.js', 'utf8'), {
    require: (n) => deps[n],
    __dirname,
    process: { platform: 'win32', env: { AUSPEX_SYNC_URL: 'wss://sync.joif.net/ws/node', AUSPEX_NODE_TOKEN: nodeToken } },
    console: { log() {}, error() {} },
    setTimeout() {}
  });

  const call = async (key, req = {}) => {
    const res = { statusCode: 200, status(n) { this.statusCode = n; return this; }, set() { return this; }, json(b) { this.body = b; return this; } };
    await routes.get(key)({ body: {}, headers: {}, params: { username: 'vip_juan', id: 'vip_juan' }, ...req }, res);
    return res;
  };

  // 1. DELETE /api/users sin firma Auspex -> 403 en MANAGED
  assert.equal((await call('DELETE /api/users')).statusCode, 403);

  // 2. Ninguna consulta destructiva usa OR alias = ?
  await call('DELETE /api/users/:username');
  await call('POST /api/users/:username/revoke');
  await call('POST /api/users/:username/unlock');
  await call('PATCH /api/users/:username', { body: { max_connections: 2 } });
  for (const q of queries) {
    assert.ok(!/OR\s+alias\s*=/i.test(q.sql), `Consulta no debe filtrar por alias: ${q.sql}`);
  }

  // 3. Bloqueo temporal MULTILOGIN en RAM -> CheckUser devuelve 403 multilogin_locked
  security.setMultiloginLock('vip_juan', 5 * 60 * 1000);
  const locked = await call('GET /check/:id');
  assert.equal(locked.statusCode, 403);
  assert.equal(locked.body.status, 'multilogin_locked');
  security.clearMultiloginLock('vip_juan');
  assert.equal((await call('GET /check/:id')).statusCode, 200);
});

test('reconciler removes expired Linux account via pkill -KILL + userdel -f using exact expires_at_ms', async () => {
  const now = Date.parse('2026-11-29T12:00:00Z');
  const cmds = [];
  const db = {
    async query(sql) {
      if (sql.startsWith('SELECT')) {
        return {
          rows: [{
            id: 7,
            username: 'free_45m',
            expiration_date: '2026-11-29T11:59:59Z',
            expires_at_ms: now - 1000,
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
    if (cmd === 'getent') return 'free_45m:x:1005:1005::/home/free_45m:/bin/false';
    return '';
  };
  const res = await reconcileAccounts(db, system, now);
  assert.equal(res.expired, 1);
  assert.ok(cmds.some((c) => c.includes('pkill -KILL -u free_45m')));
  assert.ok(cmds.some((c) => c.includes('userdel -f -- free_45m')));
});

test('auspex-client WSS end-to-end: SYNC_SNAPSHOT (chpasswd -e), state_hash match, epoch/skew guards, KICK_USER, TRIGGER_UPDATE, TELEMETRY', async (t) => {
  const nodeToken = 'auspex-token-prod-test-secret-0123456789';
  const serverId = 'br1-vip';
  const fixedNow = Date.parse('2026-11-29T15:00:00Z');
  const futureMs = fixedNow + 3600 * 1000;
  const hwidUser = security.deriveHwidUsername('device-abc-999');

  const linuxUsers = new Set(['rogue_manual']);
  const sysCalls = [];
  const dbUsers = new Map();
  const configMap = new Map();
  let updateTriggerCount = 0;

  const mockDb = {
    async getConfig(k, def) { return configMap.has(k) ? configMap.get(k) : def; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username, COALESCE(bytes_used')) {
        return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      }
      if (s.startsWith('SELECT id FROM users WHERE username')) {
        const u = dbUsers.get(String(params[0]).toLowerCase());
        return u ? { rows: [u], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      if (s.startsWith('SELECT username, expiration_date')) {
        return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      }
      if (s.startsWith('DELETE FROM users WHERE id')) {
        for (const [k, v] of dbUsers.entries()) if (v.id === params[0]) dbUsers.delete(k);
        return { rowCount: 1 };
      }
      if (s.startsWith('DELETE FROM users WHERE username')) {
        dbUsers.delete(String(params[0]).toLowerCase());
        return { rowCount: 1 };
      }
      if (s.startsWith('INSERT INTO users')) {
        const [username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, status] = params;
        dbUsers.set(username.toLowerCase(), {
          id: dbUsers.size + 1, username, password, hwid, alias,
          expiration_date, expires_at_ms, max_connections, data_limit_bytes, status, bytes_used: 0
        });
        return { rowCount: 1, lastID: dbUsers.size };
      }
      if (s.startsWith('UPDATE users SET')) {
        const id = params[params.length - 1];
        for (const v of dbUsers.values()) {
          if (v.id === id) {
            v.password = params[0]; v.hwid = params[1]; v.expiration_date = params[2];
            v.expires_at_ms = params[3]; v.max_connections = params[4]; v.data_limit_bytes = params[5]; v.status = params[6];
          }
        }
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };

  const mockSystem = async (cmd, args, input) => {
    sysCalls.push({ cmd, args, input });
    if (cmd === 'ps') {
      return `${hwidUser} 4321 120 sshd-session: ${hwidUser}\n`;
    }
    if (args.includes('useradd')) linuxUsers.add(args[args.length - 1]);
    if (args.includes('userdel')) linuxUsers.delete(args[args.length - 1]);
    return '';
  };

  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1', path: '/ws/node' });
  const wsPort = await new Promise((res) => wss.once('listening', () => res(wss.address().port)));
  const receivedFromNode = [];
  let connectedHeaders = null;
  let serverSocket = null;

  wss.on('connection', (sock, req) => {
    connectedHeaders = req.headers;
    serverSocket = sock;
    sock.on('message', (raw) => receivedFromNode.push(JSON.parse(String(raw))));
  });

  const mockTraffic = {
    async flushToDb() { return 1; },
    drainTelemetryDeltas() { return { [hwidUser]: 204800 }; }
  };

  const client = createAuspexClient({
    db: mockDb,
    trafficCollector: mockTraffic,
    security,
    env: {
      AUSPEX_SYNC_URL: `ws://127.0.0.1:${wsPort}/ws/node`,
      AUSPEX_NODE_TOKEN: nodeToken,
      AUSPEX_SERVER_ID: serverId
    },
    system: mockSystem,
    readLinuxUsers: () => [...linuxUsers].sort(),
    execUpdate: async () => { updateTriggerCount++; },
    nowFn: () => fixedNow,
    pingIntervalMs: 60000,
    heartbeatIntervalMs: 60000,
    presenceCheckMs: 60000,
    telemetryIntervalMs: 60000
  });

  t.after(() => {
    client.stop();
    wss.close();
    security.clearMultiloginLock(hwidUser);
  });

  await client.start();
  await new Promise((resolve) => {
    const wait = () => (serverSocket ? resolve() : setTimeout(wait, 15));
    wait();
  });

  assert.equal(connectedHeaders['x-auspex-server-id'], serverId);
  assert.equal(connectedHeaders['x-auspex-node-token'], nodeToken);

  // 1. SYNC_SNAPSHOT aplica chpasswd -e en lote, borra rogue_manual y devuelve state_hash idéntico a Auspex
  const snapshotUsers = [{
    username: hwidUser,
    pass_sha512: SAMPLE_SHA512,
    hwid: 'device-abc-999',
    expires_at_ms: futureMs,
    max_connections: 2,
    quota_bytes: 1073741824,
    status: 'active'
  }];
  const expectedHash = security.computeStateHash(nodeToken, snapshotUsers);

  serverSocket.send(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 5,
    server_time_ms: fixedNow,
    sync_seq: 10,
    users: snapshotUsers
  }));

  await new Promise((resolve) => {
    const wait = () => (receivedFromNode.some((m) => m.type === 'HEARTBEAT' && m.sync_seq === 10) ? resolve() : setTimeout(wait, 15));
    wait();
  });

  const hb = receivedFromNode.find((m) => m.type === 'HEARTBEAT' && m.sync_seq === 10);
  assert.equal(hb.state_hash, expectedHash);
  assert.deepEqual(hb.unknown_linux_users, []);
  assert.ok(!linuxUsers.has('rogue_manual'));
  assert.ok(linuxUsers.has(hwidUser));
  assert.ok(sysCalls.some((c) => c.args.includes('chpasswd') && c.args.includes('-e') && c.input.includes(SAMPLE_SHA512)));

  // 2. Rechaza leader_epoch viejo (< 5) y desfase de reloj (> 15s)
  const staleRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'DELETE', leader_epoch: 4, server_time_ms: fixedNow, sync_seq: 11, user: { username: hwidUser }
  }));
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.reason, 'STALE_EPOCH');

  const skewRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'DELETE', leader_epoch: 5, server_time_ms: fixedNow + 25000, sync_seq: 11, user: { username: hwidUser }
  }));
  assert.equal(skewRes.ok, false);
  assert.equal(skewRes.reason, 'CLOCK_SKEW');

  // 3. KICK_USER con MULTILOGIN mata el PID exacto y activa lock temporal de 5 min
  await client.handleMessage(JSON.stringify({
    type: 'KICK_USER', leader_epoch: 5, server_time_ms: fixedNow, username: hwidUser, pid: 4321, reason: 'MULTILOGIN'
  }));
  assert.ok(sysCalls.some((c) => c.args.includes('kill') && c.args.includes('4321')));
  assert.equal(security.isMultiloginLocked(hwidUser, fixedNow + 1000), true);

  // 4. TRIGGER_UPDATE ejecuta estrictamente el actualizador sin argumentos externos
  await client.handleMessage(JSON.stringify({
    type: 'TRIGGER_UPDATE', leader_epoch: 5, server_time_ms: fixedNow, url: 'https://evil.invalid/mal.sh'
  }));
  assert.equal(updateTriggerCount, 1);

  // 5. TELEMETRY envía bytes_delta, online_connections, cpu_pct, ram_pct, script_version, state_hash
  await client.sendTelemetry();
  await new Promise((resolve) => {
    const wait = () => (receivedFromNode.some((m) => m.type === 'TELEMETRY') ? resolve() : setTimeout(wait, 15));
    wait();
  });
  const tel = receivedFromNode.find((m) => m.type === 'TELEMETRY');
  assert.equal(tel.bytes_delta[hwidUser], 204800);
  assert.equal(tel.online_connections, 1);
  assert.equal(tel.state_hash, expectedHash);
});

test('SYNC_SNAPSHOT continúa creando cuentas activas aunque falle userdel en un usuario residual', async () => {
  const dbUsers = new Map();
  const configMap = new Map();
  const db = {
    async getConfig(k, def) { return configMap.has(k) ? configMap.get(k) : def; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username')) return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      if (s.startsWith('SELECT id FROM users')) return { rows: [], rowCount: 0 };
      if (s.startsWith('INSERT INTO users')) {
        dbUsers.set(String(params[0]).toLowerCase(), { id: dbUsers.size + 1, username: params[0] });
        return { rowCount: 1, lastID: dbUsers.size };
      }
      return { rows: [], rowCount: 0 };
    }
  };
  const created = new Set();
  const linuxUsers = new Set(['STUCK_RESIDUAL', 'OLD_OK']);

  const client = createAuspexClient({
    db,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:9', AUSPEX_NODE_TOKEN: 'tok', AUSPEX_SERVER_ID: 'vip-br-01' },
    readLinuxUsers: () => [...linuxUsers],
    system: async (cmd, args) => {
      if (cmd === 'sudo' && args.includes('userdel')) {
        const target = args[args.length - 1];
        if (target === 'STUCK_RESIDUAL') {
          const err = new Error('userdel failed');
          err.exitCode = 12;
          throw err;
        }
        linuxUsers.delete(target);
      }
      if (cmd === 'sudo' && args.includes('useradd')) {
        const target = args[args.length - 1];
        created.add(target);
        linuxUsers.add(target);
      }
      return '';
    },
    nowFn: () => 1700000000000
  });

  const res = await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: 1700000000000,
    sync_seq: 194,
    users: [
      {
        username: 'cliente_vip',
        pass_sha512: SAMPLE_SHA512,
        expires_at_ms: 1700086400000,
        max_connections: 1,
        status: 'active'
      }
    ]
  }));

  assert.equal(res.ok, true);
  assert.equal(linuxUsers.has('OLD_OK'), false);
  assert.equal(created.has('cliente_vip'), true);
});
