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

  const seatUser = security.deriveSeatUsername('seat_9f3a1c2b8d4e');
  assert.match(seatUser, /^v_[0-9a-f]{24}$/);
  assert.equal(seatUser.length, 26);
  assert.equal(security.linuxName(seatUser), seatUser);
  assert.equal(security.deriveSeatUsername(seatUser), seatUser);

  assert.equal(security.isSha512Crypt(SAMPLE_SHA512), true);
  assert.equal(security.isSha512Crypt('plaintext123'), false);

  const now = Date.parse('2026-11-29T12:00:00Z');
  const in45Min = now + 45 * 60 * 1000;
  const chageShort = security.computeChageDate(in45Min, now);
  assert.ok(Date.parse(chageShort + 'T00:00:00Z') >= now + 2 * 86400000);

  // Lease offline configurable por tier y AUSPEX_MAX_OFFLINE_SEC
  assert.equal(security.getMaxOfflineMs({ AUSPEX_NODE_TIER: 'FREE' }), 900 * 1000);
  assert.equal(security.getMaxOfflineMs({ AUSPEX_NODE_TIER: 'ALL' }), 1800 * 1000);
  assert.equal(security.getMaxOfflineMs({ AUSPEX_NODE_TIER: 'VIP' }), 3600 * 1000);
  assert.equal(security.getMaxOfflineMs({ AUSPEX_MAX_OFFLINE_SEC: '120' }), 120 * 1000);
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

  // 1. DELETE /api/users y mutaciones locales bloqueadas en MANAGED con 403 y 0 escrituras BD
  assert.equal((await call('DELETE /api/users')).statusCode, 403);
  assert.equal((await call('DELETE /api/users/:username')).statusCode, 403);
  assert.equal((await call('POST /api/users/:username/revoke')).statusCode, 403);
  assert.equal((await call('POST /api/users/:username/unlock')).statusCode, 403);
  assert.equal((await call('PATCH /api/users/:username', { body: { max_connections: 2 } })).statusCode, 403);
  assert.equal((await call('POST /api/users/:username/config', { body: { host: 'example.invalid' } })).statusCode, 403);
  assert.equal(queries.length, 0);

  // 2. En STANDALONE, las consultas destructivas se ejecutan y NUNCA usan OR alias = ?
  const saRoutes = new Map();
  const saQueries = [];
  const saApp = {
    use() {},
    listen() {},
    post(r, ...h) { for (const k of [r].flat()) saRoutes.set('POST ' + k, h.at(-1)); },
    patch(r, ...h) { for (const k of [r].flat()) saRoutes.set('PATCH ' + k, h.at(-1)); },
    get(r, ...h) { for (const k of [r].flat()) saRoutes.set('GET ' + k, h.at(-1)); },
    delete(r, ...h) { for (const k of [r].flat()) saRoutes.set('DELETE ' + k, h.at(-1)); }
  };
  const saDb = {
    async query(sql, params) {
      saQueries.push({ sql, params });
      return db.query(sql, params);
    }
  };
  const saDeps = { ...deps, express: () => saApp, './db': saDb };
  saDeps.express.json = () => () => {};
  saDeps.express.static = () => () => {};
  vm.runInNewContext(fs.readFileSync(__dirname + '/server.js', 'utf8'), {
    require: (n) => saDeps[n],
    __dirname,
    process: { platform: 'win32', env: {} },
    console: { log() {}, error() {} },
    setTimeout() {}
  });
  const callSa = async (key, req = {}) => {
    const res = { statusCode: 200, status(n) { this.statusCode = n; return this; }, set() { return this; }, json(b) { this.body = b; return this; } };
    await saRoutes.get(key)({ body: {}, headers: {}, params: { username: 'vip_juan', id: 'vip_juan' }, ...req }, res);
    return res;
  };
  assert.equal((await callSa('POST /api/users/:username/revoke')).statusCode, 200);
  assert.equal((await callSa('POST /api/users/:username/unlock')).statusCode, 200);
  assert.equal((await callSa('PATCH /api/users/:username', { body: { max_connections: 2 } })).statusCode, 200);
  assert.equal((await callSa('DELETE /api/users/:username')).statusCode, 200);
  assert.ok(saQueries.length > 0, 'Debe ejecutar consultas reales en modo STANDALONE');
  for (const q of saQueries) {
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

test('auspex-client WSS end-to-end: SYNC_SNAPSHOT (chpasswd -e), state_hash v2, SYNC_ACK, anti-resurrection, TELEMETRY_ACK, KICK_USER, TRIGGER_UPDATE', async (t) => {
  const nodeToken = 'auspex-token-prod-test-secret-0123456789';
  const serverId = 'br1-vip';
  const fixedNow = Date.parse('2026-11-29T15:00:00Z');
  const futureMs = fixedNow + 3600 * 1000;
  const hwidUser = security.deriveHwidUsername('device-abc-999');
  const seatUser = security.deriveSeatUsername('seat_112233');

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
      if (s.startsWith('SELECT id, user_id, COALESCE(entity_version')) {
        const u = dbUsers.get(String(params[0]).toLowerCase());
        return u ? { rows: [u], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      if (s.startsWith('SELECT username, user_id FROM users')) {
        return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      }
      if (s.startsWith('SELECT username FROM users WHERE status')) {
        const active = [...dbUsers.values()].filter((r) => r.status === 'active');
        return { rows: active, rowCount: active.length };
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
        const [username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, user_id, entity_version, tier, status] = params;
        dbUsers.set(username.toLowerCase(), {
          id: dbUsers.size + 1, username, password, hwid, alias,
          expiration_date, expires_at_ms, max_connections, data_limit_bytes,
          user_id, entity_version, tier, status, bytes_used: 0
        });
        return { rowCount: 1, lastID: dbUsers.size };
      }
      if (s.startsWith('UPDATE users SET password')) {
        const id = params[params.length - 1];
        for (const v of dbUsers.values()) {
          if (v.id === id) {
            v.password = params[0]; v.hwid = params[1]; v.expiration_date = params[2];
            v.expires_at_ms = params[3]; v.max_connections = params[4]; v.data_limit_bytes = params[5];
            v.user_id = params[6]; v.entity_version = params[7]; v.tier = params[8]; v.status = params[9];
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

  let ioTick = 1;
  const collector = security.createTrafficCollector({
    listSessions: async () => [{ user: hwidUser, pid: 4321, etimes: 120 }],
    readProcIo: () => `rchar: ${ioTick * 204800}\nwchar: ${ioTick * 204800}\n`
  });

  const client = createAuspexClient({
    db: mockDb,
    trafficCollector: collector,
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
    telemetryIntervalMs: 60000,
    leaseCheckMs: 60000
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

  // 1. SYNC_SNAPSHOT aplica chpasswd -e en lote, borra rogue_manual y devuelve state_hash v2 idéntico a Auspex
  const snapshotUsers = [{
    user_id: 'hwid:device-abc-999',
    username: hwidUser,
    pass_sha512: SAMPLE_SHA512,
    hwid: 'device-abc-999',
    tier: 'FREE',
    entity_version: 2,
    expires_at_ms: futureMs,
    max_connections: 2,
    quota_bytes: 1073741824,
    status: 'active'
  }];
  const expectedHashV2 = security.computeStateHashV2(nodeToken, snapshotUsers, { syncSeq: 10, leaderEpoch: 5 });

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
  assert.equal(hb.state_hash, expectedHashV2);
  assert.ok(hb.state_hash.startsWith('sha256v2:'));
  assert.deepEqual(hb.unknown_linux_users, []);
  assert.ok(!linuxUsers.has('rogue_manual'));
  assert.ok(linuxUsers.has(hwidUser));
  assert.ok(sysCalls.some((c) => c.args.includes('chpasswd') && c.args.includes('-e') && c.input.includes(SAMPLE_SHA512)));

  // 2. SYNC_DELTA UPSERT emite SYNC_ACK exacto con los 5 pasos persistidos
  const evtActivate = 'evt-activate-seat-001';
  serverSocket.send(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: evtActivate,
    leader_epoch: 5,
    server_time_ms: fixedNow,
    sync_seq: 12,
    user: {
      user_id: 'vip:seat_112233',
      username: seatUser,
      pass_sha512: SAMPLE_SHA512,
      hwid: 'device-vip-new',
      tier: 'VIP',
      entity_version: 3,
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 0,
      status: 'active'
    }
  }));

  await new Promise((resolve) => {
    const wait = () => (receivedFromNode.some((m) => m.type === 'SYNC_ACK' && m.event_id === evtActivate) ? resolve() : setTimeout(wait, 15));
    wait();
  });

  const syncAck = receivedFromNode.find((m) => m.type === 'SYNC_ACK' && m.event_id === evtActivate);
  assert.deepEqual(
    {
      type: syncAck.type,
      event_id: syncAck.event_id,
      node_id: syncAck.node_id,
      leader_epoch: syncAck.leader_epoch,
      sync_seq: syncAck.sync_seq,
      user_id: syncAck.user_id,
      entity_version: syncAck.entity_version,
      applied: syncAck.applied
    },
    {
      type: 'SYNC_ACK',
      event_id: evtActivate,
      node_id: serverId,
      leader_epoch: 5,
      sync_seq: 12,
      user_id: 'vip:seat_112233',
      entity_version: 3,
      applied: true
    }
  );
  assert.equal(dbUsers.get(seatUser)?.user_id, 'vip:seat_112233');
  assert.equal(dbUsers.get(seatUser)?.entity_version, 3);

  // 3. Anti-resurrección: rechaza sync_seq < lastSyncSeq y rechaza entity_version menor (incluso tras DELETE)
  const staleSeqRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'UPSERT', event_id: 'evt-old-seq', leader_epoch: 5, server_time_ms: fixedNow, sync_seq: 11,
    user: { user_id: 'vip:seat_112233', username: seatUser, pass_sha512: SAMPLE_SHA512, entity_version: 4, expires_at_ms: futureMs, status: 'active' }
  }));
  assert.equal(staleSeqRes.ok, false);
  assert.equal(staleSeqRes.reason, 'STALE_SYNC_SEQ');

  const staleVerActive = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'UPSERT', event_id: 'evt-old-ver', leader_epoch: 5, server_time_ms: fixedNow, sync_seq: 13,
    user: { user_id: 'vip:seat_112233', username: seatUser, pass_sha512: SAMPLE_SHA512, entity_version: 2, expires_at_ms: futureMs, status: 'active' }
  }));
  assert.equal(staleVerActive.ok, false);
  assert.equal(staleVerActive.reason, 'STALE_ENTITY_VERSION');

  // Borramos el asiento con DELETE en v4 y comprobamos que un UPSERT rezagado en v3 NO lo resucita
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'DELETE', event_id: 'evt-del-seat', leader_epoch: 5, server_time_ms: fixedNow, sync_seq: 14,
    user: { user_id: 'vip:seat_112233', username: seatUser, entity_version: 4, status: 'DELETED' }
  }));
  assert.equal(dbUsers.has(seatUser), false);

  const resurrectRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'UPSERT', event_id: 'evt-resurrect', leader_epoch: 5, server_time_ms: fixedNow, sync_seq: 15,
    user: { user_id: 'vip:seat_112233', username: seatUser, pass_sha512: SAMPLE_SHA512, entity_version: 3, expires_at_ms: futureMs, status: 'active' }
  }));
  assert.equal(resurrectRes.ok, false);
  assert.equal(resurrectRes.reason, 'STALE_ENTITY_VERSION');
  assert.equal(dbUsers.has(seatUser), false);

  // 4. Rechaza leader_epoch viejo (< 5) y desfase de reloj (> 15s)
  const staleRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'DELETE', leader_epoch: 4, server_time_ms: fixedNow, sync_seq: 16, user: { username: hwidUser }
  }));
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.reason, 'STALE_EPOCH');

  const skewRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA', action: 'DELETE', leader_epoch: 5, server_time_ms: fixedNow + 25000, sync_seq: 16, user: { username: hwidUser }
  }));
  assert.equal(skewRes.ok, false);
  assert.equal(skewRes.reason, 'CLOCK_SKEW');

  // 5. KICK_USER con MULTILOGIN mata el PID exacto SIN lock 5 min; MULTILOGIN_PINGPONG_LOCK sí activa lock temporal de 5 min
  await client.handleMessage(JSON.stringify({
    type: 'KICK_USER', leader_epoch: 5, server_time_ms: fixedNow, username: hwidUser, pid: 4321, reason: 'MULTILOGIN'
  }));
  assert.ok(sysCalls.some((c) => c.args.includes('kill') && c.args.includes('4321')));
  assert.equal(security.isMultiloginLocked(hwidUser, fixedNow + 1000), false);

  await client.handleMessage(JSON.stringify({
    type: 'KICK_USER', leader_epoch: 5, server_time_ms: fixedNow, username: hwidUser, pid: 4321, reason: 'MULTILOGIN_PINGPONG_LOCK'
  }));
  assert.equal(security.isMultiloginLocked(hwidUser, fixedNow + 1000), true);

  // 6. TRIGGER_UPDATE ejecuta estrictamente el actualizador sin argumentos externos
  await client.handleMessage(JSON.stringify({
    type: 'TRIGGER_UPDATE', leader_epoch: 5, server_time_ms: fixedNow, url: 'https://evil.invalid/mal.sh'
  }));
  assert.equal(updateTriggerCount, 1);

  // 7. TELEMETRY con event_id + node_id + node_sequence persistido; NO limpia deltas hasta recibir TELEMETRY_ACK
  await client.sendTelemetry();
  await new Promise((resolve) => {
    const wait = () => (receivedFromNode.some((m) => m.type === 'TELEMETRY') ? resolve() : setTimeout(wait, 15));
    wait();
  });
  const tel = receivedFromNode.find((m) => m.type === 'TELEMETRY');
  assert.ok(typeof tel.event_id === 'string' && tel.event_id.length >= 32);
  assert.equal(tel.node_id, serverId);
  assert.equal(tel.node_sequence, 1);
  assert.deepEqual(tel.events, [{ user_id: 'hwid:device-abc-999', username: hwidUser, bytes_delta: 204800 }]);
  assert.equal(tel.online_connections, 1);
  // Sin TELEMETRY_ACK aún: inFlightTelemetry sigue persistido y deltas siguen retenidos
  assert.equal(collector.peekTelemetryDeltas()[hwidUser], 204800);
  assert.equal(client.getState().inFlightTelemetry.node_sequence, 1);

  // Reenviar mientras sigue sin ACK mantiene exactamente el mismo event_id y node_sequence (idempotencia)
  ioTick = 2; // Nuevos 204800 bytes mientras está in-flight
  await client.sendTelemetry();
  await new Promise((resolve) => {
    const wait = () => (receivedFromNode.filter((m) => m.type === 'TELEMETRY').length >= 2 ? resolve() : setTimeout(wait, 15));
    wait();
  });
  const telRetry = receivedFromNode.filter((m) => m.type === 'TELEMETRY')[1];
  assert.equal(telRetry.event_id, tel.event_id);
  assert.equal(telRetry.node_sequence, 1);

  // Al recibir TELEMETRY_ACK, limpia solo lo confirmado y conserva los bytes nuevos acumulados
  await client.handleMessage(JSON.stringify({
    type: 'TELEMETRY_ACK',
    leader_epoch: 5,
    server_time_ms: fixedNow,
    event_id: tel.event_id,
    node_id: serverId,
    node_sequence: 1,
    applied: true,
    deduplicated: false
  }));
  assert.equal(client.getState().inFlightTelemetry, null);
  assert.equal(collector.peekTelemetryDeltas()[hwidUser], 204800); // Los nuevos 204800 de ioTick=2 siguen intactos para seq 2
});

test('offline lease non-destructive: blocks new proxy logins & usermod -L without pkill, restores on SYNC_SNAPSHOT', async (t) => {
  let simNow = Date.parse('2026-12-01T10:00:00Z');
  const dbUsers = new Map([[
    'v_seat1',
    {
      id: 1, username: 'v_seat1', password: SAMPLE_SHA512, hwid: 'dev1', alias: 'v_seat1',
      expiration_date: '2026-12-10T00:00:00Z', expires_at_ms: simNow + 86400000 * 9,
      max_connections: 1, data_limit_bytes: 0, user_id: 'vip:seat1', entity_version: 1, tier: 'VIP', status: 'active'
    }
  ]]);
  const configMap = new Map([
    ['auspex_last_valid_sync_ms', String(simNow)],
    ['auspex_auth_lease_expires_at', String(simNow + 60000)],
    ['auspex_lease_expired', '0']
  ]);
  const cmds = [];
  const mockDb = {
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username')) return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      if (s.startsWith('SELECT username FROM users WHERE status')) return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      if (s.startsWith('SELECT username, status')) return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      if (s.startsWith('UPDATE users SET')) return { rowCount: 1 };
      return { rows: [], rowCount: 0 };
    }
  };

  const client = createAuspexClient({
    db: mockDb,
    security,
    env: {
      AUSPEX_SYNC_URL: 'ws://127.0.0.1:9',
      AUSPEX_NODE_TOKEN: 'tok-lease',
      AUSPEX_SERVER_ID: 'all-br-01',
      AUSPEX_MAX_OFFLINE_SEC: '60'
    },
    system: async (cmd, args) => { cmds.push([cmd, ...args].join(' ')); return ''; },
    readLinuxUsers: () => ['v_seat1'],
    nowFn: () => simNow
  });
  await client.start();

  // Antes de vencer lease: proxy acepta túnel y lease no está expirado
  const mockSsh = net.createServer((sock) => { sock.on('data', (d) => sock.write(d)); });
  const sshPort = await new Promise((res) => mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port)));
  const proxy = createProxyServer({
    db: mockDb, sshPort, managed: true, proxyIpSecret: 's',
    isLeaseExpired: () => client.isLeaseExpired()
  });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));
  t.after(() => { client.stop(); proxy.close(); mockSsh.close(); });

  // Conectar una sesión activa antes de que venza el lease
  const activeTunnel = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let tunnelBuf = '';
  await new Promise((r) => activeTunnel.on('connect', r));
  activeTunnel.on('data', (d) => { tunnelBuf += d.toString(); });
  activeTunnel.write('GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-HWID: v_seat1\r\n\r\n');
  await new Promise((r) => { const c = () => tunnelBuf.includes('101') ? r() : setTimeout(c, 10); c(); });

  // Avanza el reloj más allá de 60s sin WSS -> vence lease
  simNow += 65000;
  const expired = await client.checkOfflineLease(simNow);
  assert.equal(expired, true);
  assert.ok(cmds.some((c) => c.includes('usermod -L -- v_seat1')));
  assert.ok(!cmds.some((c) => c.includes('pkill') || c.includes('kill')));

  // La sesión SSH/WS que ya estaba abierta SIGUE pasando datos sin cortarse
  activeTunnel.write('KEEP_ALIVE_PING');
  await new Promise((r) => { const c = () => tunnelBuf.includes('KEEP_ALIVE_PING') ? r() : setTimeout(c, 10); c(); });
  activeTunnel.destroy();

  // Un LOGIN NUEVO vía proxy sí es bloqueado con 403
  const newLoginResp = await new Promise((resolve) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('connect', () => c.write('GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'));
    c.on('data', (d) => { out += d.toString(); });
    c.on('close', () => resolve(out));
  });
  assert.ok(newLoginResp.startsWith('HTTP/1.1 403 Forbidden'));

  // Al reconectar y completar SYNC_SNAPSHOT, el lease se limpia y desbloquea usermod -U
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: simNow,
    sync_seq: 5,
    users: [{
      user_id: 'vip:seat1', username: 'v_seat1', pass_sha512: SAMPLE_SHA512,
      tier: 'VIP', entity_version: 1, expires_at_ms: simNow + 86400000, max_connections: 1, quota_bytes: 0, status: 'active'
    }]
  }));
  assert.equal(client.isLeaseExpired(), false);
  assert.ok(cmds.some((c) => c.includes('usermod -U -- v_seat1')));
});

test('ALL node reconciler isolates FREE quota exhaustion without affecting VIP unlimited accounts', async () => {
  const now = Date.parse('2026-12-01T12:00:00Z');
  const updates = [];
  const cmds = [];
  const db = {
    async query(sql, params) {
      if (sql.startsWith('SELECT')) {
        return {
          rows: [
            { id: 1, username: 'h_freeuser12345678901234', tier: 'FREE', expiration_date: '2026-12-05T00:00:00Z', expires_at_ms: now + 86400000, status: 'active', bytes_used: 2048, data_limit_bytes: 1024 },
            { id: 2, username: 'v_vipuser123456789012345', tier: 'VIP', expiration_date: '2026-12-05T00:00:00Z', expires_at_ms: now + 86400000, status: 'active', bytes_used: 99999999, data_limit_bytes: 0 }
          ]
        };
      }
      updates.push({ sql, params });
      return { rowCount: 1 };
    }
  };
  const system = async (cmd, args) => {
    cmds.push([cmd, ...args].join(' '));
    if (cmd === 'getent') return `${args[1]}:x:1010:1010::/:/bin/false`;
    return '';
  };
  const summary = await reconcileAccounts(db, system, now);
  assert.equal(summary.quota_exhausted, 1);
  assert.deepEqual(updates.map((u) => u.params), [['quota_exhausted', 1]]);
  assert.ok(cmds.some((c) => c.includes('pkill -KILL -u h_freeuser12345678901234')));
  assert.ok(!cmds.some((c) => c.includes('v_vipuser123456789012345') && c.includes('usermod')));
});

test('Fase 0 firewall_manager.sh enforces ::ffff:0:0/96, IMDS/DNS port 53 isolation, and joif_tunnels --gid-owner', () => {
  const fw = fs.readFileSync(require('node:path').join(__dirname, 'modules', 'network', 'firewall_manager.sh'), 'utf8');
  assert.ok(fw.includes('::ffff:0:0/96'));
  assert.ok(fw.includes('169.254.169.254/32'));
  assert.ok(fw.includes('joif_tunnels'));
  assert.ok(fw.includes('--gid-owner'));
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

test('SYNC_SNAPSHOT autoritativo actualiza lastSyncSeq hacia abajo (292 -> 1), persiste en SQLite y permite SYNC_DELTA UPSERT con sync_seq 2', async (t) => {
  const fixedNow = 1700000000000;
  const futureMs = fixedNow + 86400000;
  const dbUsers = new Map();
  const configMap = new Map([
    ['auspex_leader_epoch', '5'],
    ['auspex_sync_seq', '292']
  ]);

  const db = {
    async getConfig(k, def) { return configMap.has(k) ? configMap.get(k) : def; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username, COALESCE(bytes_used')) {
        return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      }
      if (s.startsWith('SELECT id, user_id, COALESCE(entity_version')) {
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
      if (s.startsWith('INSERT INTO users')) {
        const [username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, data_limit_bytes, user_id, entity_version, tier, status] = params;
        dbUsers.set(username.toLowerCase(), {
          id: dbUsers.size + 1, username, password, hwid, alias,
          expiration_date, expires_at_ms, max_connections, data_limit_bytes,
          user_id, entity_version, tier, status, bytes_used: 0
        });
        return { rowCount: 1, lastID: dbUsers.size };
      }
      if (s.startsWith('UPDATE users SET password')) {
        const id = params[params.length - 1];
        for (const v of dbUsers.values()) {
          if (v.id === id) {
            v.password = params[0]; v.hwid = params[1]; v.expiration_date = params[2];
            v.expires_at_ms = params[3]; v.max_connections = params[4]; v.data_limit_bytes = params[5];
            v.user_id = params[6]; v.entity_version = params[7]; v.tier = params[8]; v.status = params[9];
          }
        }
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };

  class StubWs {
    constructor() { this.readyState = 1; }
    on() {}
    send() {}
    close() { this.readyState = 3; }
  }

  const client = createAuspexClient({
    db,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-seq', AUSPEX_SERVER_ID: 'vip-cl-01' },
    WebSocketCtor: StubWs,
    readLinuxUsers: () => [],
    system: async () => '',
    nowFn: () => fixedNow
  });
  t.after(() => client.stop());

  await client.start();
  assert.equal(client.getState().lastLeaderEpoch, 5);
  assert.equal(client.getState().lastSyncSeq, 292);

  // 1. SYNC_SNAPSHOT autoritativo del líder actual con sync_seq menor (1 < 292) resetea lastSyncSeq y persiste
  const snapRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 5,
    server_time_ms: fixedNow,
    sync_seq: 1,
    users: []
  }));
  assert.equal(snapRes.ok, true);
  assert.equal(client.getState().lastSyncSeq, 1);
  assert.equal(configMap.get('auspex_sync_seq'), '1');

  // 2. SYNC_DELTA UPSERT posterior con sync_seq: 2 se aplica limpiamente (NO STALE_SYNC_SEQ)
  const deltaRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-after-restart-2',
    leader_epoch: 5,
    server_time_ms: fixedNow,
    sync_seq: 2,
    user: {
      user_id: 'vip:seat_restart_1',
      username: 'v_abcdef0123456789abcdef01',
      pass_sha512: SAMPLE_SHA512,
      tier: 'VIP',
      entity_version: 1,
      expires_at_ms: futureMs,
      max_connections: 1,
      status: 'active'
    }
  }));
  assert.equal(deltaRes.ok, true);
  assert.equal(deltaRes.handled, 'SYNC_DELTA');
  assert.equal(client.getState().lastSyncSeq, 2);
  assert.equal(configMap.get('auspex_sync_seq'), '2');
  assert.equal(dbUsers.has('v_abcdef0123456789abcdef01'), true);

  // 3. Un aumento de leader_epoch (5 -> 6) también resetea lastSyncSeq a 0 antes de aplicar SYNC_DELTA sync_seq: 1
  const newEpochDelta = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-new-epoch-1',
    leader_epoch: 6,
    server_time_ms: fixedNow,
    sync_seq: 1,
    user: {
      user_id: 'vip:seat_restart_1',
      username: 'v_abcdef0123456789abcdef01',
      pass_sha512: SAMPLE_SHA512,
      tier: 'VIP',
      entity_version: 2,
      expires_at_ms: futureMs,
      max_connections: 2,
      status: 'active'
    }
  }));
  assert.equal(newEpochDelta.ok, true);
  assert.equal(client.getState().lastLeaderEpoch, 6);
  assert.equal(client.getState().lastSyncSeq, 1);
  assert.equal(configMap.get('auspex_leader_epoch'), '6');
  assert.equal(configMap.get('auspex_sync_seq'), '1');
});

test('SYNC_DELTA DELETE ignora pkill exitCode 2 (usuario inexistente en /etc/passwd) y completa con ok: true y SYNC_ACK applied: true', async (t) => {
  const fixedNow = 1700000000000;
  const dbUsers = new Map([[
    'v_ghost0123456789abcdef01',
    { id: 1, username: 'v_ghost0123456789abcdef01', user_id: 'vip:ghost', entity_version: 2, status: 'active' }
  ]]);
  const configMap = new Map();
  const sentMessages = [];

  const db = {
    async getConfig(k, def) { return configMap.has(k) ? configMap.get(k) : def; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, user_id, COALESCE(entity_version')) {
        const u = dbUsers.get(String(params[0]).toLowerCase());
        return u ? { rows: [u], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      if (s.startsWith('DELETE FROM users WHERE username')) {
        dbUsers.delete(String(params[0]).toLowerCase());
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };

  class CaptureWs {
    constructor() { this.readyState = 1; }
    on() {}
    send(raw) { sentMessages.push(JSON.parse(raw)); }
    close() { this.readyState = 3; }
  }

  const client = createAuspexClient({
    db,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-del', AUSPEX_SERVER_ID: 'vip-cl-01' },
    WebSocketCtor: CaptureWs,
    readLinuxUsers: () => [],
    system: async (cmd, args) => {
      if (cmd === 'sudo' && args.includes('pkill')) {
        const err = new Error('pkill: invalid user name');
        err.exitCode = 2;
        throw err;
      }
      if (cmd === 'sudo' && args.includes('userdel')) {
        const err = new Error('userdel: user does not exist');
        err.exitCode = 6;
        throw err;
      }
      return '';
    },
    nowFn: () => fixedNow
  });
  t.after(() => client.stop());

  await client.start();

  const res = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'DELETE',
    event_id: 'evt-del-ghost-pkill2',
    leader_epoch: 2,
    server_time_ms: fixedNow,
    sync_seq: 3,
    user: {
      user_id: 'vip:ghost',
      username: 'v_ghost0123456789abcdef01',
      entity_version: 3,
      status: 'DELETED'
    }
  }));

  assert.equal(res.ok, true);
  assert.equal(res.handled, 'SYNC_DELTA');
  assert.equal(dbUsers.has('v_ghost0123456789abcdef01'), false);

  const ack = sentMessages.find((m) => m.type === 'SYNC_ACK' && m.event_id === 'evt-del-ghost-pkill2');
  assert.ok(ack, 'Debe emitir SYNC_ACK');
  assert.equal(ack.applied, true);
  assert.equal(ack.error, undefined);
});

test('VPS-03: TELEMETRY_ACK con applied numérico (applied: 1, deduplicated: false) es aceptado inmediatamente', async (t) => {
  const fixedNow = 1700000000000;
  const configMap = new Map();
  const sent = [];
  const db = {
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query() { return { rows: [{ username: 'v_tel_user', user_id: 'vip:tel1', status: 'active', expiration_date: '2099-01-01T00:00:00Z', expires_at_ms: fixedNow + 86400000 }], rowCount: 1 }; }
  };
  const collector = security.createTrafficCollector({
    listSessions: async () => [{ user: 'v_tel_user', pid: 9001, etimes: 60 }],
    readProcIo: () => 'rchar: 4096\nwchar: 4096\n'
  });
  class StubWs {
    constructor() { this.readyState = 1; }
    on() {}
    send(raw) { sent.push(JSON.parse(raw)); }
    close() { this.readyState = 3; }
  }
  const client = createAuspexClient({
    db,
    trafficCollector: collector,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-tel', AUSPEX_SERVER_ID: 'vip-br-02' },
    WebSocketCtor: StubWs,
    readLinuxUsers: () => ['v_tel_user'],
    system: async () => '',
    nowFn: () => fixedNow
  });
  t.after(() => client.stop());
  await client.start();

  await client.sendTelemetry();
  const tel = sent.find((m) => m.type === 'TELEMETRY');
  assert.ok(tel);
  assert.ok(client.getState().inFlightTelemetry);

  const ackRes = await client.handleMessage(JSON.stringify({
    type: 'TELEMETRY_ACK',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    event_id: tel.event_id,
    node_id: 'vip-br-02',
    node_sequence: tel.node_sequence,
    applied: 1,
    deduplicated: false
  }));
  assert.equal(ackRes.ok, true);
  assert.equal(ackRes.handled, 'TELEMETRY_ACK');
  assert.equal(client.getState().inFlightTelemetry, null);
  assert.deepEqual(collector.peekTelemetryDeltas(), {});
});

test('VPS-06 & VPS-07: dos SYNC_DELTA concurrentes para el mismo usuario contra SQLite real no producen SQLITE_CONSTRAINT y KICK_USER persiste multilogin_locked_until_ms', async (t) => {
  const os = require('node:os');
  const path = require('node:path');
  const sqlite3 = require('sqlite3');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-vps06-'));
  const sqliteFile = path.join(dir, 'test.sqlite');
  const rawDb = new sqlite3.Database(sqliteFile);
  const runSql = (sql, params = []) => new Promise((resolve, reject) => {
    if (sql.trim().toUpperCase().startsWith('SELECT')) {
      rawDb.all(sql, params, (err, rows) => (err ? reject(err) : resolve({ rows, rowCount: rows.length })));
    } else {
      rawDb.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ changes: this.changes, lastID: this.lastID, rowCount: this.changes });
      });
    }
  });
  await runSql(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      hwid TEXT,
      alias TEXT,
      expiration_date TEXT NOT NULL,
      expires_at_ms INTEGER DEFAULT 0,
      max_connections INTEGER DEFAULT 1,
      bytes_used INTEGER DEFAULT 0,
      data_limit_bytes INTEGER DEFAULT 0,
      user_id TEXT,
      entity_version INTEGER DEFAULT 1,
      tier TEXT DEFAULT 'VIP',
      multilogin_locked_until_ms INTEGER DEFAULT 0,
      status TEXT DEFAULT 'active'
    )
  `);
  const configMap = new Map();
  const realDb = {
    query: runSql,
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); }
  };

  t.after(async () => {
    client.stop();
    security.clearMultiloginLock('v_race0123456789abcdef01');
    await new Promise((resolve) => rawDb.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const fixedNow = 1700000000000;
  const futureMs = fixedNow + 86400000;
  class StubWs {
    constructor() { this.readyState = 1; }
    on() {}
    send() {}
    close() { this.readyState = 3; }
  }
  const client = createAuspexClient({
    db: realDb,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-race', AUSPEX_SERVER_ID: 'vip-cl-02' },
    WebSocketCtor: StubWs,
    readLinuxUsers: () => ['v_race0123456789abcdef01'],
    system: async () => { await new Promise((r) => setTimeout(r, 10)); return ''; },
    nowFn: () => fixedNow
  });
  await client.start();

  // Disparar dos SYNC_DELTA concurrentes para el mismo usuario nuevo
  const delta1 = JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-race-1',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 1,
    user: {
      user_id: 'vip:race1',
      username: 'v_race0123456789abcdef01',
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-RACE',
      tier: 'VIP',
      entity_version: 1,
      expires_at_ms: futureMs,
      max_connections: 1,
      status: 'active'
    }
  });
  const delta2 = JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-race-2',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 2,
    user: {
      user_id: 'vip:race1',
      username: 'v_race0123456789abcdef01',
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-RACE',
      tier: 'VIP',
      entity_version: 2,
      expires_at_ms: futureMs + 3600000,
      max_connections: 2,
      status: 'active'
    }
  });

  const [r1, r2] = await Promise.all([client.handleMessage(delta1), client.handleMessage(delta2)]);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(client.getState().lastSyncSeq, 2);

  const checkRow = await realDb.query('SELECT * FROM users WHERE username = ?', ['v_race0123456789abcdef01']);
  assert.equal(checkRow.rowCount, 1);
  assert.equal(checkRow.rows[0].entity_version, 2);
  assert.equal(checkRow.rows[0].max_connections, 2);

  // VPS-07: KICK_USER MULTILOGIN_PINGPONG_LOCK persiste multilogin_locked_until_ms en SQLite
  await client.handleMessage(JSON.stringify({
    type: 'KICK_USER',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    username: 'v_race0123456789abcdef01',
    reason: 'MULTILOGIN_PINGPONG_LOCK',
    lock_duration_ms: 180000
  }));
  const lockedRow = await realDb.query('SELECT multilogin_locked_until_ms FROM users WHERE username = ?', ['v_race0123456789abcdef01']);
  assert.equal(lockedRow.rows[0].multilogin_locked_until_ms, fixedNow + 180000);

  // Nuevo SYNC_DELTA con entity_version mayor (rebind) limpia multilogin_locked_until_ms = 0
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-race-3',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 3,
    user: {
      user_id: 'vip:race1',
      username: 'v_race0123456789abcdef01',
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-RACE-NEW',
      tier: 'VIP',
      entity_version: 3,
      expires_at_ms: futureMs + 3600000,
      max_connections: 2,
      status: 'active'
    }
  }));
  const unlockedRow = await realDb.query('SELECT multilogin_locked_until_ms FROM users WHERE username = ?', ['v_race0123456789abcdef01']);
  assert.equal(unlockedRow.rows[0].multilogin_locked_until_ms, 0);
});

test('VPS-08: quota_exhausted no dispara unknown_linux_users ni bucle usermod -U en SYNC_SNAPSHOT con misma cuota', async (t) => {
  const fixedNow = 1700000000000;
  const futureMs = fixedNow + 86400000;
  const dbUsers = new Map([[
    'h_freequota01234567890123',
    {
      id: 1,
      username: 'h_freequota01234567890123',
      password: SAMPLE_SHA512,
      hwid: 'dev-free-q',
      expiration_date: new Date(futureMs).toISOString(),
      expires_at_ms: futureMs,
      max_connections: 1,
      bytes_used: 2048,
      data_limit_bytes: 1024,
      user_id: 'free:q1',
      entity_version: 1,
      tier: 'FREE',
      status: 'quota_exhausted'
    }
  ]]);
  const configMap = new Map();
  const sysCalls = [];
  const db = {
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username, COALESCE(bytes_used') || s.startsWith('SELECT username, expiration_date')) {
        return { rows: [...dbUsers.values()], rowCount: dbUsers.size };
      }
      if (s.startsWith('UPDATE users SET password')) {
        const u = dbUsers.get('h_freequota01234567890123');
        u.data_limit_bytes = params[5];
        u.status = params[9];
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };
  const client = createAuspexClient({
    db,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-q', AUSPEX_SERVER_ID: 'all-br-01' },
    readLinuxUsers: () => ['h_freequota01234567890123'],
    system: async (cmd, args) => { sysCalls.push([cmd, ...args].join(' ')); return ''; },
    nowFn: () => fixedNow
  });
  t.after(() => client.stop());

  // 1. Integridad local no reporta quota_exhausted como unknown_linux_users y stateHash coincide 100% con computeStateHashV2 de Auspex (ACTIVE)
  const integrity = await client.computeIntegritySnapshot();
  assert.deepEqual(integrity.unknownLinuxUsers, []);
  assert.equal(integrity.activeCount, 1);
  const expectedAuspexHash = security.computeStateHashV2(
    'tok-q',
    [{
      username: 'h_freequota01234567890123',
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 1024,
      entity_version: 1,
      status: 'ACTIVE'
    }],
    { syncSeq: 0, leaderEpoch: 0 }
  );
  assert.equal(integrity.stateHash, expectedAuspexHash);

  // 2. SYNC_SNAPSHOT con misma cuota (1024) NO desbloquea con usermod -U y preserva status quota_exhausted
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 1,
    users: [{
      user_id: 'free:q1',
      username: 'h_freequota01234567890123',
      pass_sha512: SAMPLE_SHA512,
      tier: 'FREE',
      entity_version: 1,
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 1024,
      status: 'active'
    }]
  }));
  assert.ok(!sysCalls.some((c) => c.includes('usermod -U')), 'No debe ejecutar usermod -U cuando la cuota sigue agotada');
  assert.equal(dbUsers.get('h_freequota01234567890123').status, 'quota_exhausted');

  // 3. SYNC_SNAPSHOT con cuota aumentada (4096 > 2048) sí desbloquea y restaura status active
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 2,
    users: [{
      user_id: 'free:q1',
      username: 'h_freequota01234567890123',
      pass_sha512: SAMPLE_SHA512,
      tier: 'FREE',
      entity_version: 2,
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 4096,
      status: 'active'
    }]
  }));
  assert.ok(sysCalls.some((c) => c.includes('usermod -U')));
  assert.equal(dbUsers.get('h_freequota01234567890123').status, 'active');
});

test('VPS-12: timeout de pong dispara ws.terminate() y pong no limpia auspex_lease_expired si lease ya expiró', async (t) => {
  const { EventEmitter } = require('node:events');
  const fixedNow = 1700000000000;
  const configMap = new Map([
    ['auspex_last_valid_sync_ms', String(fixedNow - 120000)],
    ['auspex_auth_lease_expires_at', String(fixedNow - 60000)],
    ['auspex_lease_expired', '1']
  ]);
  const db = {
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query() { return { rows: [], rowCount: 0 }; }
  };

  const createdSockets = [];
  class ZombieWs extends EventEmitter {
    constructor(url) {
      super();
      this.url = url;
      this.readyState = 1;
      this.pingCount = 0;
      this.terminated = false;
      createdSockets.push(this);
      setImmediate(() => this.emit('open'));
    }
    ping() { this.pingCount++; }
    send() {}
    terminate() {
      this.terminated = true;
      this.readyState = 3;
      this.emit('close', 1006);
    }
    close() { this.readyState = 3; }
  }

  const client = createAuspexClient({
    db,
    env: {
      AUSPEX_SYNC_URL: 'wss://primary.joif.invalid/ws/node',
      AUSPEX_STANDBY_URL: 'wss://standby.joif.invalid/ws/node',
      AUSPEX_NODE_TOKEN: 'tok-pong',
      AUSPEX_SERVER_ID: 'vip-br-pong',
      AUSPEX_MAX_OFFLINE_SEC: '60'
    },
    WebSocketCtor: ZombieWs,
    readLinuxUsers: () => [],
    system: async () => '',
    nowFn: () => fixedNow,
    pingIntervalMs: 30,
    heartbeatIntervalMs: 60000,
    presenceCheckMs: 60000,
    telemetryIntervalMs: 60000,
    leaseCheckMs: 60000
  });
  t.after(() => client.stop());

  await client.start();
  await new Promise((r) => setTimeout(r, 15));
  const sock = createdSockets[0];
  assert.ok(sock);

  // 1. Un pong mientras leaseExpired === true NO debe limpiar auspex_lease_expired en SQLite
  sock.emit('pong');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(client.isLeaseExpired(), true);
  assert.equal(configMap.get('auspex_lease_expired'), '1');

  // 2. Sin responder pong al siguiente ciclo de pingTimer, el socket zombi es terminado con ws.terminate()
  await new Promise((resolve, reject) => {
    const deadline = Date.now() + 500;
    const wait = () => {
      if (sock.terminated) return resolve();
      if (Date.now() > deadline) return reject(new Error('ws.terminate() no se disparó ante timeout de pong'));
      setTimeout(wait, 10);
    };
    wait();
  });
  assert.equal(sock.terminated, true);
  assert.ok(sock.pingCount >= 1);
});

test('Regresión Auspex: SYNC_DELTA UPSERT preserva quota_exhausted, handleTelemetryAck rechaza event_id discrepante y SYNC_SNAPSHOT sin array users no borra usuarios', async (t) => {
  const fixedNow = 1700000000000;
  const configMap = new Map();
  const sysCalls = [];
  const dbRows = new Map([
    ['v_quota_user', {
      id: 1,
      user_id: 'vip:quota1',
      entity_version: 2,
      username: 'v_quota_user',
      status: 'quota_exhausted',
      bytes_used: 5000,
      data_limit_bytes: 5000
    }]
  ]);
  const db = {
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, user_id')) {
        const row = dbRows.get(params[0]);
        return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
      }
      if (s.startsWith('INSERT INTO users')) {
        const [username, , , , , , , dataLimitBytes, userId, entityVersion, , status] = params;
        const prev = dbRows.get(username) || { id: 1, bytes_used: 0 };
        dbRows.set(username, { ...prev, username, user_id: userId, entity_version: entityVersion, data_limit_bytes: dataLimitBytes, status });
        return { rows: [], rowCount: 1 };
      }
      if (s.startsWith('DELETE FROM users')) {
        dbRows.clear();
        return { rows: [], rowCount: 1 };
      }
      return { rows: Array.from(dbRows.values()), rowCount: dbRows.size };
    }
  };
  const collector = security.createTrafficCollector({
    listSessions: async () => [{ user: 'v_quota_user', pid: 7777, etimes: 30 }],
    readProcIo: () => 'rchar: 1024\nwchar: 1024\n'
  });
  const sent = [];
  class StubWs {
    constructor() { this.readyState = 1; }
    on() {}
    send(raw) { sent.push(JSON.parse(raw)); }
    close() { this.readyState = 3; }
  }
  const client = createAuspexClient({
    db,
    trafficCollector: collector,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-reg', AUSPEX_SERVER_ID: 'vip-reg-01' },
    WebSocketCtor: StubWs,
    readLinuxUsers: () => ['v_quota_user'],
    system: async (cmd, args) => {
      sysCalls.push({ cmd, args });
      return '';
    },
    nowFn: () => fixedNow
  });
  t.after(() => client.stop());
  await client.start();

  // 1. SYNC_DELTA UPSERT con misma cuota no desbloquea (no usermod -U) y mantiene status = 'quota_exhausted'
  const deltaRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-quota-preserve',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 1,
    user: {
      user_id: 'vip:quota1',
      username: 'v_quota_user',
      pass_sha512: '$6$saltsalt$12345678901234567890123456789012345678901234567890123456789012345678901234567890123456',
      expires_at_ms: fixedNow + 86400000,
      max_connections: 1,
      quota_bytes: 5000,
      status: 'active',
      entity_version: 3
    }
  }));
  assert.equal(deltaRes.ok, true);
  assert.equal(dbRows.get('v_quota_user').status, 'quota_exhausted');
  assert.equal(sysCalls.some((c) => c.args.includes('usermod') && c.args.includes('-U')), false);

  // 2. handleTelemetryAck rechaza event_id discrepante aunque node_sequence coincida
  await client.sendTelemetry();
  const tel = sent.find((m) => m.type === 'TELEMETRY');
  assert.ok(tel);
  const badAck = await client.handleMessage(JSON.stringify({
    type: 'TELEMETRY_ACK',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    event_id: 'wrong-event-id',
    node_id: 'vip-reg-01',
    node_sequence: tel.node_sequence,
    applied: 1
  }));
  assert.equal(badAck.ok, false);
  assert.equal(badAck.reason, 'MISMATCHED_TELEMETRY_ACK');
  assert.ok(client.getState().inFlightTelemetry, 'inFlightTelemetry no debe limpiarse ante ACK discrepante');

  // 3. SYNC_SNAPSHOT malformado sin array users es rechazado sin borrar usuarios locales
  const badSnap = await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 2,
    users: null
  }));
  assert.equal(badSnap.ok, false);
  assert.equal(badSnap.reason, 'INVALID_SNAPSHOT_USERS');
  assert.equal(dbRows.has('v_quota_user'), true, 'SYNC_SNAPSHOT malformado no debe borrar usuarios locales');
});

test('SYNC_DELTA recovery after leaseExpired unlocks all active Linux accounts, not only the delta user', async (t) => {
  let simNow = Date.parse('2026-12-06T12:00:00Z');
  const meta = new Map([['auspex_leader_epoch', '1'], ['auspex_sync_seq', '1']]);
  const dbRows = new Map([
    ['v_user1', {
      id: 1, user_id: 'u1', entity_version: 1, username: 'v_user1',
      password: SAMPLE_SHA512, hwid: null, alias: 'v_user1',
      expiration_date: new Date(simNow + 86400000).toISOString(), expires_at_ms: simNow + 86400000,
      max_connections: 1, bytes_used: 0, data_limit_bytes: 0, tier: 'VIP', status: 'active'
    }],
    ['v_user2', {
      id: 2, user_id: 'u2', entity_version: 1, username: 'v_user2',
      password: SAMPLE_SHA512, hwid: null, alias: 'v_user2',
      expiration_date: new Date(simNow + 86400000).toISOString(), expires_at_ms: simNow + 86400000,
      max_connections: 1, bytes_used: 0, data_limit_bytes: 0, tier: 'VIP', status: 'active'
    }]
  ]);
  const cmds = [];
  const db = {
    async getConfig(k, def = '') { return meta.has(k) ? meta.get(k) : def; },
    async setConfig(k, v) { meta.set(k, String(v)); },
    async query(sql, params = []) {
      const s = sql.trim().toUpperCase();
      if (s.startsWith('SELECT USERNAME FROM USERS WHERE STATUS = \'ACTIVE\'')) {
        return { rows: [...dbRows.values()].filter((r) => r.status === 'active').map((r) => ({ username: r.username })), rowCount: 2 };
      }
      if (s.startsWith('SELECT ID, USER_ID')) {
        const key = String(params[0] || '').toLowerCase();
        const found = [...dbRows.values()].find((r) => r.username.toLowerCase() === key);
        return found ? { rows: [found], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      if (s.startsWith('SELECT USERNAME, EXPIRES_AT_MS')) {
        return { rows: [...dbRows.values()], rowCount: dbRows.size };
      }
      if (s.startsWith('INSERT INTO USERS')) {
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };
  const client = createAuspexClient({
    db,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:9/ws/node', AUSPEX_NODE_TOKEN: 't'.repeat(32), AUSPEX_MAX_OFFLINE_SEC: '60' },
    system: async (cmd, args) => { cmds.push([cmd, ...args].join(' ')); return ''; },
    readLinuxUsers: () => ['v_user1', 'v_user2'],
    nowFn: () => simNow
  });
  t.after(() => client.stop());
  await client.start();
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: simNow,
    sync_seq: 1,
    users: [
      { user_id: 'u1', username: 'v_user1', pass_sha512: SAMPLE_SHA512, tier: 'VIP', entity_version: 1, expires_at_ms: simNow + 86400000, max_connections: 1, quota_bytes: 0, status: 'active' },
      { user_id: 'u2', username: 'v_user2', pass_sha512: SAMPLE_SHA512, tier: 'VIP', entity_version: 1, expires_at_ms: simNow + 86400000, max_connections: 1, quota_bytes: 0, status: 'active' }
    ]
  }));
  cmds.length = 0;

  simNow += 65000;
  assert.equal(await client.checkOfflineLease(simNow), true);
  assert.ok(cmds.some((c) => c.includes('usermod -L -- v_user1')));
  assert.ok(cmds.some((c) => c.includes('usermod -L -- v_user2')));
  cmds.length = 0;

  // Llega SYNC_DELTA para v_user1 tras corte offline -> debe desbloquear v_user1 Y v_user2
  const deltaRes = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-recover-all',
    leader_epoch: 1,
    server_time_ms: simNow,
    sync_seq: 2,
    user: {
      user_id: 'u1', username: 'v_user1', pass_sha512: SAMPLE_SHA512,
      tier: 'VIP', entity_version: 2, expires_at_ms: simNow + 86400000, max_connections: 1, quota_bytes: 0, status: 'active'
    }
  }));
  assert.equal(deltaRes.ok, true);
  assert.equal(client.isLeaseExpired(), false);
  assert.ok(cmds.some((c) => c.includes('usermod -U -- v_user1')));
  assert.ok(cmds.some((c) => c.includes('usermod -U -- v_user2')), 'Debe desbloquear tambien al resto de usuarios active tras leaseExpired');
});

test('SYNC_DELTA con username inválido emite SYNC_ACK applied:false y SYNC_SNAPSHOT desbloquea multilogin_locked_until_ms al subir entity_version', async (t) => {
  const os = require('node:os');
  const path = require('node:path');
  const sqlite3 = require('sqlite3');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-snap-unlock-'));
  const sqliteFile = path.join(dir, 'test.sqlite');
  const rawDb = new sqlite3.Database(sqliteFile);
  const runSql = (sql, params = []) => new Promise((resolve, reject) => {
    if (sql.trim().toUpperCase().startsWith('SELECT')) {
      rawDb.all(sql, params, (err, rows) => (err ? reject(err) : resolve({ rows, rowCount: rows.length })));
    } else {
      rawDb.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ changes: this.changes, lastID: this.lastID, rowCount: this.changes });
      });
    }
  });
  await runSql(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      hwid TEXT,
      alias TEXT,
      expiration_date TEXT NOT NULL,
      expires_at_ms INTEGER DEFAULT 0,
      max_connections INTEGER DEFAULT 1,
      bytes_used INTEGER DEFAULT 0,
      data_limit_bytes INTEGER DEFAULT 0,
      user_id TEXT,
      entity_version INTEGER DEFAULT 1,
      tier TEXT DEFAULT 'VIP',
      multilogin_locked_until_ms INTEGER DEFAULT 0,
      status TEXT DEFAULT 'active'
    )
  `);

  const fixedNow = 1700000000000;
  const futureMs = fixedNow + 86400000;
  const uname = 'v_snaplock0123456789abcd';
  await runSql(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, user_id, entity_version, tier, multilogin_locked_until_ms, status) VALUES (?, ?, ?, ?, ?, ?, 1, ?, 2, 'VIP', ?, 'active')",
    [uname, SAMPLE_SHA512, 'HWID-SNAP-1', uname, new Date(futureMs).toISOString(), futureMs, 'vip:snaplock', fixedNow + 300000]
  );
  security.setMultiloginLock(uname, 300000, fixedNow);

  const configMap = new Map();
  const realDb = {
    query: runSql,
    async getConfig(k, d) { return configMap.has(k) ? configMap.get(k) : d; },
    async setConfig(k, v) { configMap.set(k, String(v)); }
  };
  const sent = [];
  class CaptureWs {
    constructor() { this.readyState = 1; }
    on() {}
    send(raw) { sent.push(JSON.parse(raw)); }
    close() { this.readyState = 3; }
  }

  let releaseUpdate;
  let updateStarted = false;
  const client = createAuspexClient({
    db: realDb,
    env: { AUSPEX_SYNC_URL: 'ws://127.0.0.1:1', AUSPEX_NODE_TOKEN: 'tok-snaplock', AUSPEX_SERVER_ID: 'vip-cl-03' },
    WebSocketCtor: CaptureWs,
    readLinuxUsers: () => [uname],
    system: async () => '',
    execUpdate: () => new Promise((resolve) => {
      updateStarted = true;
      releaseUpdate = resolve;
    }),
    nowFn: () => fixedNow
  });
  t.after(async () => {
    if (releaseUpdate) releaseUpdate();
    client.stop();
    security.clearMultiloginLock(uname);
    await new Promise((resolve) => rawDb.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await client.start();

  // 1. SYNC_DELTA con username inválido emite SYNC_ACK applied:false
  await assert.rejects(
    () => client.handleMessage(JSON.stringify({
      type: 'SYNC_DELTA',
      action: 'UPSERT',
      event_id: 'evt-bad-uname',
      leader_epoch: 1,
      server_time_ms: fixedNow,
      sync_seq: 1,
      user: {
        user_id: 'vip:bad',
        username: 'bad;rm -rf /',
        pass_sha512: SAMPLE_SHA512,
        entity_version: 1,
        expires_at_ms: futureMs,
        status: 'active'
      }
    })),
    /Nombre de cuenta Linux inválido/
  );
  const badAck = sent.find((m) => m.type === 'SYNC_ACK' && m.event_id === 'evt-bad-uname');
  assert.ok(badAck, 'Debe emitir SYNC_ACK para username inválido');
  assert.equal(badAck.applied, false);
  assert.equal(badAck.user_id, 'vip:bad');
  assert.match(badAck.error, /Nombre de cuenta Linux inválido/);

  // 2. SYNC_SNAPSHOT con misma entity_version (2) NO limpia el bloqueo multilogin
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 2,
    users: [{
      user_id: 'vip:snaplock',
      username: uname,
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-SNAP-1',
      tier: 'VIP',
      entity_version: 2,
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 0,
      status: 'active'
    }]
  }));
  const stillLockedRow = await realDb.query('SELECT multilogin_locked_until_ms FROM users WHERE username = ?', [uname]);
  assert.equal(stillLockedRow.rows[0].multilogin_locked_until_ms, fixedNow + 300000);
  assert.equal(security.isMultiloginLocked(uname, fixedNow + 1000), true);

  // 3. SYNC_SNAPSHOT con entity_version mayor (3 > 2) limpia multilogin_locked_until_ms = 0 y el bloqueo en RAM
  await client.handleMessage(JSON.stringify({
    type: 'SYNC_SNAPSHOT',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 3,
    users: [{
      user_id: 'vip:snaplock',
      username: uname,
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-SNAP-2',
      tier: 'VIP',
      entity_version: 3,
      expires_at_ms: futureMs,
      max_connections: 1,
      quota_bytes: 0,
      status: 'active'
    }]
  }));
  const unlockedRow = await realDb.query('SELECT multilogin_locked_until_ms, hwid FROM users WHERE username = ?', [uname]);
  assert.equal(unlockedRow.rows[0].multilogin_locked_until_ms, 0);
  assert.equal(unlockedRow.rows[0].hwid, 'HWID-SNAP-2');
  assert.equal(security.isMultiloginLocked(uname, fixedNow + 1000), false);

  // 4. TRIGGER_UPDATE desacoplado no bloquea messageQueue para mensajes posteriores
  const updateRes = await client.handleMessage(JSON.stringify({
    type: 'TRIGGER_UPDATE',
    leader_epoch: 1,
    server_time_ms: fixedNow
  }));
  assert.equal(updateRes.ok, true);
  assert.equal(updateStarted, true);
  const deltaWhileUpdating = await client.handleMessage(JSON.stringify({
    type: 'SYNC_DELTA',
    action: 'UPSERT',
    event_id: 'evt-while-updating',
    leader_epoch: 1,
    server_time_ms: fixedNow,
    sync_seq: 4,
    user: {
      user_id: 'vip:snaplock',
      username: uname,
      pass_sha512: SAMPLE_SHA512,
      hwid: 'HWID-SNAP-3',
      tier: 'VIP',
      entity_version: 4,
      expires_at_ms: futureMs,
      max_connections: 2,
      status: 'active'
    }
  }));
  assert.equal(deltaWhileUpdating.ok, true);
  releaseUpdate();
});
