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

  // 5. KICK_USER con MULTILOGIN mata el PID exacto y activa lock temporal de 5 min
  await client.handleMessage(JSON.stringify({
    type: 'KICK_USER', leader_epoch: 5, server_time_ms: fixedNow, username: hwidUser, pid: 4321, reason: 'MULTILOGIN'
  }));
  assert.ok(sysCalls.some((c) => c.args.includes('kill') && c.args.includes('4321')));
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
