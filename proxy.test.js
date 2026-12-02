'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const { createProxyServer, parseTarget, parsePorts } = require('./proxy');

test('parseTarget extracts valid local ports and falls back safely', () => {
  assert.equal(parseTarget('127.0.0.1:22', 22), 22);
  assert.equal(parseTarget('127.0.0.1:143', 22), 143);
  assert.equal(parseTarget('localhost:7300', 22), 7300);
  // Rejects external hosts or forbidden ports
  assert.equal(parseTarget('example.com:22', 22), 22);
  assert.equal(parseTarget('127.0.0.1:8080', 22), 22);
  assert.equal(parseTarget(null, 22), 22);
});

test('proxy forwards HTTP 101 payload to mock SSH server with full bidirectional data', async (t) => {
  // 1. Mock SSH server
  let sshReceived = '';
  const mockSsh = net.createServer((sock) => {
    sock.setNoDelay(true);
    sock.write('SSH-2.0-OpenSSH_9.6p1\r\n');
    sock.on('data', (d) => {
      sshReceived += d.toString();
      if (sshReceived.includes('SSH-2.0-Go')) {
        sock.write('SSH-AUTH-OK\r\n');
      }
    });
  });

  const sshPort = await new Promise((res) => {
    mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port));
  });

  // Mock DB (no HWID needed for general SSH connections)
  const mockDb = { query: async () => ({ rows: [], rowCount: 0 }) };

  const proxy = createProxyServer({ db: mockDb, sshPort });
  const proxyPort = await new Promise((res) => {
    proxy.listen(0, '127.0.0.1', () => res(proxy.address().port));
  });

  t.after(() => {
    proxy.close();
    mockSsh.close();
  });

  // 2. Client connects with HTTP payload
  const client = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let clientBuffer = '';

  const connectedPromise = new Promise((resolve, reject) => {
    client.on('error', reject);
    client.on('data', (chunk) => {
      clientBuffer += chunk.toString();
      if (clientBuffer.includes('SSH-AUTH-OK')) {
        resolve();
      }
    });
  });

  await new Promise((res) => client.on('connect', res));

  // Send payload
  client.write('GET / HTTP/1.1\r\nHost: bug.operator.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');

  // Wait until we see HTTP 101
  await new Promise((res) => {
    const check = () => {
      if (clientBuffer.includes('101 Switching Protocols')) res();
      else setTimeout(check, 10);
    };
    check();
  });

  assert.ok(clientBuffer.includes('HTTP/1.1 101 Switching Protocols'));
  assert.ok(clientBuffer.includes('SSH-2.0-OpenSSH'));

  // Client responds with SSH greeting
  client.write('SSH-2.0-Go\r\n');
  await connectedPromise;

  assert.ok(sshReceived.includes('SSH-2.0-Go'));
  client.destroy();
});

test('proxy forwards pipelined SSH greeting immediately without byte loss', async (t) => {
  let sshGreetingReceived = '';
  const mockSsh = net.createServer((sock) => {
    sock.on('data', (d) => {
      sshGreetingReceived += d.toString();
      if (sshGreetingReceived.includes('SSH-2.0-EarlyClient')) {
        sock.write('SSH-PIPELINE-OK\r\n');
      }
    });
  });

  const sshPort = await new Promise((res) => {
    mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port));
  });

  const mockDb = { query: async () => ({ rows: [], rowCount: 0 }) };
  const proxy = createProxyServer({ db: mockDb, sshPort });
  const proxyPort = await new Promise((res) => {
    proxy.listen(0, '127.0.0.1', () => res(proxy.address().port));
  });

  t.after(() => {
    proxy.close();
    mockSsh.close();
  });

  const client = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let responseData = '';

  const pipelinePromise = new Promise((resolve, reject) => {
    client.on('error', reject);
    client.on('data', (d) => {
      responseData += d.toString();
      if (responseData.includes('SSH-PIPELINE-OK')) resolve();
    });
  });

  await new Promise((res) => client.on('connect', res));

  // Send HTTP header AND SSH greeting in the EXACT SAME PACKET
  client.write(
    'GET / HTTP/1.1\r\nHost: bug.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n' +
    'SSH-2.0-EarlyClient\r\n'
  );

  await pipelinePromise;
  assert.ok(sshGreetingReceived.includes('SSH-2.0-EarlyClient'));
  client.destroy();
});

test('proxy validates HWID against DB: accepts active and rejects invalid/expired', async (t) => {
  const mockSsh = net.createServer((sock) => {
    sock.write('SSH-OK\r\n');
  });

  const sshPort = await new Promise((res) => {
    mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port));
  });

  const mockDb = {
    query: async (sql, params) => {
      const hwid = params[0];
      if (hwid === 'VALID_HWID') {
        return {
          rowCount: 1,
          rows: [{ username: 'active_user', status: 'active', expiration_date: '2099-01-01T00:00:00Z' }]
        };
      }
      if (hwid === 'EXPIRED_HWID') {
        return {
          rowCount: 1,
          rows: [{ username: 'expired_user', status: 'expired', expiration_date: '2020-01-01T00:00:00Z' }]
        };
      }
      return { rowCount: 0, rows: [] };
    }
  };

  const proxy = createProxyServer({ db: mockDb, sshPort });
  const proxyPort = await new Promise((res) => {
    proxy.listen(0, '127.0.0.1', () => res(proxy.address().port));
  });

  t.after(() => {
    proxy.close();
    mockSsh.close();
  });

  // 1. Valid HWID (WebSocket payload -> 101)
  const clientValid = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let validBuf = '';
  await new Promise((res) => clientValid.on('connect', res));
  clientValid.on('data', (d) => { validBuf += d.toString(); });
  clientValid.write('GET / HTTP/1.1\r\nHost: bug.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-HWID: VALID_HWID\r\n\r\n');
  await new Promise((res) => {
    const check = () => { if (validBuf.includes('101 Switching Protocols')) res(); else setTimeout(check, 10); };
    check();
  });
  assert.ok(validBuf.includes('HTTP/1.1 101 Switching Protocols'));
  clientValid.destroy();

  // 1b. Valid HWID (Standard HTTP payload -> 200 Connection Established)
  const clientValid200 = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let validBuf200 = '';
  await new Promise((res) => clientValid200.on('connect', res));
  clientValid200.on('data', (d) => { validBuf200 += d.toString(); });
  clientValid200.write('CONNECT bug.com:80 HTTP/1.1\r\nHost: bug.com\r\nX-HWID: VALID_HWID\r\n\r\n');
  await new Promise((res) => {
    const check = () => { if (validBuf200.includes('200 Connection Established')) res(); else setTimeout(check, 10); };
    check();
  });
  assert.ok(validBuf200.includes('HTTP/1.1 200 Connection Established'));
  clientValid200.destroy();

  // 2. Unknown HWID -> 403
  const clientUnknown = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let unknownBuf = '';
  await new Promise((res) => clientUnknown.on('connect', res));
  clientUnknown.on('data', (d) => { unknownBuf += d.toString(); });
  clientUnknown.write('GET / HTTP/1.1\r\nHost: bug.com\r\nX-HWID: UNKNOWN_HWID\r\n\r\n');
  await new Promise((res) => clientUnknown.on('close', res));
  assert.ok(unknownBuf.includes('403 Forbidden'));
  assert.ok(unknownBuf.includes('Dispositivo no autorizado'));

  // 3. Expired HWID -> 403
  const clientExpired = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let expiredBuf = '';
  await new Promise((res) => clientExpired.on('connect', res));
  clientExpired.on('data', (d) => { expiredBuf += d.toString(); });
  clientExpired.write('GET / HTTP/1.1\r\nHost: bug.com\r\nX-HWID: EXPIRED_HWID\r\n\r\n');
  await new Promise((res) => clientExpired.on('close', res));
  assert.ok(expiredBuf.includes('403 Forbidden'));
  assert.ok(expiredBuf.includes('Cuenta suspendida o expirada'));
});

test('proxy forwards HTTP API requests (/api/ and /check) to local API port', async (t) => {
  const mockApi = net.createServer((sock) => {
    sock.on('data', (d) => {
      const text = d.toString();
      if (text.includes('/api/users') || text.includes('/check')) {
        sock.write('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n["testuser"]');
      }
    });
  });

  const apiPort = await new Promise((res) => {
    mockApi.listen(0, '127.0.0.1', () => res(mockApi.address().port));
  });

  const proxy = createProxyServer({ apiPort, sshPort: 22 });
  const proxyPort = await new Promise((res) => {
    proxy.listen(0, '127.0.0.1', () => res(proxy.address().port));
  });

  t.after(() => {
    proxy.close();
    mockApi.close();
  });

  const client = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let buf = '';
  await new Promise((res) => client.on('connect', res));
  client.on('data', (d) => { buf += d.toString(); });
  client.write('GET /check HTTP/1.1\r\nHost: localhost\r\n\r\n');

  await new Promise((res) => {
    const check = () => { if (buf.includes('["testuser"]')) res(); else setTimeout(check, 10); };
    check();
  });

  assert.ok(buf.startsWith('HTTP/1.1 200 OK'));
  assert.ok(buf.includes('["testuser"]'));
  client.destroy();
});

test('parsePorts parses multi-port lists safely and falls back to [80]', () => {
  assert.deepEqual(parsePorts('80,8080,8880,80'), [80, 8080, 8880]);
  assert.deepEqual(parsePorts('80 2052 invalid 99999'), [80, 2052]);
  assert.deepEqual(parsePorts(''), [80]);
  assert.deepEqual(parsePorts(null), [80]);
});

test('proxy forwards /panel, PATCH /api/ and multiplexes /v2ray without breaking SSH WS', async (t) => {
  const mockApi = net.createServer((sock) => {
    sock.on('data', (d) => {
      const text = d.toString();
      if (text.startsWith('GET /panel/login.html')) {
        sock.write('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>JOIF Panel</title>');
      } else if (text.startsWith('PATCH /api/users/joif01')) {
        sock.write('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"updated":true}');
      }
    });
  });

  const mockV2 = net.createServer((sock) => {
    sock.on('data', (d) => {
      if (d.toString().startsWith('GET /v2ray')) {
        sock.write('HTTP/1.1 101 Switching Protocols\r\nX-Backend: V2Ray\r\n\r\n');
      }
    });
  });

  const apiPort = await new Promise((res) => mockApi.listen(0, '127.0.0.1', () => res(mockApi.address().port)));
  const v2rayPort = await new Promise((res) => mockV2.listen(0, '127.0.0.1', () => res(mockV2.address().port)));
  const proxy = createProxyServer({ apiPort, sshPort: 22, v2rayPort, v2rayPath: '/v2ray' });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));

  t.after(() => {
    proxy.close();
    mockApi.close();
    mockV2.close();
  });

  const sendReq = (raw, expectStr) => new Promise((resolve, reject) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('error', reject);
    c.on('connect', () => c.write(raw));
    c.on('data', (chunk) => {
      out += chunk.toString();
      if (out.includes(expectStr)) { c.destroy(); resolve(out); }
    });
  });

  const panelResp = await sendReq('GET /panel/login.html HTTP/1.1\r\nHost: localhost\r\n\r\n', 'JOIF Panel');
  assert.ok(panelResp.includes('JOIF Panel'));

  const patchResp = await sendReq('PATCH /api/users/joif01 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}', '"updated":true');
  assert.ok(patchResp.includes('"updated":true'));

  const v2Resp = await sendReq('GET /v2ray HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n', 'X-Backend: V2Ray');
  assert.ok(v2Resp.includes('X-Backend: V2Ray'));
});

test('VPS-01: MANAGED mode blocks Keep-Alive 2nd request to /api/users, bare /api/check, and path traversal /health/../login.html', async (t) => {
  const http = require('node:http');
  const receivedPaths = [];
  const receivedConnectionHeaders = [];
  const realHttpApi = http.createServer((req, res) => {
    receivedPaths.push(req.url);
    receivedConnectionHeaders.push(req.headers.connection || '');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  const apiPort = await new Promise((res) => realHttpApi.listen(0, '127.0.0.1', () => res(realHttpApi.address().port)));
  const proxy = createProxyServer({
    apiPort,
    sshPort: 22,
    managed: true,
    proxyIpSecret: 'test-secret-for-vps01-keepalive-32chars'
  });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));
  t.after(() => { proxy.close(); realHttpApi.close(); });

  const sendRaw = (raw) => new Promise((resolve, reject) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('error', reject);
    c.on('connect', () => c.write(raw));
    c.on('data', (d) => { out += d.toString('latin1'); });
    c.on('close', () => resolve(out));
  });

  // 1. Path traversal /health/../login.html, %2e, %2f, \, %00 rechazados antes del router
  for (const badPath of ['/health/../login.html', '/health/%2e%2e/api/users', '/api%2fusers', '/health\\..\\api\\users', '/health%00/api/users']) {
    const resp = await sendRaw(`GET ${badPath} HTTP/1.1\r\nHost: node\r\n\r\n`);
    assert.ok(
      resp.startsWith('HTTP/1.1 400') || resp.startsWith('HTTP/1.1 403'),
      `Ruta maliciosa ${badPath} debe ser bloqueada, recibió: ${resp.slice(0, 60)}`
    );
  }

  // 2. GET /api/check sin :id y rutas URL-encoded (%61%70%69/users, %70anel/) bloqueados con 403 en MANAGED
  const bareApiCheck = await sendRaw('GET /api/check HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(bareApiCheck.startsWith('HTTP/1.1 403 Forbidden'));
  const bareCheck = await sendRaw('GET /check HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(bareCheck.startsWith('HTTP/1.1 403 Forbidden'));

  const encodedApi = await sendRaw('GET /%61%70%69/users HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(encodedApi.startsWith('HTTP/1.1 403 Forbidden'), `Esperaba 403 para /%61%70%69/users, recibió: ${encodedApi.slice(0, 60)}`);
  const encodedPanel = await sendRaw('GET /%70anel/ HTTP/1.1\r\nHost: node\r\n\r\n');
  assert.ok(encodedPanel.startsWith('HTTP/1.1 403 Forbidden'), `Esperaba 403 para /%70anel/, recibió: ${encodedPanel.slice(0, 60)}`);

  // 2b. rewriteBufferWithSignedClientIp descarta bodyPart pipelined en GET/HEAD/OPTIONS pero lo conserva en POST
  const { rewriteBufferWithSignedClientIp } = require('./proxy');
  for (const m of ['GET', 'HEAD', 'OPTIONS']) {
    const raw = Buffer.from(`${m} /health HTTP/1.1\r\nHost: node\r\nConnection: keep-alive\r\n\r\nGET /api/users HTTP/1.1\r\nHost: node\r\n\r\n`, 'latin1');
    const hdrEnd = raw.indexOf('\r\n\r\n');
    const rewritten = rewriteBufferWithSignedClientIp(raw, hdrEnd, 4, '1.2.3.4', 'sec').toString('latin1');
    assert.ok(rewritten.endsWith('\r\n\r\n'), `${m} no debe arrastrar bytes pipelined tras \\r\\n\\r\\n`);
    assert.ok(!rewritten.includes('/api/users'), `${m} no debe contener el segundo request pipelined`);
  }
  const rawPost = Buffer.from('POST /checkUser HTTP/1.1\r\nHost: node\r\nContent-Length: 14\r\n\r\n{"user":"abc"}', 'latin1');
  const postRewritten = rewriteBufferWithSignedClientIp(rawPost, rawPost.indexOf('\r\n\r\n'), 4, '1.2.3.4', 'sec').toString('latin1');
  assert.ok(postRewritten.endsWith('{"user":"abc"}'), 'POST debe conservar su bodyPart');

  // 3. Intento de bypass por HTTP/1.1 Keep-Alive: 1ª petición /health + 2ª petición GET /api/users en el mismo socket
  const keepAliveResp = await sendRaw(
    'GET /health HTTP/1.1\r\nHost: node\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\n\r\n' +
    'GET /api/users HTTP/1.1\r\nHost: node\r\n\r\n'
  );
  assert.ok(keepAliveResp.startsWith('HTTP/1.1 200 OK'));
  assert.ok(keepAliveResp.includes('"/health"'));
  assert.ok(!keepAliveResp.includes('/api/users'));
  assert.deepEqual(receivedPaths, ['/health']);
  assert.equal(receivedConnectionHeaders[0].toLowerCase(), 'close');
});

test('VPS-02 & VPS-07: proxy authorizes multi-seat HWID when at least one row is active and blocks SQLite multilogin_locked_until_ms with empty RAM map', async (t) => {
  const security = require('./backend-security');
  const mockSsh = net.createServer((sock) => sock.write('SSH-MULTI-OK\r\n'));
  const sshPort = await new Promise((res) => mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port)));
  const futureMs = Date.now() + 30 * 86400000;

  const mockDb = {
    query: async (sql, params) => {
      const hwid = params[0];
      if (hwid === 'MULTI_HWID') {
        return {
          rowCount: 2,
          rows: [
            { username: 'v_revoked_seat', status: 'revoked', expiration_date: '2099-01-01T00:00:00Z', expires_at_ms: futureMs, bytes_used: 0, data_limit_bytes: 0, multilogin_locked_until_ms: 0 },
            { username: 'v_active_seat', status: 'active', expiration_date: '2099-01-01T00:00:00Z', expires_at_ms: futureMs, bytes_used: 0, data_limit_bytes: 0, multilogin_locked_until_ms: 0 }
          ]
        };
      }
      if (hwid === 'DB_LOCKED_HWID') {
        return {
          rowCount: 1,
          rows: [
            { username: 'v_db_locked', status: 'active', expiration_date: '2099-01-01T00:00:00Z', expires_at_ms: futureMs, bytes_used: 0, data_limit_bytes: 0, multilogin_locked_until_ms: Date.now() + 120000 }
          ]
        };
      }
      return { rowCount: 0, rows: [] };
    }
  };

  // Asegurar que el Map en RAM esté vacío para v_db_locked
  security.clearMultiloginLock('v_db_locked');

  const proxy = createProxyServer({ db: mockDb, sshPort, managed: true, proxyIpSecret: 'secret-multi-32chars-minimum-value' });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));
  t.after(() => { proxy.close(); mockSsh.close(); });

  // 1. Multi-asiento HWID con fila revocada + fila activa -> autorizado (HTTP 101)
  const okClient = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  let okBuf = '';
  await new Promise((res) => okClient.on('connect', res));
  okClient.on('data', (d) => { okBuf += d.toString(); });
  okClient.write('GET / HTTP/1.1\r\nHost: bug.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-HWID: MULTI_HWID\r\n\r\n');
  await new Promise((res) => {
    const check = () => (okBuf.includes('101 Switching Protocols') ? res() : setTimeout(check, 10));
    check();
  });
  assert.ok(okBuf.includes('HTTP/1.1 101 Switching Protocols'));
  okClient.destroy();

  // 2. Usuario bloqueado solo vía multilogin_locked_until_ms en SQLite (RAM Map vacío) -> 403 Forbidden
  const lockedResp = await new Promise((resolve) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('connect', () => c.write('GET / HTTP/1.1\r\nHost: bug.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-HWID: DB_LOCKED_HWID\r\n\r\n'));
    c.on('data', (d) => { out += d.toString(); });
    c.on('close', () => resolve(out));
  });
  assert.ok(lockedResp.startsWith('HTTP/1.1 403 Forbidden'));
});

test('VPS-19: proxy drops oversized header (>16KB) and does not open orphan SSH socket when client disconnects during DB query', async (t) => {
  let sshConnections = 0;
  const mockSsh = net.createServer((sock) => { sshConnections++; sock.destroy(); });
  const sshPort = await new Promise((res) => mockSsh.listen(0, '127.0.0.1', () => res(mockSsh.address().port)));

  let releaseDbQuery;
  const mockDb = {
    query: () => new Promise((resolve) => {
      releaseDbQuery = () => resolve({
        rowCount: 1,
        rows: [{ username: 'u1', status: 'active', expiration_date: '2099-01-01T00:00:00Z', expires_at_ms: Date.now() + 86400000 }]
      });
    })
  };

  const proxy = createProxyServer({ db: mockDb, sshPort });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));
  t.after(() => { proxy.close(); mockSsh.close(); });

  // 1. Header > 16KB destruye el socket
  const closedBig = await new Promise((resolve) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    c.on('connect', () => c.write('GET / HTTP/1.1\r\nX-Pad: ' + 'A'.repeat(17000) + '\r\n\r\n'));
    c.on('close', () => resolve(true));
    c.on('error', () => resolve(true));
  });
  assert.equal(closedBig, true);

  // 2. Desconexión del cliente durante DB query -> no abre conexión SSH huérfana
  const c2 = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
  await new Promise((res) => c2.on('connect', res));
  c2.write('GET / HTTP/1.1\r\nHost: bug.com\r\nX-HWID: SLOW_USER\r\n\r\n');
  await new Promise((res) => {
    const wait = () => (releaseDbQuery ? res() : setTimeout(wait, 10));
    wait();
  });
  c2.destroy();
  await new Promise((res) => setTimeout(res, 30));
  releaseDbQuery();
  await new Promise((res) => setTimeout(res, 40));
  assert.equal(sshConnections, 0);
});

test('proxy blocks LF-LF + CRLF-CRLF HTTP request smuggling and supports TCP half-close (client.end())', async (t) => {
  const http = require('node:http');
  const receivedPaths = [];
  const mockApi = http.createServer((req, res) => {
    receivedPaths.push(req.url);
    res.writeHead(200, { 'Content-Type': 'application/json', 'Connection': 'close' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  const apiPort = await new Promise((res) => mockApi.listen(0, '127.0.0.1', () => res(mockApi.address().port)));
  const proxy = createProxyServer({
    apiPort,
    managed: true,
    proxyIpSecret: 'secret-smuggling-halfclose-32chars'
  });
  const proxyPort = await new Promise((res) => proxy.listen(0, '127.0.0.1', () => res(proxy.address().port)));
  t.after(() => { proxy.close(); mockApi.close(); });

  // 1. Smuggling: GET /health...\n\nGET /api/users...\r\n\r\n debe cortar en el primer \n\n y NO pasar /api/users
  const smuggleResp = await new Promise((resolve) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('connect', () => {
      c.write('GET /health HTTP/1.1\nHost: node\n\nGET /api/users HTTP/1.1\r\nHost: node\r\n\r\n');
    });
    c.on('data', (d) => { out += d.toString(); });
    c.on('close', () => resolve(out));
    c.on('error', () => resolve(out));
  });
  assert.ok(smuggleResp.startsWith('HTTP/1.1 200 OK'), `Esperaba 200 OK, recibió: ${smuggleResp.slice(0, 60)}`);
  assert.ok(smuggleResp.includes('"/health"'));
  assert.ok(!smuggleResp.includes('/api/users'));
  assert.deepEqual(receivedPaths, ['/health']);

  // 2. TCP half-close: cliente envía GET /health y hace client.end() inmediatamente -> recibe 200 OK completo
  const halfCloseResp = await new Promise((resolve) => {
    const c = net.createConnection({ port: proxyPort, host: '127.0.0.1' });
    let out = '';
    c.on('connect', () => {
      c.end('GET /health HTTP/1.1\r\nHost: node\r\n\r\n');
    });
    c.on('data', (d) => { out += d.toString(); });
    c.on('close', () => resolve(out));
    c.on('error', () => resolve(out));
  });
  assert.ok(halfCloseResp.startsWith('HTTP/1.1 200 OK'), `Esperaba 200 OK en half-close, recibió: ${halfCloseResp.slice(0, 60)}`);
  assert.ok(halfCloseResp.includes('{"ok":true,"path":"/health"}'));
});
