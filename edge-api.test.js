const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),net=require('node:net'),{spawn}=require('node:child_process');
test('real SQLite backend creates, checks and revokes a test account without accessing production data',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mivpn-edge-api-'));
  for(const [from,to] of [['server.js','server.js'],['db.js','db.js'],['backend-security.js','backend-security.js'],['account-reconciler.js','account-reconciler.js'],['joif.js','joif.js']])fs.copyFileSync(path.join(__dirname,from),path.join(dir,to));
  fs.mkdirSync(path.join(dir,'public'));
  const port=await new Promise(resolve=>{const s=net.createServer().listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
  const child=spawn(process.execPath,[path.join(dir,'server.js')],{env:{...process.env,NODE_PATH:[path.join(__dirname,'node_modules'),process.env.NODE_PATH].filter(Boolean).join(path.delimiter),PORT:String(port),SESSION_SECRET:'temporary-test-secret-'.repeat(3)},stdio:['ignore','pipe','pipe']});
  const stopped=new Promise(resolve=>child.once('exit',resolve));
  t.after(async()=>{child.kill();await stopped;fs.rmSync(dir,{recursive:true,force:true});});
  let logs='';
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('El backend aislado no arrancó.')),10000);
    child.stdout.on('data',chunk=>{logs+=chunk;if(logs.includes('ejecutándose')){clearTimeout(timer);resolve();}});
    child.stderr.on('data',()=>{});child.once('exit',()=>{clearTimeout(timer);reject(Error('El backend aislado terminó antes de arrancar.'));});
  });
  const password=logs.match(/Contraseña Temporal: ([A-Za-z0-9_-]+)/)?.[1];assert.ok(password);
  const base='http://127.0.0.1:'+port;
  const post=(route,body,token)=>fetch(base+route,{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});
  assert.equal((await post('/api/auth/login',{username:'admin',password:'incorrect'})).status,401);
  const login=await post('/api/auth/login',{username:'admin',password});assert.equal(login.status,200);
  const loginBody=await login.json();
  assert.equal(loginBody.needsChange,true);
  const initialToken=loginBody.token;
  assert.ok(initialToken);

  // M-03: Token con pwdChangeRequired: true bloquea rutas operativas con 403 hasta cambiar contraseña inicial
  const blockedCreate = await post('/api/users',{username:'stage2test',password:'temporary-account-123',expiration_date:'2099-01-01',max_connections:1},initialToken);
  assert.equal(blockedCreate.status, 403);
  assert.deepEqual(await blockedCreate.json(), { error: 'Debes cambiar la contraseña inicial antes de operar.' });
  const blockedList = await fetch(base+'/api/users',{headers:{Authorization:'Bearer '+initialToken}});
  assert.equal(blockedList.status, 403);
  assert.equal((await post('/api/auth/change-password',{newPassword:'short'},initialToken)).status,400);

  const changePassRes = await post('/api/auth/change-password',{newPassword:'new-strong-admin-password-123'},initialToken);
  assert.equal(changePassRes.status, 200);
  const changePassBody = await changePassRes.json();
  assert.equal(changePassBody.success, true);
  const token = changePassBody.token;
  assert.ok(token);

  // Reutilizar el JWT temporal inicial tras cambiar contraseña -> 403
  const reusedInitialRes = await post('/api/auth/change-password',{newPassword:'another-strong-password-456'},initialToken);
  assert.equal(reusedInitialRes.status, 403);
  const reusedSlashRes = await post('/api/auth/change-password/',{newPassword:'another-strong-password-456'},initialToken);
  assert.equal(reusedSlashRes.status, 403);

  assert.equal((await post('/api/users',{username:'stage2test',password:'temporary-account-123',expiration_date:'2099-01-01',max_connections:1},token)).status,201);
  const publicHealthRes = await fetch(base+'/health',{headers:{Origin:'https://evil.example'}});
  assert.equal(publicHealthRes.status,200);
  assert.equal(publicHealthRes.headers.get('access-control-allow-origin'),'*');
  assert.equal(publicHealthRes.headers.get('x-content-type-options'),'nosniff');
  assert.equal(publicHealthRes.headers.get('x-frame-options'),'DENY');
  assert.equal(publicHealthRes.headers.get('referrer-policy'),'no-referrer');
  const privateUsersRes = await fetch(base+'/api/users',{headers:{Authorization:'Bearer '+token,Origin:'https://evil.example'}});
  assert.equal(privateUsersRes.status,200);
  assert.equal(privateUsersRes.headers.get('access-control-allow-origin'),null);
  assert.equal(privateUsersRes.headers.get('x-content-type-options'),'nosniff');
  assert.equal((await fetch(base+'/check')).status,401);
  const checkRes = await fetch(base+'/check/stage2test',{headers:{Origin:'https://evil.example'}});
  assert.equal(checkRes.status,200);
  assert.equal(checkRes.headers.get('access-control-allow-origin'),'*');
  const checkBody = await checkRes.json();
  assert.equal(checkBody.bytes_used, 0);
  assert.equal(checkBody.gb_used, '0.00 MB');
  assert.equal((await fetch(base+'/checkUser?user=stage2test')).status,200);
  assert.equal((await post('/checkUser',{user:'stage2test'})).status,200);
  assert.ok((await (await fetch(base+'/check',{headers:{Authorization:'Bearer '+token}})).json()).includes('stage2test'));
  const patchRes = await fetch(base+'/api/users/stage2test',{method:'PATCH',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({max_connections:3,add_days:15})});
  assert.equal(patchRes.status,200);
  const patched = await patchRes.json();
  assert.equal(patched.user.max_connections,3);

  // M-05: PATCH con HWID de 64 chars hex deriva nativeUsername h_<24hex> y conserva el hwid completo
  const longHwid = 'a1b2c3d4'.repeat(8);
  const security = require('./backend-security');
  const expectedNative = security.deriveHwidUsername(longHwid);
  const patchHwidRes = await fetch(base+'/api/users/stage2test',{method:'PATCH',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({hwid:longHwid})});
  assert.equal(patchHwidRes.status,200);
  const patchedHwid = await patchHwidRes.json();
  assert.equal(patchedHwid.user.hwid,longHwid);
  assert.equal(patchedHwid.user.username,expectedNative);
  const longHwidCheck = await fetch(base+'/check/'+longHwid);
  assert.equal(longHwidCheck.status,200);
  assert.equal((await longHwidCheck.json()).username,expectedNative);

  // Restaurar stage2test para las aserciones siguientes
  await fetch(base+'/api/users/'+expectedNative,{method:'DELETE',headers:{Authorization:'Bearer '+token}});
  assert.equal((await post('/api/users',{username:'stage2test',password:'temporary-account-123',expiration_date:'2099-01-01',max_connections:1},token)).status,201);

  const sysRes = await fetch(base+'/api/system/status',{headers:{Authorization:'Bearer '+token}});
  assert.equal(sysRes.status,200);
  const sysBody = await sysRes.json();
  assert.equal(sysBody.total_users,1);
  assert.equal(sysBody.active_users,1);
  assert.equal(sysBody.quota_exhausted_users,0);
  const generated=await post('/api/users/stage2test/config',{host:'example.invalid'},token);assert.equal(generated.status,200);assert.ok((await generated.json()).data.startsWith('JOIF_VPN_V1:'));
  assert.equal((await post('/api/users/stage2test/revoke',{},token)).status,200);
  assert.equal((await fetch(base+'/check/stage2test')).status,403);
  assert.ok(!(await (await fetch(base+'/check',{headers:{Authorization:'Bearer '+token}})).json()).includes('stage2test'));
  assert.equal((await post('/api/users/stage2test/unlock',{},token)).status,200);
  assert.equal((await fetch(base+'/check/stage2test')).status,200);
  assert.equal((await post('/api/auth/change-password',{newPassword:'short'},token)).status,400);
  const delAll = await fetch(base + '/api/users', { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } });
  assert.equal(delAll.status, 200);
  const usersAfter = await (await fetch(base + '/api/users', { headers: { Authorization: 'Bearer ' + token } })).json();
  assert.equal(usersAfter.length, 0);

  // VPS-15 & VPS-16: Sin X-Powered-By; JSON malformado y body vacío en /api/auth/login no filtran stack traces
  const healthResp = await fetch(base + '/health');
  assert.equal(healthResp.headers.get('x-powered-by'), null);

  const malformedRes = await fetch(base + '/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"username":"admin"'
  });
  assert.equal(malformedRes.status, 400);
  const malformedText = await malformedRes.text();
  assert.ok(!malformedText.includes('SyntaxError') && !malformedText.includes(' at '));
  assert.deepEqual(JSON.parse(malformedText), { error: 'JSON inválido.' });

  const emptyBodyRes = await fetch(base + '/api/auth/login', { method: 'POST' });
  assert.equal(emptyBodyRes.status, 401);
  const emptyBodyText = await emptyBodyRes.text();
  assert.ok(!emptyBodyText.includes('TypeError') && !emptyBodyText.includes(' at '));

  // VPS-02: Multi-asiento mismo HWID (revoked + active) en /check/:id real devuelve 200 con el asiento activo
  const sqlite3 = require('sqlite3');
  const rawDb = new sqlite3.Database(path.join(dir, 'database.sqlite'));
  const execSql = (sql, params = []) => new Promise((resolve, reject) => rawDb.run(sql, params, (e) => (e ? reject(e) : resolve())));
  const futureIso = '2099-05-01T00:00:00.000Z';
  const futureMs = Date.parse(futureIso);
  await execSql(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, ?, 1, 'revoked')",
    ['v_seat_revoked_01', 'pass1', 'SHARED-HWID-99', 'rev', futureIso, futureMs]
  );
  await execSql(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, ?, 1, 'active')",
    ['v_seat_active_02', 'pass2', 'SHARED-HWID-99', 'act', futureIso, futureMs]
  );
  await execSql(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, ?, 1, 'quota_exhausted')",
    ['quota_user_03', 'pass3', null, 'quota3', futureIso, futureMs]
  );
  await execSql(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, ?, 1, 'active')",
    ['expired_ms_user_04', 'pass4', null, 'exp4', futureIso, Date.now() - 5000]
  );
  await new Promise((resolve) => rawDb.close(resolve));

  const multiCheck = await fetch(base + '/check/SHARED-HWID-99');
  assert.equal(multiCheck.status, 200);
  const multiBody = await multiCheck.json();
  assert.equal(multiBody.username, 'v_seat_active_02');

  // M-06: /check usa expires_at_ms > Date.now() y /api/system/status separa quota_exhausted_users de expired_users
  const activeList = await (await fetch(base + '/check', { headers: { Authorization: 'Bearer ' + token } })).json();
  assert.deepEqual(activeList, ['v_seat_active_02']);
  const statusM06 = await (await fetch(base + '/api/system/status', { headers: { Authorization: 'Bearer ' + token } })).json();
  assert.equal(statusM06.total_users, 4);
  assert.equal(statusM06.active_users, 1);
  assert.equal(statusM06.revoked_users, 1);
  assert.equal(statusM06.quota_exhausted_users, 1);
  assert.equal(statusM06.expired_users, 1);
});

test('VPS-15: server.js in MANAGED mode blocks local web panel routes with 403 while keeping /health, /check/:id and authenticated API intact', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mivpn-managed-panel-'));
  for (const f of ['server.js', 'db.js', 'backend-security.js', 'account-reconciler.js', 'joif.js', 'auspex-client.js']) {
    fs.copyFileSync(path.join(__dirname, f), path.join(dir, f));
  }
  fs.mkdirSync(path.join(dir, 'public'));
  fs.writeFileSync(path.join(dir, 'public', 'index.html'), '<h1>Panel</h1>');
  fs.writeFileSync(path.join(dir, 'public', 'login.html'), '<h1>Login</h1>');
  fs.writeFileSync(path.join(dir, 'public', 'change-password.html'), '<h1>Change</h1>');

  const port = await new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
  const apiKey = 'managed-local-api-key-32-chars-minimum';
  const child = spawn(process.execPath, [path.join(dir, 'server.js')], {
    env: {
      ...process.env,
      NODE_PATH: [path.join(__dirname, 'node_modules'), process.env.NODE_PATH].filter(Boolean).join(path.delimiter),
      PORT: String(port),
      SESSION_SECRET: 'managed-test-secret-'.repeat(3),
      API_KEY: apiKey,
      AUSPEX_SYNC_URL: 'ws://127.0.0.1:9/ws/node',
      AUSPEX_NODE_TOKEN: 'managed-node-token-32-chars-minimum'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const stopped = new Promise((resolve) => child.once('exit', resolve));
  t.after(async () => {
    child.kill();
    await stopped;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  let logs = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Error('Backend MANAGED no arrancó.')), 10000);
    child.stdout.on('data', (chunk) => {
      logs += chunk;
      if (logs.includes('ejecutándose')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.stderr.on('data', () => {});
    child.once('exit', () => {
      clearTimeout(timer);
      reject(Error('Backend MANAGED terminó antes de arrancar.'));
    });
  });

  assert.ok(logs.includes('http://127.0.0.1:' + port), 'MANAGED sin BIND_HOST debe enlazar en 127.0.0.1');
  const base = 'http://127.0.0.1:' + port;

  // Panel web local bloqueado con 403 y mensaje exacto
  for (const panelRoute of ['/', '/panel', '/panel/', '/panel/login.html', '/login.html', '/index.html', '/change-password.html']) {
    const r = await fetch(base + panelRoute, { redirect: 'manual' });
    assert.equal(r.status, 403, `Ruta ${panelRoute} debe devolver 403 en MANAGED`);
    const body = await r.json();
    assert.deepEqual(body, { error: 'Panel web local deshabilitado en modo MANAGED. Usa panel.joif.net.' });
  }

  // /health, /api/health, /check/:id y API autenticada siguen intactos
  assert.equal((await fetch(base + '/health')).status, 200);
  assert.equal((await fetch(base + '/api/health')).status, 200);
  assert.equal((await fetch(base + '/check/inexistente')).status, 404);
  const apiUsersRes = await fetch(base + '/api/users', { headers: { 'x-api-key': apiKey } });
  assert.equal(apiUsersRes.status, 200);
  assert.deepEqual(await apiUsersRes.json(), []);
});

test('A-02: MANAGED mode blocks user mutations with 403 while keeping GET /api/users, GET /health and HMAC DELETE /api/users intact', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mivpn-managed-a02-'));
  for (const f of ['server.js', 'db.js', 'backend-security.js', 'account-reconciler.js', 'joif.js', 'auspex-client.js']) {
    fs.copyFileSync(path.join(__dirname, f), path.join(dir, f));
  }
  fs.mkdirSync(path.join(dir, 'public'));

  const port = await new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
  const apiKey = 'managed-a02-api-key-32-chars-minimum';
  const nodeToken = 'managed-a02-node-token-32-chars-min';
  const child = spawn(process.execPath, [path.join(dir, 'server.js')], {
    env: {
      ...process.env,
      NODE_PATH: [path.join(__dirname, 'node_modules'), process.env.NODE_PATH].filter(Boolean).join(path.delimiter),
      PORT: String(port),
      SESSION_SECRET: 'managed-a02-secret-'.repeat(3),
      API_KEY: apiKey,
      AUSPEX_SYNC_URL: 'ws://127.0.0.1:9/ws/node',
      AUSPEX_NODE_TOKEN: nodeToken
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const stopped = new Promise((resolve) => child.once('exit', resolve));
  t.after(async () => {
    child.kill();
    await stopped;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  let logs = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Error('Backend MANAGED A-02 no arrancó.')), 10000);
    child.stdout.on('data', (chunk) => {
      logs += chunk;
      if (logs.includes('ejecutándose')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.stderr.on('data', () => {});
    child.once('exit', () => {
      clearTimeout(timer);
      reject(Error('Backend MANAGED A-02 terminó antes de arrancar.'));
    });
  });

  const base = 'http://127.0.0.1:' + port;
  const authHeaders = { 'Content-Type': 'application/json', 'x-api-key': apiKey };
  const expectedErr = { error: 'Operación deshabilitada en modo MANAGED. Gestiona las cuentas desde panel.joif.net / Auspex.' };

  const blockedRequests = [
    ['POST', '/api/users', { username: 'u1', password: 'strong-pass-123', expiration_date: '2099-01-01' }],
    ['PATCH', '/api/users/u1', { max_connections: 2 }],
    ['POST', '/api/users/u1/update', { max_connections: 2 }],
    ['POST', '/api/users/u1/revoke', {}],
    ['POST', '/api/users/u1/unlock', {}],
    ['POST', '/api/users/purge-demos', {}],
    ['POST', '/api/users/u1/config', { host: 'example.invalid' }],
    ['DELETE', '/api/users/u1', undefined]
  ];

  for (const [method, route, payload] of blockedRequests) {
    const res = await fetch(base + route, {
      method,
      headers: authHeaders,
      ...(payload !== undefined ? { body: JSON.stringify(payload) } : {})
    });
    assert.equal(res.status, 403, `${method} ${route} debe devolver 403 en modo MANAGED`);
    assert.deepEqual(await res.json(), expectedErr);
  }

  // GET /api/users, GET /api/system/status y GET /health siguen 200
  assert.equal((await fetch(base + '/api/users', { headers: { 'x-api-key': apiKey } })).status, 200);
  assert.equal((await fetch(base + '/api/system/status', { headers: { 'x-api-key': apiKey } })).status, 200);
  assert.equal((await fetch(base + '/health')).status, 200);

  // DELETE /api/users exige firma HMAC de Auspex en MANAGED
  assert.equal((await fetch(base + '/api/users', { method: 'DELETE', headers: { 'x-api-key': apiKey } })).status, 403);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = require('node:crypto').createHmac('sha256', nodeToken).update(`${ts}.DELETE /api/users`).digest('hex');
  const hmacDel = await fetch(base + '/api/users', {
    method: 'DELETE',
    headers: { 'x-api-key': apiKey, 'x-auspex-timestamp': ts, 'x-auspex-signature': sig }
  });
  assert.equal(hmacDel.status, 200);
});

test('A-04 & M-05: joif.js supports JOIF_CONFIG_KEY (32-byte UTF-8 / 64-char hex / fallback / validation) and validateUserPatch supports 1..128 char HWID', () => {
  const joif = require('./joif');
  const security = require('./backend-security');
  const payload = { schema_version: 1, server_string: 'test.invalid:22@u:p' };

  // 1. Fallback cuando JOIF_CONFIG_KEY no está definida
  const prev = process.env.JOIF_CONFIG_KEY;
  try {
    delete process.env.JOIF_CONFIG_KEY;
    const encDefault = joif.encrypt(payload);
    assert.deepEqual(joif.decrypt(encDefault), payload);

    // 2. 32 bytes UTF-8
    process.env.JOIF_CONFIG_KEY = 'CustomConfigKey32BytesExact12345';
    const encUtf8 = joif.encrypt(payload);
    assert.deepEqual(joif.decrypt(encUtf8), payload);
    assert.throws(() => joif.decrypt(encDefault));

    // 3. 64 chars hex -> 32 bytes
    process.env.JOIF_CONFIG_KEY = '0123456789abcdef'.repeat(4);
    const encHex = joif.encrypt(payload);
    assert.deepEqual(joif.decrypt(encHex), payload);
    assert.throws(() => joif.decrypt(encUtf8));

    // 4. Formatos/longitudes inválidas lanzan Error claro
    for (const badKey of ['', 'short-key', 'z'.repeat(64), 'a'.repeat(33)]) {
      process.env.JOIF_CONFIG_KEY = badKey;
      assert.throws(() => joif.encrypt(payload), /JOIF_CONFIG_KEY inválido|JOIF_CONFIG_KEY inválida/);
    }
  } finally {
    if (prev === undefined) delete process.env.JOIF_CONFIG_KEY;
    else process.env.JOIF_CONFIG_KEY = prev;
  }

  // 5. M-05 validateUserPatch con HWID corto y largo (1..128 chars)
  const existing = { expiration_date: '2099-01-01T00:00:00Z' };
  const shortPatch = security.validateUserPatch({ hwid: 'HWID_Short_01' }, existing);
  assert.equal(shortPatch.hwid, 'HWID_Short_01');
  assert.equal(shortPatch.nativeUsername, 'HWID_Short_01');

  const hwid64 = 'deadbeef'.repeat(8);
  const longPatch = security.validateUserPatch({ hwid: hwid64 }, existing);
  assert.equal(longPatch.hwid, hwid64);
  assert.equal(longPatch.nativeUsername, security.deriveHwidUsername(hwid64));
  assert.throws(() => security.validateUserPatch({ hwid: 'a'.repeat(129) }, existing), /HWID inválido/);
  assert.throws(() => security.validateUserPatch({ hwid: 'bad;hwid' }, existing), /HWID inválido/);
});

