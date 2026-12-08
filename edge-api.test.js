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

  // Fallback expires_at_ms = 0 en /check usa expiration_date (vigente incluido, vencido excluido)
  const rawDb2 = new sqlite3.Database(path.join(dir, 'database.sqlite'));
  const execSql2 = (sql, params = []) => new Promise((resolve, reject) => rawDb2.run(sql, params, (e) => (e ? reject(e) : resolve())));
  await execSql2(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, 0, 1, 'active')",
    ['legacy_active_zero_ms', 'pass5', null, 'leg5', futureIso]
  );
  await execSql2(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status) VALUES (?, ?, ?, ?, ?, 0, 1, 'active')",
    ['legacy_expired_zero_ms', 'pass6', null, 'leg6', '2020-01-01T00:00:00.000Z']
  );
  await new Promise((resolve) => rawDb2.close(resolve));

  const activeListZero = await (await fetch(base + '/check', { headers: { Authorization: 'Bearer ' + token } })).json();
  assert.ok(activeListZero.includes('legacy_active_zero_ms'));
  assert.ok(!activeListZero.includes('legacy_expired_zero_ms'));
  assert.equal((await fetch(base + '/check/legacy_active_zero_ms')).status, 200);
  assert.equal((await fetch(base + '/check/legacy_expired_zero_ms')).status, 403);

  // P1-07 (SQLite real): /unlock y PATCH sobre cuenta quota_exhausted conservan bloqueo hasta reset_traffic o mayor cuota
  const rawDb3 = new sqlite3.Database(path.join(dir, 'database.sqlite'));
  const execSql3 = (sql, params = []) => new Promise((resolve, reject) => rawDb3.run(sql, params, (e) => (e ? reject(e) : resolve())));
  await execSql3(
    "INSERT INTO users (username, password, hwid, alias, expiration_date, expires_at_ms, max_connections, status, bytes_used, data_limit_bytes) VALUES (?, ?, ?, ?, ?, ?, 1, 'quota_exhausted', ?, ?)",
    ['quota_real_01', 'pass_q1', null, 'qr1', futureIso, futureMs, 2 * 1024 * 1024 * 1024, 1024 * 1024 * 1024]
  );
  await new Promise((resolve) => rawDb3.close(resolve));

  const unlockQuotaRes = await post('/api/users/quota_real_01/unlock', {}, token);
  assert.equal(unlockQuotaRes.status, 400);
  assert.deepEqual(await unlockQuotaRes.json(), {
    error: 'La cuenta alcanzó su límite de datos; reinicia el tráfico o amplía la cuota antes de reactivarla.'
  });
  assert.equal((await fetch(base + '/check/quota_real_01')).status, 403);

  // Renovar fecha sin resetear tráfico ni ampliar cuota mantiene quota_exhausted
  const renewOverQuota = await fetch(base + '/api/users/quota_real_01', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ add_days: 15 })
  });
  assert.equal(renewOverQuota.status, 200);
  assert.equal((await renewOverQuota.json()).user.status, 'quota_exhausted');
  assert.equal((await fetch(base + '/check/quota_real_01')).status, 403);

  // Ampliar data_limit_gb por encima de bytes_used desbloquea a active
  const raiseQuotaRes = await fetch(base + '/api/users/quota_real_01', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ data_limit_gb: 5 })
  });
  assert.equal(raiseQuotaRes.status, 200);
  assert.equal((await raiseQuotaRes.json()).user.status, 'active');
  assert.equal((await fetch(base + '/check/quota_real_01')).status, 200);

  // Volver a agotar cuota y validar reset_traffic: true
  const rawDb4 = new sqlite3.Database(path.join(dir, 'database.sqlite'));
  await new Promise((resolve, reject) => rawDb4.run(
    "UPDATE users SET status = 'quota_exhausted', bytes_used = ?, data_limit_bytes = ? WHERE username = ?",
    [5 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024, 'quota_real_01'],
    (e) => (e ? reject(e) : resolve())
  ));
  await new Promise((resolve) => rawDb4.close(resolve));
  assert.equal((await post('/api/users/quota_real_01/unlock', {}, token)).status, 400);
  const resetTrafficRes = await fetch(base + '/api/users/quota_real_01', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ reset_traffic: true })
  });
  assert.equal(resetTrafficRes.status, 200);
  assert.equal((await resetTrafficRes.json()).user.status, 'active');
  assert.equal((await fetch(base + '/check/quota_real_01')).status, 200);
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
  assert.throws(() => security.validateUserPatch({ hwid: 'bad hwid!' }, existing));
  assert.throws(() => security.validateUserPatch({ hwid: 'a'.repeat(129) }, existing), /HWID inválido/);
  assert.throws(() => security.validateUserPatch({ hwid: 'bad;hwid' }, existing), /HWID inválido/);
});

test('server.js serializes POST /api/users, rejects interactive OS shells, uses sendInternalError on /config, and caches /api/system/status probes', async () => {
  const vm = require('node:vm');
  const security = require('./backend-security');
  const routes = new Map();
  const app = {
    use() {},
    disable() {},
    listen() {},
    post(r, ...h) { for (const k of [r].flat()) routes.set('POST ' + k, h.at(-1)); },
    patch(r, ...h) { for (const k of [r].flat()) routes.set('PATCH ' + k, h.at(-1)); },
    get(r, ...h) { for (const k of [r].flat()) routes.set('GET ' + k, h.at(-1)); },
    delete(r, ...h) { for (const k of [r].flat()) routes.set('DELETE ' + k, h.at(-1)); }
  };

  const storedUsers = [];
  const commands = [];
  let failConfigEncrypt = false;
  let sysProbeCalls = 0;
  const linuxPasswd = new Map([
    ['os_bash_user', 'os_bash_user:x:1005:1005::/home/os_bash_user:/bin/bash'],
    ['os_nologin_user', 'os_nologin_user:x:1006:1006::/nonexistent:/usr/sbin/nologin']
  ]);

  const db = {
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id FROM users')) {
        const u = String(params[0] || '').toLowerCase();
        const h = String(params[1] || '').toLowerCase();
        const matches = storedUsers.filter((r) => r.username.toLowerCase() === u || (r.hwid && r.hwid.toLowerCase() === h));
        return { rows: matches.map((m) => ({ id: m.id })), rowCount: matches.length };
      }
      if (s.startsWith('SELECT username, password, hwid, status, expiration_date FROM users')) {
        return {
          rows: [{
            username: 'activeuser',
            password: 'plain-password-123',
            hwid: null,
            status: 'active',
            expiration_date: '2099-01-01T00:00:00.000Z'
          }],
          rowCount: 1
        };
      }
      if (s.startsWith('SELECT status, expiration_date')) {
        return { rows: storedUsers, rowCount: storedUsers.length };
      }
      if (s.startsWith('INSERT INTO users')) {
        const id = storedUsers.length + 1;
        storedUsers.push({
          id,
          username: params[0],
          password: params[1],
          expiration_date: params[2],
          expires_at_ms: params[3],
          max_connections: params[4],
          hwid: params[5],
          alias: params[6],
          data_limit_bytes: params[7],
          status: 'active',
          bytes_used: 0
        });
        return { lastID: id, rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };

  const dependencies = {
    express: () => app,
    cors: () => () => {},
    'node:crypto': require('node:crypto'),
    './db': db,
    path: require('node:path'),
    jsonwebtoken: {},
    dotenv: { config() {} },
    './joif': {
      encrypt(cfg) {
        if (failConfigEncrypt) throw new Error('secret key failure details');
        return require('./joif').encrypt(cfg);
      }
    },
    './account-reconciler': { startReconciler() {} },
    './backend-security': {
      ...security,
      sessionSecret: () => 'test-secret-server-fixes-'.repeat(2),
      linuxMutex: security.createLinuxMutex(),
      async run(file, args, input) {
        commands.push({ file, args, input });
        if (file === 'sudo' && args.includes('useradd')) {
          const uname = args[args.length - 1];
          if (linuxPasswd.has(uname)) {
            const err = new Error('useradd: user exists');
            err.exitCode = 9;
            throw err;
          }
          await new Promise((r) => setTimeout(r, 15));
          return '';
        }
        if (file === 'getent' && args[0] === 'passwd') {
          const uname = args[1];
          if (linuxPasswd.has(uname)) return linuxPasswd.get(uname);
          const err = new Error('not found');
          err.exitCode = 2;
          throw err;
        }
        if (file === 'ps' || file === 'systemctl' || file === 'sysctl' || file === 'iptables') {
          sysProbeCalls++;
          if (file === 'sysctl') return 'bbr\n';
          return '';
        }
        return '';
      }
    }
  };
  dependencies.express.json = () => () => {};
  dependencies.express.static = () => () => {};

  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'server.js'), 'utf8'), {
    require: (n) => dependencies[n],
    __dirname,
    process: { platform: 'linux', env: {} },
    console: { log() {}, error() {} },
    setTimeout() {}
  });

  const call = async (key, req = {}) => {
    const res = { statusCode: 200, status(n) { this.statusCode = n; return this; }, set() { return this; }, json(b) { this.body = b; return this; } };
    await routes.get(key)({ body: {}, headers: {}, params: {}, ...req }, res);
    return res;
  };

  // 1. Altas concurrentes case-insensitive serializadas en withLinuxMutex: 1ª crea (201), 2ª devuelve 409 sin tocar Linux
  const [c1, c2] = await Promise.all([
    call('POST /api/users', { body: { username: 'RaceUser', password: 'strong-password-1', expiration_date: '2099-01-01', max_connections: 1 } }),
    call('POST /api/users', { body: { username: 'raceuser', password: 'strong-password-2', expiration_date: '2099-01-01', max_connections: 1 } })
  ]);
  assert.deepEqual([c1.statusCode, c2.statusCode].sort((a, b) => a - b), [201, 409]);
  assert.equal(commands.filter((c) => c.args.includes('chpasswd') && c.input.toLowerCase().startsWith('raceuser:')).length, 1);

  // 2. Cuenta OS existente con shell interactivo /bin/bash rechazada con 403; /usr/sbin/nologin admitida
  const bashRes = await call('POST /api/users', { body: { username: 'os_bash_user', password: 'strong-password-3', expiration_date: '2099-01-01' } });
  assert.equal(bashRes.statusCode, 403);
  assert.ok(!commands.some((c) => c.args.includes('chpasswd') && String(c.input).startsWith('os_bash_user:')));

  const nologinRes = await call('POST /api/users', { body: { username: 'os_nologin_user', password: 'strong-password-4', expiration_date: '2099-01-01' } });
  assert.equal(nologinRes.statusCode, 201);

  // 3. Error en /api/users/:username/config usa sendInternalError con código ERR-XXXXXX sin filtrar detalle interno
  failConfigEncrypt = true;
  const cfgErrRes = await call('POST /api/users/:username/config', { params: { username: 'activeuser' }, body: { host: 'vpn.example.invalid' } });
  assert.equal(cfgErrRes.statusCode, 500);
  assert.match(cfgErrRes.body.code, /^ERR-[0-9A-F]{6}$/);
  assert.equal(cfgErrRes.body.error, 'Error interno del servidor.');
  assert.ok(!JSON.stringify(cfgErrRes.body).includes('secret key failure details'));

  // 4. GET /api/system/status cachea las sondas OS durante 5s
  const sys1 = await call('GET /api/system/status');
  assert.equal(sys1.statusCode, 200);
  assert.equal(sys1.body.services.bbr, true);
  assert.equal(sys1.body.services.firewall, true);
  const probesAfterFirst = sysProbeCalls;
  assert.ok(probesAfterFirst > 0);
  const sys2 = await call('GET /api/system/status');
  assert.equal(sys2.statusCode, 200);
  assert.equal(sysProbeCalls, probesAfterFirst, 'Segunda llamada dentro de 5s debe reutilizar caché de sondas OS');
});

test('P1-03: telegram-bot exports isAuthorizedTelegramMessage without side effects and enforces fail-closed sender checks', () => {
  const bot = require('./telegram-bot');
  assert.equal(typeof bot.isAuthorizedTelegramMessage, 'function');

  // Faltantes o bots rechazados (fail-closed)
  assert.equal(bot.isAuthorizedTelegramMessage(null, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({}, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ chat: { id: 111222, type: 'private' }, from: { id: 111222 } }, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', from: { id: 111222 } }, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'private' } }, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'private' }, from: { id: 111222, is_bot: true } }, '111222'), false);

  // Chat privado (adminChatId positivo)
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'private' }, from: { id: 111222, is_bot: false } }, '111222'), true);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'private' }, from: { id: 999999, is_bot: false } }, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'private' }, from: { id: 333444, is_bot: false } }, '111222', '333444,555666'), true);

  // Grupo/supergrupo (adminChatId negativo): fail-closed sin TELEGRAM_ADMIN_USER_ID válido
  const groupMsgFromAdmin = { text: '/demo', chat: { id: -100999888, type: 'supergroup' }, from: { id: 555666, is_bot: false } };
  const groupMsgFromIntruder = { text: '/demo', chat: { id: -100999888, type: 'supergroup' }, from: { id: 777888, is_bot: false } };
  const groupMsgFromBot = { text: '/demo', chat: { id: -100999888, type: 'supergroup' }, from: { id: 555666, is_bot: true } };
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromAdmin, '-100999888'), false);
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromAdmin, '-100999888', ''), false);
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromAdmin, '-100999888', 'invalid,-100,0'), false);
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromAdmin, '-100999888', '123456, 555666'), true);
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromIntruder, '-100999888', '123456, 555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage(groupMsgFromBot, '-100999888', '123456, 555666'), false);

  // Chat no privado incluso con chatId positivo exige TELEGRAM_ADMIN_USER_ID
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'group' }, from: { id: 111222 } }, '111222'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ text: '/status', chat: { id: 111222, type: 'group' }, from: { id: 111222 } }, '111222', '111222'), true);

  // .env.example documenta TELEGRAM_ADMIN_USER_ID=
  const envExample = fs.readFileSync(path.join(__dirname, '.env.example'), 'utf8');
  assert.ok(envExample.includes('TELEGRAM_ADMIN_USER_ID='));
  assert.equal(envExample.includes('\r'), false);
});

test('P2-01: createRateLimiter enforces maxEntries cap under IP flood and uses lightweight LRU eviction', () => {
  const security = require('./backend-security');
  const limiter = security.createRateLimiter({ windowMs: 60000, max: 2, maxEntries: 3 });

  assert.equal(limiter('ip1', 1000).allowed, true);
  assert.equal(limiter('ip1', 1001).allowed, true);
  assert.equal(limiter('ip1', 1002).allowed, false); // ip1 agotado
  assert.equal(limiter('ip2', 1003).remaining, 1);
  assert.equal(limiter('ip3', 1004).remaining, 1);
  assert.equal(limiter.size, 3);

  // Tocar ip1 lo refresca como más reciente en LRU; el más antiguo pasa a ser ip2
  assert.equal(limiter('ip1', 1005).allowed, false);
  assert.equal(limiter('ip4', 1006).allowed, true);
  assert.equal(limiter.size, 3);

  // ip1 debe seguir bloqueado (no expulsado), mientras ip2 fue expulsado y reinicia su bucket
  assert.equal(limiter('ip1', 1007).allowed, false);
  assert.equal(limiter('ip2', 1008).remaining, 1);

  // Inundación de 500 IPs distintas nunca supera maxEntries=3
  for (let i = 0; i < 500; i++) {
    limiter(`flood-${i}`, 2000 + i);
    assert.ok(limiter.size <= 3);
  }

  // Entradas expiradas se purgan al alcanzar cap sin expulsar entradas vigentes cuando hay expiradas
  const expLimiter = security.createRateLimiter({ windowMs: 1000, max: 2, maxEntries: 3 });
  expLimiter('old1', 1000); // expira en 2000
  expLimiter('fresh1', 1600); // expira en 2600
  expLimiter('fresh2', 1700); // expira en 2700
  expLimiter('fresh3', 2100); // old1 ya expiró -> purgado sin tocar fresh1/fresh2
  assert.equal(expLimiter.size, 3);
  assert.equal(expLimiter('fresh1', 2150).remaining, 0);

  // Tope por defecto (10000) bajo ataque masivo de IPs
  const defaultLimiter = security.createRateLimiter({ windowMs: 60000, max: 5 });
  for (let i = 0; i < 10500; i++) {
    defaultLimiter(`attacker-${i}`, 50000);
  }
  assert.equal(defaultLimiter.size, 10000);
});

test('P1-07, P2-02, P2-03: /health single-flight, NOCASE duplicate check, quota-exhausted lock and Linux rollback on PATCH failure', async () => {
  const vm = require('node:vm');
  const security = require('./backend-security');
  const routes = new Map();
  const app = {
    use() {},
    disable() {},
    listen() {},
    post(r, ...h) { for (const k of [r].flat()) routes.set('POST ' + k, h.at(-1)); },
    patch(r, ...h) { for (const k of [r].flat()) routes.set('PATCH ' + k, h.at(-1)); },
    get(r, ...h) { for (const k of [r].flat()) routes.set('GET ' + k, h.at(-1)); },
    delete(r, ...h) { for (const k of [r].flat()) routes.set('DELETE ' + k, h.at(-1)); }
  };

  const sampleSha512 = '$6$saltsaltsalt$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012345';
  const users = [
    {
      id: 1,
      username: 'user_plain',
      password: 'old-plain-password',
      hwid: 'HWID_Alpha',
      alias: 'User Plain',
      expiration_date: '2099-01-01T00:00:00.000Z',
      expires_at_ms: Date.parse('2099-01-01T00:00:00.000Z'),
      max_connections: 1,
      status: 'active',
      bytes_used: 0,
      data_limit_bytes: 0
    },
    {
      id: 2,
      username: 'user_sha512',
      password: sampleSha512,
      hwid: null,
      alias: 'User SHA',
      expiration_date: '2099-01-01T00:00:00.000Z',
      expires_at_ms: Date.parse('2099-01-01T00:00:00.000Z'),
      max_connections: 1,
      status: 'active',
      bytes_used: 0,
      data_limit_bytes: 0
    },
    {
      id: 3,
      username: 'user_quota',
      password: 'quota-password',
      hwid: null,
      alias: 'User Quota',
      expiration_date: '2099-01-01T00:00:00.000Z',
      expires_at_ms: Date.parse('2099-01-01T00:00:00.000Z'),
      max_connections: 1,
      status: 'quota_exhausted',
      bytes_used: 2048,
      data_limit_bytes: 1024
    },
    {
      id: 4,
      username: 'user_revoked',
      password: 'revoked-password',
      hwid: null,
      alias: 'User Revoked',
      expiration_date: '2020-01-01T00:00:00.000Z',
      expires_at_ms: Date.parse('2020-01-01T00:00:00.000Z'),
      max_connections: 1,
      status: 'revoked',
      bytes_used: 0,
      data_limit_bytes: 0
    },
    {
      id: 5,
      username: 'user_expired',
      password: 'expired-password',
      hwid: null,
      alias: 'User Expired',
      expiration_date: '2020-01-01T00:00:00.000Z',
      expires_at_ms: Date.parse('2020-01-01T00:00:00.000Z'),
      max_connections: 1,
      status: 'expired',
      bytes_used: 0,
      data_limit_bytes: 0
    }
  ];

  let failNextUpdate = false;
  let failChpasswdOnNext = false;
  let healthPsCalls = 0;
  let healthIptablesCalls = 0;
  const commands = [];

  const db = {
    async query(sql, params = []) {
      const s = sql.trim();
      if (s.startsWith('SELECT id, username, password, hwid')) {
        const t = String(params[0] || '').toLowerCase();
        const found = users.find((u) => u.username.toLowerCase() === t || (u.hwid && u.hwid.toLowerCase() === t));
        return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
      }
      if (s.startsWith('SELECT id, username, hwid, alias, status')) {
        const t = String(params[0] || '').toLowerCase();
        const found = users.find((u) => u.username.toLowerCase() === t || (u.hwid && u.hwid.toLowerCase() === t));
        return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
      }
      if (s.startsWith('SELECT id FROM users WHERE (')) {
        assert.ok(s.includes('COLLATE NOCASE'), 'Verificación de duplicado en PATCH debe usar COLLATE NOCASE');
        const [p0, p1, p2, p3, excludeId] = params;
        const candidates = [p0, p1, p2, p3].filter(Boolean).map((v) => String(v).toLowerCase());
        const dup = users.filter((u) => u.id !== excludeId && (
          candidates.includes(u.username.toLowerCase()) ||
          (u.hwid && candidates.includes(u.hwid.toLowerCase()))
        ));
        return { rows: dup.map((d) => ({ id: d.id })), rowCount: dup.length };
      }
      if (s.startsWith('UPDATE users SET username = ?')) {
        if (failNextUpdate) {
          failNextUpdate = false;
          throw new Error('SQLITE_IOERR simulated failure');
        }
        const [uname, pass, hwid, alias, maxConn, expIso, expMs, status, bytesUsed, limitBytes, id] = params;
        const u = users.find((x) => x.id === id);
        Object.assign(u, {
          username: uname, password: pass, hwid, alias, max_connections: maxConn,
          expiration_date: expIso, expires_at_ms: expMs, status, bytes_used: bytesUsed, data_limit_bytes: limitBytes
        });
        return { rowCount: 1 };
      }
      if (s.startsWith("UPDATE users SET status = 'active'")) {
        const u = users.find((x) => x.id === params[0]);
        if (u) u.status = 'active';
        return { rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
  };

  const dependencies = {
    express: () => app,
    cors: () => () => {},
    'node:crypto': require('node:crypto'),
    './db': db,
    path: require('node:path'),
    jsonwebtoken: {},
    dotenv: { config() {} },
    './joif': require('./joif'),
    './account-reconciler': { startReconciler() {} },
    './backend-security': {
      ...security,
      sessionSecret: () => 'test-secret-p2-fixes-'.repeat(2),
      linuxMutex: security.createLinuxMutex(),
      async run(file, args, input) {
        commands.push({ file, args, input });
        if (file === 'ps') {
          healthPsCalls++;
          await new Promise((r) => setTimeout(r, 25));
          return 'user_plain 101 120 sshd: user_plain@pts/0\n';
        }
        if (file === 'iptables') {
          healthIptablesCalls++;
          await new Promise((r) => setTimeout(r, 25));
          return '';
        }
        if (file === 'sudo' && args.includes('chpasswd') && failChpasswdOnNext) {
          failChpasswdOnNext = false;
          const e = new Error('chpasswd failed');
          e.exitCode = 1;
          throw e;
        }
        return '';
      }
    }
  };
  dependencies.express.json = () => () => {};
  dependencies.express.static = () => () => {};

  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'server.js'), 'utf8'), {
    require: (n) => dependencies[n],
    __dirname,
    process: { platform: 'linux', env: {} },
    console: { log() {}, error() {} },
    setTimeout() {}
  });

  const call = async (key, req = {}) => {
    const res = { statusCode: 200, status(n) { this.statusCode = n; return this; }, set() { return this; }, json(b) { this.body = b; return this; } };
    await routes.get(key)({ body: {}, headers: {}, params: {}, ...req }, res);
    return res;
  };

  // 1. P2-02: /health single-flight ejecuta 1 sola sonda para 16 peticiones concurrentes
  const healthResults = await Promise.all([
    ...Array.from({ length: 8 }, () => call('GET /health')),
    ...Array.from({ length: 8 }, () => call('GET /api/health'))
  ]);
  for (const hr of healthResults) {
    assert.equal(hr.statusCode, 200);
    assert.equal(hr.body.online_connections, 1);
    assert.equal(hr.body.smartdns_ar, true);
  }
  assert.equal(healthPsCalls, 1);
  assert.equal(healthIptablesCalls, 1);

  // 2. P1-07 (Linux VM): /unlock en quota_exhausted devuelve 400 sin tocar Linux; PATCH fecha sin reset/aumento mantiene bloqueo; revoked no desbloquea; expired sí desbloquea
  commands.length = 0;
  const unlockQ = await call('POST /api/users/:username/unlock', { params: { username: 'user_quota' } });
  assert.equal(unlockQ.statusCode, 400);
  assert.equal(commands.length, 0);

  const patchQuotaDateOnly = await call('PATCH /api/users/:username', { params: { username: 'user_quota' }, body: { add_days: 10 } });
  assert.equal(patchQuotaDateOnly.statusCode, 200);
  assert.equal(patchQuotaDateOnly.body.user.status, 'quota_exhausted');
  assert.ok(!commands.some((c) => c.args.includes('-U')));

  const patchRevoked = await call('PATCH /api/users/:username', { params: { username: 'user_revoked' }, body: { add_days: 10 } });
  assert.equal(patchRevoked.statusCode, 200);
  assert.equal(patchRevoked.body.user.status, 'revoked');
  assert.ok(!commands.some((c) => c.args.includes('-U')));

  const patchExpired = await call('PATCH /api/users/:username', { params: { username: 'user_expired' }, body: { add_days: 10 } });
  assert.equal(patchExpired.statusCode, 200);
  assert.equal(patchExpired.body.user.status, 'active');
  assert.ok(commands.some((c) => c.args.includes('usermod') && c.args.includes('-U') && c.args.includes('user_expired')));

  // 3. P2-03: Duplicado COLLATE NOCASE en PATCH devuelve 409 sin tocar Linux
  commands.length = 0;
  const dupNocase = await call('PATCH /api/users/:username', { params: { username: 'user_sha512' }, body: { hwid: 'hwid_alpha' } });
  assert.equal(dupNocase.statusCode, 409);
  assert.equal(commands.length, 0);

  // 4. P2-03: Si falla chpasswd tras usermod -l, revierte usermod -l al username original
  commands.length = 0;
  failChpasswdOnNext = true;
  const failChpassRes = await call('PATCH /api/users/:username', { params: { username: 'user_plain' }, body: { hwid: 'HWID_TempFail' } });
  assert.equal(failChpassRes.statusCode, 500);
  assert.ok(commands.some((c) => c.args.includes('usermod') && c.args.includes('-l') && c.args[3] === 'HWID_TempFail' && c.args[5] === 'user_plain'));
  assert.ok(commands.some((c) => c.args.includes('usermod') && c.args.includes('-l') && c.args[3] === 'user_plain' && c.args[5] === 'HWID_TempFail'));
  assert.equal(users[0].username, 'user_plain');

  // 5. P2-03: Rollback compensatorio completo cuando falla SQLite UPDATE (plaintext + rename + chage)
  commands.length = 0;
  failNextUpdate = true;
  const failSqlPlain = await call('PATCH /api/users/:username', {
    params: { username: 'user_plain' },
    body: { hwid: 'HWID_RolledBack', add_days: 5 }
  });
  assert.equal(failSqlPlain.statusCode, 500);
  assert.match(failSqlPlain.body.code, /^ERR-[0-9A-F]{6}$/);
  assert.ok(commands.some((c) => c.args.includes('usermod') && c.args.includes('-l') && c.args[3] === 'user_plain' && c.args[5] === 'HWID_RolledBack'));
  assert.ok(commands.some((c) => c.args.includes('chpasswd') && !c.args.includes('-e') && c.input === 'user_plain:old-plain-password\n'));
  const chageCmds = commands.filter((c) => c.args.includes('chage'));
  assert.equal(chageCmds.length, 2);
  assert.equal(chageCmds[1].args[3], security.computeChageDate(users[0].expires_at_ms));
  assert.equal(users[0].username, 'user_plain');

  // 6. P2-03: Rollback compensatorio restaura clave SHA-512 con chpasswd -e si falla SQLite UPDATE
  commands.length = 0;
  failNextUpdate = true;
  const failSqlSha = await call('PATCH /api/users/:username', {
    params: { username: 'user_sha512' },
    body: { password: 'new-temp-password-123' }
  });
  assert.equal(failSqlSha.statusCode, 500);
  assert.ok(commands.some((c) => c.args.includes('chpasswd') && c.args.includes('-e') && c.input === `user_sha512:${sampleSha512}\n`));
  assert.equal(users[1].password, sampleSha512);

  // 7. P1-07 (UI): public/index.html muestra botón Ampliar / Reset -> openEditModal para quota_exhausted
  const indexHtml = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
  assert.ok(indexHtml.includes("u.status === 'quota_exhausted'"));
  assert.ok(indexHtml.includes('Ampliar / Reset'));
  assert.equal(indexHtml.includes('\r'), false);
});

test('TG-01: telegram-bot rejects sender_chat, forwards and via_bot in messages/callbacks and redacts secrets in all error logs', async () => {
  const bot = require('./telegram-bot');
  assert.equal(typeof bot.isAuthorizedTelegramCallback, 'function');
  assert.equal(typeof bot.redactSecrets, 'function');
  assert.equal(typeof bot.createTelegramBot, 'function');

  const validMsg = {
    text: '/status',
    chat: { id: -100999888, type: 'supergroup' },
    from: { id: 555666, is_bot: false }
  };
  assert.equal(bot.isAuthorizedTelegramMessage(validMsg, '-100999888', '555666'), true);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, sender_chat: { id: -100999888, type: 'channel' } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, forward_origin: { type: 'user' } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, forward_date: 1700000000 }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, forward_from: { id: 555666 } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, forward_from_chat: { id: -100111 } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramMessage({ ...validMsg, via_bot: { id: 42, is_bot: true } }, '-100999888', '555666'), false);

  const validCq = {
    id: 'cq-1',
    from: { id: 555666, is_bot: false },
    message: { message_id: 10, chat: { id: -100999888, type: 'supergroup' }, from: { id: 999, is_bot: true } },
    data: 'act:ok:0123456789abcdef'
  };
  assert.equal(bot.isAuthorizedTelegramCallback(validCq, '-100999888', '555666'), true);
  assert.equal(bot.isAuthorizedTelegramCallback({ ...validCq, from: { id: 777888, is_bot: false } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramCallback({ ...validCq, from: { id: 555666, is_bot: true } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramCallback({ ...validCq, message: undefined }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramCallback({ ...validCq, message: { ...validCq.message, sender_chat: { id: -100999888 } } }, '-100999888', '555666'), false);
  assert.equal(bot.isAuthorizedTelegramCallback({ ...validCq, message: { ...validCq.message, forward_origin: { type: 'channel' } } }, '-100999888', '555666'), false);

  const secretToken = '987654321:AAFakeSecretBotToken_XYZ';
  const secretApiKey = 'super-secret-api-key-999';
  const redacted = bot.redactSecrets(
    `Error calling https://api.telegram.org/bot${secretToken}/getUpdates with token=${secretToken} and key=${secretApiKey}`,
    secretToken,
    secretApiKey
  );
  assert.equal(redacted.includes(secretToken), false);
  assert.equal(redacted.includes(secretApiKey), false);
  assert.ok(redacted.includes('bot<REDACTED>'));

  // Verificar sanitización en console.error/logger.error de tgCall, sendMsg, checkAlerts y pollLoop
  const errorLogs = [];
  let failMode = 'tg';
  const mockBot = bot.createTelegramBot({
    botToken: secretToken,
    adminId: '111222',
    apiKey: secretApiKey,
    logger: {
      log() {},
      error(...args) { errorLogs.push(args.map(String).join(' ')); }
    },
    fetch: async (url) => {
      if (String(url).includes('api.telegram.org')) {
        if (failMode === 'tg_loop') {
          mockBot.stop();
          throw new Error(`request to https://api.telegram.org/bot${secretToken}/getUpdates failed`);
        }
        throw new Error(`fetch failed for https://api.telegram.org/bot${secretToken}/sendMessage`);
      }
      throw new Error(`localApi failed with key ${secretApiKey} and bot${secretToken}`);
    }
  });

  await assert.rejects(() => mockBot.tgCall('getUpdates', {}));
  await mockBot.sendMsg('hola');
  await mockBot.checkAlerts();
  failMode = 'tg_loop';
  await mockBot.pollLoop();

  assert.ok(errorLogs.length >= 3);
  for (const line of errorLogs) {
    assert.equal(line.includes(secretToken), false, 'BOT_TOKEN jamás debe aparecer en logs');
    assert.equal(line.includes(secretApiKey), false, 'API_KEY jamás debe aparecer en logs');
    assert.ok(line.includes('bot<REDACTED>') || line.includes('<REDACTED>'));
  }
});

test('TG-02: /online, /usuario, /por_vencer, /crear (<tg-spoiler>), /reset_trafico, /backup, forum thread_id, rate-limit and audit', async (t) => {
  const bot = require('./telegram-bot');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-tg02-'));
  const fakeDb = path.join(tmpRoot, 'database.sqlite');
  fs.writeFileSync(fakeDb, 'SQLITE_DUMMY_SOURCE', 'utf8');
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  let nowMs = 1_700_000_000_000;
  const tgCalls = [];
  const apiCalls = [];
  const auditLogs = [];
  const execCalls = [];
  const createdTempDirs = [];

  const sampleUsers = [
    {
      id: 1,
      username: 'alice_vip',
      alias: 'Alice <VIP>',
      hwid: 'HWID-ALICE-01',
      status: 'active',
      expiration_date: new Date(nowMs + 12 * 3600 * 1000).toISOString(),
      max_connections: 2,
      active_connections: 2,
      bytes_used: 512 * 1024 * 1024,
      data_limit_bytes: 2 * 1024 * 1024 * 1024,
      gb_used: '512.00 MB',
      limit_data: '2.00 GB'
    },
    {
      id: 2,
      username: 'bob_quota',
      alias: 'Bob Quota',
      hwid: 'HWID-BOB-02',
      status: 'quota_exhausted',
      expiration_date: new Date(nowMs + 10 * 86400000).toISOString(),
      max_connections: 1,
      active_connections: 0,
      bytes_used: 3 * 1024 * 1024 * 1024,
      data_limit_bytes: 2 * 1024 * 1024 * 1024,
      gb_used: '3.00 GB',
      limit_data: '2.00 GB'
    },
    {
      id: 3,
      username: 'carla_rev',
      alias: 'Carla Bloq',
      hwid: null,
      status: 'revoked',
      expiration_date: new Date(nowMs + 5 * 86400000).toISOString(),
      max_connections: 1,
      active_connections: 0,
      bytes_used: 0,
      data_limit_bytes: 0,
      gb_used: '0.00 MB',
      limit_data: 'Ilimitado'
    },
    {
      id: 4,
      username: 'dan_exp',
      alias: 'Dan Vencido',
      hwid: null,
      status: 'active',
      expiration_date: new Date(nowMs - 3600 * 1000).toISOString(),
      max_connections: 1,
      active_connections: 0,
      bytes_used: 0,
      data_limit_bytes: 0,
      gb_used: '0.00 MB',
      limit_data: 'Ilimitado'
    }
  ];

  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG02',
    adminId: '-100777666',
    adminUserIds: '555666',
    apiKey: 'api-key-tg02',
    operatingMode: 'STANDALONE',
    dbPath: fakeDb,
    now: () => nowMs,
    logger: {
      log(msg) { auditLogs.push(String(msg)); },
      error() {}
    },
    execFile(file, args, opts, cb) {
      execCalls.push({ file, args, opts });
      const backupArg = args[1] || '';
      const match = backupArg.match(/^\.backup '(.+)'$/);
      if (match) {
        const destPath = match[1].replace(/''/g, "'");
        createdTempDirs.push(path.dirname(destPath));
        fs.writeFileSync(destPath, 'BACKUP_BYTES_OK', 'utf8');
      }
      cb(null, '', '');
    },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('api.telegram.org')) {
        const method = u.split('/').pop();
        if (method === 'sendDocument') {
          const docFile = opts.body.get('document');
          const bytes = docFile ? Buffer.from(await docFile.arrayBuffer()).toString('utf8') : '';
          tgCalls.push({
            method,
            chat_id: opts.body.get('chat_id'),
            message_thread_id: opts.body.get('message_thread_id'),
            filename: docFile?.name,
            bytes
          });
          return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), { status: 200 });
        }
        const payload = JSON.parse(opts.body);
        tgCalls.push({ method, payload });
        return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), { status: 200 });
      }
      const route = u.replace('http://127.0.0.1:3000', '');
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      apiCalls.push({ method: opts.method, route, body });
      if (opts.method === 'GET' && route === '/api/users') {
        return new Response(JSON.stringify(sampleUsers), { status: 200 });
      }
      if (opts.method === 'POST' && route === '/api/users') {
        return new Response(JSON.stringify({ message: 'Usuario creado con éxito', username: body.username }), { status: 201 });
      }
      if (opts.method === 'PATCH' && route.startsWith('/api/users/')) {
        return new Response(JSON.stringify({ message: 'Cuenta actualizada', user: { username: 'alice_vip' } }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 404 });
    }
  });

  const metaThread = { fromId: 555666, chatId: -100777666, threadId: 42 };

  // /online (en hilo forum 42 + HTML escaped)
  await instance.handleCommand('/online', metaThread);
  const onlineMsg = tgCalls.at(-1).payload;
  assert.equal(onlineMsg.message_thread_id, 42);
  assert.ok(onlineMsg.text.includes('Alice &lt;VIP&gt;'));
  assert.ok(onlineMsg.text.includes('2/2'));
  assert.ok(onlineMsg.text.includes('512.00 MB'));
  assert.equal(onlineMsg.text.includes('bob_quota'), false);

  // /usuario por HWID case-insensitive y alias /info para estados varios
  await instance.handleCommand('/usuario hwid-alice-01', metaThread);
  const userAlice = tgCalls.at(-1).payload;
  assert.ok(userAlice.text.includes('ACTIVO'));
  assert.ok(userAlice.text.includes('2.00 GB'));
  assert.equal(userAlice.reply_markup.inline_keyboard[0][0].callback_data, 'qa:r30:alice_vip');
  assert.equal(userAlice.reply_markup.inline_keyboard[1][0].callback_data, 'qa:blk:alice_vip');

  await instance.handleCommand('/info bob quota', metaThread);
  assert.ok(tgCalls.at(-1).payload.text.includes('CUOTA AGOTADA'));
  await instance.handleCommand('/usuario carla_rev', metaThread);
  const userCarla = tgCalls.at(-1).payload;
  assert.ok(userCarla.text.includes('BLOQUEADO'));
  assert.equal(userCarla.reply_markup.inline_keyboard[1][0].callback_data, 'qa:ulk:carla_rev');
  await instance.handleCommand('/usuario dan_exp', metaThread);
  assert.ok(tgCalls.at(-1).payload.text.includes('VENCIDO'));

  // /por_vencer
  await instance.handleCommand('/por_vencer 24', metaThread);
  const expMsg = tgCalls.at(-1).payload;
  assert.ok(expMsg.text.includes('Alice &lt;VIP&gt;'));
  assert.equal(expMsg.text.includes('Bob Quota'), false);
  assert.equal(expMsg.text.includes('Dan Vencido'), false);

  // /crear con <tg-spoiler> y sin ':' en password ni en logs de auditoría
  await instance.handleCommand('/crear newvip 30 3 15', metaThread);
  const createApi = apiCalls.find((c) => c.method === 'POST' && c.route === '/api/users');
  assert.ok(createApi);
  assert.equal(createApi.body.username, 'newvip');
  assert.equal(createApi.body.max_connections, 3);
  assert.equal(createApi.body.data_limit_gb, 15);
  assert.equal(createApi.body.password.includes(':'), false);
  const createMsg = tgCalls.at(-1).payload;
  assert.ok(createMsg.text.includes(`<tg-spoiler>${bot.escapeHtml(createApi.body.password)}</tg-spoiler>`));
  assert.ok(auditLogs.some((l) => l === '[TG-BOT][AUDIT] admin=555666 cmd=/crear'));
  assert.equal(auditLogs.some((l) => l.includes(createApi.body.password)), false);

  // Cooldown 30s en /crear
  await instance.handleCommand('/crear newvip2 30', metaThread);
  assert.ok(tgCalls.at(-1).payload.text.includes('Espera'));

  // /reset_trafico
  await instance.handleCommand('/reset_trafico alice_vip', metaThread);
  const resetCall = apiCalls.find((c) => c.method === 'PATCH' && c.route === '/api/users/alice_vip');
  assert.deepEqual(resetCall.body, { reset_traffic: true });
  assert.ok(tgCalls.at(-1).payload.text.includes('0.00 MB'));

  // /backup atómico WAL-safe + FormData + cleanup de tempdir + cooldown 30s
  await instance.handleCommand('/backup', metaThread);
  assert.equal(execCalls.length, 1);
  assert.equal(execCalls[0].file, 'sqlite3');
  assert.equal(execCalls[0].opts.shell, false);
  assert.equal(execCalls[0].args[0], fakeDb);
  assert.match(execCalls[0].args[1], /^\.backup '.+\.sqlite'$/);
  const docCall = tgCalls.at(-1);
  assert.equal(docCall.method, 'sendDocument');
  assert.equal(docCall.chat_id, '-100777666');
  assert.equal(docCall.message_thread_id, '42');
  assert.equal(docCall.bytes, 'BACKUP_BYTES_OK');
  assert.equal(fs.existsSync(createdTempDirs[0]), false, 'Directorio temporal de backup debe eliminarse en finally');

  await instance.handleCommand('/backup', metaThread);
  assert.ok(tgCalls.at(-1).payload.text.includes('Espera'));

  // Fallo en execFile durante /backup también limpia el directorio temporal en finally
  let failTempDir = null;
  const failBackupBot = bot.createTelegramBot({
    botToken: '111:TOKEN_TG02_FAIL',
    adminId: '111222',
    dbPath: fakeDb,
    logger: { log() {}, error() {} },
    execFile(_file, args, _opts, cb) {
      const m = (args[1] || '').match(/^\.backup '(.+)'$/);
      if (m) failTempDir = path.dirname(m[1].replace(/''/g, "'"));
      cb(new Error('sqlite3 disk full'));
    },
    fetch: async (_url, opts = {}) => {
      tgCalls.push({ method: 'sendMessage', payload: JSON.parse(opts.body) });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
    }
  });
  await failBackupBot.handleCommand('/backup');
  assert.ok(failTempDir);
  assert.equal(fs.existsSync(failTempDir), false);
  assert.ok(tgCalls.at(-1).payload.text.includes('No se pudo generar el respaldo'));

  // Rate-limit por from.id (máx 15 comandos / 60s)
  for (let i = 0; i < 6; i++) {
    await instance.handleCommand('/help', { fromId: 555666, chatId: -100777666 });
  }
  assert.ok(tgCalls.at(-1).payload.text.includes('Demasiados comandos'));
  // Otro admin tiene su propio bucket
  await instance.handleCommand('/help', { fromId: 999888, chatId: -100777666 });
  assert.ok(tgCalls.at(-1).payload.text.includes('Comandos disponibles'));
});

test('TG-03: 2-step confirmation for /purgar, /bloquear and /usuario quick actions enforces owner, single-use, TTL and cancel', async () => {
  const bot = require('./telegram-bot');
  let nowMs = 1_700_000_000_000;
  const tgCalls = [];
  const apiCalls = [];

  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG03',
    adminId: '-100111222',
    adminUserIds: '101,202',
    operatingMode: 'STANDALONE',
    now: () => nowMs,
    logger: { log() {}, error() {} },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('api.telegram.org')) {
        const method = u.split('/').pop();
        const payload = JSON.parse(opts.body);
        tgCalls.push({ method, payload });
        return new Response(JSON.stringify({ ok: true, result: { message_id: 500 + tgCalls.length } }), { status: 200 });
      }
      const route = u.replace('http://127.0.0.1:3000', '');
      apiCalls.push({ method: opts.method, route, body: opts.body ? JSON.parse(opts.body) : undefined });
      return new Response(JSON.stringify({ message: 'Purga completada: 2 cuentas Demo eliminadas.' }), { status: 200 });
    }
  });

  // 1. /purgar genera botones y rechaza clic de otro from.id sin consumir el token
  await instance.handleCommand('/purgar', { fromId: 101, chatId: -100111222, threadId: 7 });
  const purgePrompt = tgCalls.findLast((c) => c.method === 'sendMessage').payload;
  const okCb = purgePrompt.reply_markup.inline_keyboard[0][0].callback_data;
  const noCb = purgePrompt.reply_markup.inline_keyboard[0][1].callback_data;
  assert.match(okCb, /^act:ok:[0-9a-f]{16}$/);
  assert.match(noCb, /^act:no:[0-9a-f]{16}$/);

  const wrongAdminRes = await instance.handleCallbackQuery({
    id: 'cq-wrong',
    from: { id: 202, is_bot: false },
    message: { message_id: 501, chat: { id: -100111222, type: 'supergroup' }, message_thread_id: 7 },
    data: okCb
  });
  assert.equal(wrongAdminRes.status, 'forbidden_user');
  assert.equal(apiCalls.length, 0);
  assert.equal(instance.getPendingCount(), 1);

  // El creador (101) confirma -> ejecuta purge-demos y borra el token (un solo uso)
  const rightAdminRes = await instance.handleCallbackQuery({
    id: 'cq-right',
    from: { id: 101, is_bot: false },
    message: { message_id: 501, chat: { id: -100111222, type: 'supergroup' }, message_thread_id: 7 },
    data: okCb
  });
  assert.equal(rightAdminRes.status, 'executed');
  assert.equal(apiCalls.length, 1);
  assert.equal(apiCalls[0].route, '/api/users/purge-demos');
  assert.equal(instance.getPendingCount(), 0);

  // Reintento del mismo token -> rechazado
  const replayRes = await instance.handleCallbackQuery({
    id: 'cq-replay',
    from: { id: 101, is_bot: false },
    message: { message_id: 501, chat: { id: -100111222, type: 'supergroup' } },
    data: okCb
  });
  assert.equal(replayRes.status, 'missing');
  assert.equal(apiCalls.length, 1);

  // 2. /bloquear y expiración TTL (60s)
  await instance.handleCommand('/bloquear alice_vip', { fromId: 101, chatId: -100111222 });
  const blkPrompt = tgCalls.findLast((c) => c.method === 'sendMessage').payload;
  const blkOkCb = blkPrompt.reply_markup.inline_keyboard[0][0].callback_data;
  nowMs += 61 * 1000;
  const expiredRes = await instance.handleCallbackQuery({
    id: 'cq-exp',
    from: { id: 101, is_bot: false },
    message: { message_id: 505, chat: { id: -100111222, type: 'supergroup' } },
    data: blkOkCb
  });
  assert.equal(expiredRes.status, 'expired');
  assert.equal(apiCalls.length, 1);

  // 3. /bloquear confirmado por creador + botón rápido desde /usuario + cancelar
  await instance.handleCommand('/bloquear alice_vip', { fromId: 202, chatId: -100111222 });
  const blkOk2 = tgCalls.findLast((c) => c.method === 'sendMessage').payload.reply_markup.inline_keyboard[0][0].callback_data;
  const blkExec = await instance.handleCallbackQuery({
    id: 'cq-blk-ok',
    from: { id: 202, is_bot: false },
    message: { message_id: 509, chat: { id: -100111222, type: 'supergroup' } },
    data: blkOk2
  });
  assert.equal(blkExec.status, 'executed');
  assert.equal(apiCalls.at(-1).route, '/api/users/alice_vip/revoke');

  // Botón rápido qa:r30:alice_vip abre confirmación de 2 pasos y cancelar no llama API
  const qaPromptRes = await instance.handleCallbackQuery({
    id: 'cq-qa',
    from: { id: 202, is_bot: false },
    message: { message_id: 512, chat: { id: -100111222, type: 'supergroup' } },
    data: 'qa:r30:alice_vip'
  });
  assert.equal(qaPromptRes.status, 'prompted');
  const cancelCb = tgCalls.findLast((c) => c.method === 'sendMessage').payload.reply_markup.inline_keyboard[0][1].callback_data;
  const prevApiCount = apiCalls.length;
  const cancelRes = await instance.handleCallbackQuery({
    id: 'cq-cancel',
    from: { id: 202, is_bot: false },
    message: { message_id: 514, chat: { id: -100111222, type: 'supergroup' } },
    data: cancelCb
  });
  assert.equal(cancelRes.status, 'cancelled');
  assert.equal(apiCalls.length, prevApiCount);

  // Tope máximo 100 entradas pendientes
  for (let i = 0; i < 120; i++) {
    await instance.handleCommand(`/bloquear u_${i}`, { fromId: 202, chatId: -100111222 });
  }
  assert.ok(instance.getPendingCount() <= 100);
});

test('TG-04: MANAGED mode blocks mutating commands (/crear, /reset_trafico, /backup, etc.) and callbacks while keeping read-only queries operational', async () => {
  const bot = require('./telegram-bot');
  const tgCalls = [];
  const apiCalls = [];

  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG04',
    adminId: '111222',
    operatingMode: 'MANAGED',
    rateLimitMax: 50,
    logger: { log() {}, error() {} },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('api.telegram.org')) {
        tgCalls.push({ method: u.split('/').pop(), payload: JSON.parse(opts.body) });
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
      }
      const route = u.replace('http://127.0.0.1:3000', '');
      apiCalls.push({ method: opts.method, route });
      if (route === '/api/users') {
        return new Response(JSON.stringify([
          { username: 'm_user', alias: 'Managed U', status: 'active', expiration_date: '2099-01-01T00:00:00Z', active_connections: 1, max_connections: 2, gb_used: '10.00 MB', limit_data: 'Ilimitado' }
        ]), { status: 200 });
      }
      if (route === '/api/system/status') {
        return new Response(JSON.stringify({ hostname: 'vps-m', ram_percent: 25, ram_used_mb: 250, ram_total_mb: 1000, load_avg: [0.1], active_users: 1, total_users: 1, online_connections: 1, total_gb_used: '10.00 MB', services: {} }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }
  });

  for (const cmd of ['/demo', '/crear u1 30', '/renovar u1 30', '/bloquear u1', '/desbloquear u1', '/purgar', '/reset_trafico u1', '/backup']) {
    await instance.handleCommand(cmd);
    assert.ok(tgCalls.at(-1).payload.text.includes('MANAGED'));
  }
  assert.equal(apiCalls.length, 0);

  // Callbacks mutadores bloqueados en MANAGED
  const cbQa = await instance.handleCallbackQuery({
    id: 'cq-m1',
    from: { id: 111222, is_bot: false },
    message: { message_id: 1, chat: { id: 111222, type: 'private' } },
    data: 'qa:r30:m_user'
  });
  assert.equal(cbQa.status, 'blocked_managed');
  const cbAct = await instance.handleCallbackQuery({
    id: 'cq-m2',
    from: { id: 111222, is_bot: false },
    message: { message_id: 1, chat: { id: 111222, type: 'private' } },
    data: 'act:ok:0123456789abcdef'
  });
  assert.equal(cbAct.status, 'blocked_managed');
  assert.equal(apiCalls.length, 0);

  // Consultas de solo lectura siguen operativas (/status, /online, /usuario sin botones, /por_vencer, /help)
  await instance.handleCommand('/status');
  await instance.handleCommand('/online');
  await instance.handleCommand('/usuario m_user');
  assert.equal(tgCalls.at(-1).payload.reply_markup, undefined);
  await instance.handleCommand('/por_vencer 48');
  await instance.handleCommand('/help');
  assert.ok(apiCalls.some((c) => c.route === '/api/system/status'));
  assert.ok(apiCalls.some((c) => c.route === '/api/users'));
});

test('TG-05: checkAlerts fires joif.service down after 3 failed /health cycles, recovery, and disk >= 90% with 30m cooldown', async (t) => {
  const bot = require('./telegram-bot');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-tg05-'));
  const smartStateFile = path.join(dir, 'smartdns-state');
  fs.writeFileSync(smartStateFile, 'ACTIVE', 'utf8');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  let nowMs = 1_700_000_000_000;
  let healthOk = false;
  let diskAvail = 20; // 80% used
  let ramPercent = 50;
  const sentMessages = [];

  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG05',
    adminId: '111222',
    smartDnsStatePath: smartStateFile,
    now: () => nowMs,
    fs: {
      ...fs,
      statfsSync: () => ({ blocks: 100, bfree: diskAvail, bavail: diskAvail })
    },
    logger: { log() {}, error() {} },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('api.telegram.org')) {
        const payload = JSON.parse(opts.body);
        sentMessages.push(payload.text);
        return new Response(JSON.stringify({ ok: true, result: { message_id: sentMessages.length } }), { status: 200 });
      }
      if (u.endsWith('/health')) {
        if (!healthOk) return new Response(JSON.stringify({ status: 'down' }), { status: 503 });
        return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
      }
      if (u.endsWith('/api/system/status')) {
        return new Response(JSON.stringify({ hostname: 'vps-a', ram_percent: ramPercent, ram_used_mb: 900, ram_total_mb: 1000 }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    }
  });

  // 2 fallos seguidos no alertan aún; al 3er fallo dispara alerta de caída
  await instance.checkAlerts();
  await instance.checkAlerts();
  assert.equal(sentMessages.some((m) => m.includes('Caída de API Local')), false);
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('Caída de API Local')).length, 1);

  // Un 4º fallo no duplica alerta
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('Caída de API Local')).length, 1);

  // Recuperación de /health dispara alerta de recuperación
  healthOk = true;
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('API Local Recuperada')).length, 1);

  // Disco >= 90% dispara alerta con cooldown de 30m
  diskAvail = 8; // 92% usado
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('Alerta Disco Alto')).length, 1);
  nowMs += 10 * 60 * 1000;
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('Alerta Disco Alto')).length, 1);
  nowMs += 21 * 60 * 1000;
  await instance.checkAlerts();
  assert.equal(sentMessages.filter((m) => m.includes('Alerta Disco Alto')).length, 2);

  // RAM >= 90% y SmartDNS failover/recuperación conservados
  ramPercent = 94;
  fs.writeFileSync(smartStateFile, 'FAILOVER', 'utf8');
  await instance.checkAlerts();
  assert.ok(sentMessages.some((m) => m.includes('Alerta RAM Alta')));
  assert.ok(sentMessages.some((m) => m.includes('Smart DNS en FAILOVER')));

  fs.writeFileSync(smartStateFile, 'ACTIVE', 'utf8');
  await instance.checkAlerts();
  assert.ok(sentMessages.some((m) => m.includes('Smart DNS Recuperado')));
});

test('TG-06: pollLoop requests allowed_updates=[message,callback_query] and stop() aborts in-flight getUpdates cleanly', async () => {
  const bot = require('./telegram-bot');
  const getUpdatesPayloads = [];
  const handledMessages = [];
  const errorLogs = [];
  let pollCount = 0;
  const handledCallbacks = [];
  let inFlightSignal = null;
  let notifyInFlight;
  const inFlightReady = new Promise((resolve) => { notifyInFlight = resolve; });

  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG06',
    adminId: '111222',
    logger: { log() {}, error(...args) { errorLogs.push(args.join(' ')); } },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.endsWith('/getUpdates')) {
        const body = JSON.parse(opts.body);
        getUpdatesPayloads.push(body);
        pollCount++;
        if (pollCount === 1) {
          return new Response(JSON.stringify({
            ok: true,
            result: [
              { update_id: 1, message: { text: '/help', chat: { id: 111222, type: 'private' }, from: { id: 111222, is_bot: false }, sender_chat: { id: 111222 } } },
              { update_id: 2, message: { text: '/help', chat: { id: 111222, type: 'private' }, from: { id: 111222, is_bot: false } } },
              { update_id: 3, callback_query: { id: 'cq-bad', from: { id: 999999, is_bot: false }, message: { message_id: 1, chat: { id: 111222, type: 'private' } }, data: 'qa:r30:alice' } },
              { update_id: 4, callback_query: { id: 'cq-good', from: { id: 111222, is_bot: false }, message: { message_id: 2, chat: { id: 111222, type: 'private' } }, data: 'qa:r30:alice' } }
            ]
          }), { status: 200 });
        }
        inFlightSignal = opts.signal;
        notifyInFlight();
        return new Promise((_resolve, reject) => {
          opts.signal.addEventListener('abort', () => {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            reject(err);
          }, { once: true });
        });
      }
      if (u.endsWith('/answerCallbackQuery')) {
        handledCallbacks.push(JSON.parse(opts.body));
        return new Response(JSON.stringify({ ok: true, result: true }), { status: 200 });
      }
      if (u.endsWith('/sendMessage')) {
        handledMessages.push(JSON.parse(opts.body).text);
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    }
  });

  const loopPromise = instance.pollLoop();
  await inFlightReady;
  assert.deepEqual(getUpdatesPayloads[0].allowed_updates, ['message', 'callback_query']);
  assert.equal(handledMessages.length, 2);
  assert.equal(handledCallbacks.length, 1);
  assert.equal(handledCallbacks[0].callback_query_id, 'cq-good');
  assert.equal(inFlightSignal.aborted, false);

  await instance.stop();
  await loopPromise;
  assert.equal(inFlightSignal.aborted, true);
  assert.equal(errorLogs.length, 0);
});

test('TG-07: telegram-bot integrates end-to-end with an isolated real server.js API instance', async (t) => {
  const bot = require('./telegram-bot');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'joif-tg07-'));
  for (const f of ['server.js', 'db.js', 'backend-security.js', 'account-reconciler.js', 'joif.js']) {
    fs.copyFileSync(path.join(__dirname, f), path.join(dir, f));
  }
  fs.mkdirSync(path.join(dir, 'public'));

  const port = await new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
  const apiKey = 'tg07-local-api-key-32-chars-minimum';
  const child = spawn(process.execPath, [path.join(dir, 'server.js')], {
    env: {
      ...process.env,
      NODE_PATH: [path.join(__dirname, 'node_modules'), process.env.NODE_PATH].filter(Boolean).join(path.delimiter),
      PORT: String(port),
      API_KEY: apiKey,
      SESSION_SECRET: 'tg07-session-secret-'.repeat(3)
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
    const timer = setTimeout(() => reject(Error('Backend aislado TG-07 no arrancó.')), 10000);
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
      reject(Error('Backend aislado TG-07 terminó antes de arrancar.'));
    });
  });

  const tgCalls = [];
  const realFetch = globalThis.fetch;
  const instance = bot.createTelegramBot({
    botToken: '111:TOKEN_TG07',
    adminId: '111222',
    apiPort: port,
    apiKey,
    operatingMode: 'STANDALONE',
    logger: { log() {}, error() {} },
    fetch: async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('api.telegram.org')) {
        const method = u.split('/').pop();
        tgCalls.push({ method, payload: JSON.parse(opts.body) });
        return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), { status: 200 });
      }
      return realFetch(url, opts);
    }
  });

  await instance.handleCommand('/crear real_tg_01 10 2 5');
  const createdMsg = tgCalls.at(-1).payload.text;
  assert.ok(createdMsg.includes('Cuenta VIP Creada'));
  assert.ok(createdMsg.includes('<tg-spoiler>'));

  await instance.handleCommand('/usuario real_tg_01');
  const userMsg = tgCalls.at(-1).payload.text;
  assert.ok(userMsg.includes('ACTIVO'));
  assert.ok(userMsg.includes('5.00 GB'));

  await instance.handleCommand('/reset_trafico real_tg_01');
  assert.ok(tgCalls.at(-1).payload.text.includes('0.00 MB'));

  await instance.handleCommand('/bloquear real_tg_01');
  const blkCb = tgCalls.at(-1).payload.reply_markup.inline_keyboard[0][0].callback_data;
  await instance.handleCallbackQuery({
    id: 'cq-real-blk',
    from: { id: 111222, is_bot: false },
    message: { message_id: 10, chat: { id: 111222, type: 'private' } },
    data: blkCb
  });
  assert.ok(tgCalls.at(-1).payload.text.includes('bloqueada'));

  await instance.handleCommand('/usuario real_tg_01');
  assert.ok(tgCalls.at(-1).payload.text.includes('BLOQUEADO'));

  await instance.handleCommand('/desbloquear real_tg_01');
  assert.ok(tgCalls.at(-1).payload.text.includes('reactivada'));

  await instance.handleCommand('/status');
  assert.ok(tgCalls.at(-1).payload.text.includes('1</b> activos'));

  await instance.checkAlerts();
});


