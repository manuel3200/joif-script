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

