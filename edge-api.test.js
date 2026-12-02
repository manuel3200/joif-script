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
  const login=await post('/api/auth/login',{username:'admin',password});assert.equal(login.status,200);const {token}=await login.json();
  assert.equal((await post('/api/users',{username:'stage2test',password:'temporary-account-123',expiration_date:'2099-01-01',max_connections:1},token)).status,201);
  assert.equal((await fetch(base+'/health')).status,200);
  assert.equal((await fetch(base+'/check')).status,401);
  const checkRes = await fetch(base+'/check/stage2test');
  assert.equal(checkRes.status,200);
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
  const sysRes = await fetch(base+'/api/system/status',{headers:{Authorization:'Bearer '+token}});
  assert.equal(sysRes.status,200);
  const sysBody = await sysRes.json();
  assert.equal(sysBody.total_users,1);
  assert.equal(sysBody.active_users,1);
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
  await new Promise((resolve) => rawDb.close(resolve));

  const multiCheck = await fetch(base + '/check/SHARED-HWID-99');
  assert.equal(multiCheck.status, 200);
  const multiBody = await multiCheck.json();
  assert.equal(multiBody.username, 'v_seat_active_02');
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

