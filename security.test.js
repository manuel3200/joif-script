const {test}=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), os=require('node:os'), path=require('node:path');
const security=require('./backend-security');
function fixture(t) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mivpn-stage2-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return dir; }
test('account validation prevents command injection and invalid dates', () => {
  const good = { username: 'testuser', password: 'Pass!123456789', expiration_date: '2099-12-01', max_connections: 2 };
  assert.equal(security.validateAccount(good).date, '2099-12-01');
  const hwidAcc = security.validateAccount({ ...good, hwid: 'h9c69d562f2c697f7c15953eb6706e35' });
  assert.equal(hwidAcc.hwid, 'h9c69d562f2c697f7c15953eb6706e35');
  assert.equal(hwidAcc.nativeName, 'h9c69d562f2c697f7c15953eb6706e35');
  assert.equal(hwidAcc.alias, 'testuser');
  for (const username of ['root', '-f', 'x;touch file', 'x\nroot']) assert.throws(() => security.validateAccount({ ...good, username }));
  assert.throws(() => security.validateAccount({ ...good, password: 'pass\nroot:evil' }));
  assert.throws(() => security.validateAccount({ ...good, expiration_date: '2099-02-30' }));
  assert.throws(() => security.validateAccount({ ...good, max_connections: -1 }));
});
test('password hashes and session keys are persistent without fixed secrets', t => {
  const saved = security.hashPassword('authorized-password'); assert.notEqual(saved, 'authorized-password');
  assert.ok(security.verifyPassword('authorized-password', saved)); assert.ok(!security.verifyPassword('wrong', saved));
  const dir = fixture(t); assert.equal(security.sessionSecret(dir, {}), security.sessionSecret(dir, {}));
  assert.throws(() => security.sessionSecret(dir, { SESSION_SECRET: 'default_secret_key' }));
});
test('session accounting matches exact SSH user across OpenSSH legacy, sshd-session without @, and user-owner formats', () => {
  assert.deepEqual(security.sessions('120 sshd: testuser@notty\n999 sshd: another@pts/0\n123 sshd: testuser [priv]', 'testuser'), { count: 1, time: '0:02:00' });
  assert.deepEqual(security.sessions('185 sshd-session: testuser@notty\n999 sshd-session: another@pts/0\n60 sshd-session: testuser', 'testuser'), { count: 2, time: '0:03:05' });
  assert.deepEqual(security.sessions('USER ELAPSED COMMAND\nroot 185 sshd-session: joif01 [priv]\njoif01 185 sshd-session: joif01\njoif01 40 sshd-session: joif01@notty\njoif01 15 /usr/sbin/dropbear -p 143', 'joif01'), { count: 3, time: '0:03:05' });
});
test('traffic collector parses /proc/pid/io deltas accurately and formats MB/GB', async () => {
  assert.equal(security.formatTrafficBytes(0), '0.00 MB');
  assert.equal(security.formatTrafficBytes(50 * 1024 * 1024), '50.00 MB');
  assert.equal(security.formatTrafficBytes(1.5 * 1024 * 1024 * 1024), '1.50 GB');
  assert.equal(security.parseProcIoBytes('rchar: 2048\nwchar: 4096\n'), 3072);
  let ioTick = 1;
  const collector = security.createTrafficCollector({
    listSessions: async () => security.sessionPids('USER PID ELAPSED COMMAND\nroot 100 50 sshd-session: joif01 [priv]\njoif01 101 50 sshd-session: joif01\njoif01 102 20 sshd-session: joif01@notty'),
    readProcIo: pid => pid === 101 ? `rchar: ${ioTick * 2000}\nwchar: ${ioTick * 2000}\n` : `rchar: ${ioTick * 1000}\nwchar: ${ioTick * 1000}\n`
  });
  const writes = [];
  const mockDb = { async query(sql, params) { writes.push({ sql, params }); } };
  await collector.flushToDb(mockDb);
  assert.deepEqual(writes[0].params, [3000, 'joif01']);
  ioTick = 3;
  await collector.flushToDb(mockDb);
  assert.deepEqual(writes[1].params, [6000, 'joif01']);
});
test('rate limiter and user patch validator enforce limits and sanitize edits', () => {
  const limiter = security.createRateLimiter({ windowMs: 10000, max: 2 });
  assert.equal(limiter('1.2.3.4', 1000).allowed, true);
  assert.equal(limiter('1.2.3.4', 2000).allowed, true);
  assert.equal(limiter('1.2.3.4', 3000).allowed, false);
  assert.equal(limiter('1.2.3.4', 12000).allowed, true);
  const existing = { expiration_date: '2026-01-01T00:00:00.000Z' };
  const p = security.validateUserPatch({ add_days: 30, max_connections: 4, reset_traffic: true }, existing, Date.parse('2026-11-01T00:00:00Z'));
  assert.equal(p.max_connections, 4);
  assert.equal(p.isFuture, true);
  assert.equal(p.reset_traffic, true);
  assert.throws(() => security.validateUserPatch({ max_connections: 999 }, existing));
  assert.throws(() => security.validateUserPatch({}, existing));
});
test('setup, update.sh and network_tuning.sh unify OpenSSH keepalive (20s x 3) with sshd -t validation and rollback', () => {
  const readScript = (...parts) => fs.readFileSync(path.join(__dirname, ...parts), 'utf8');
  const setupScript = readScript('setup');
  const updateScript = readScript('update.sh');
  const tuningScript = readScript('modules', 'system', 'network_tuning.sh');
  const utilsScript = readScript('core', 'utils.sh');

  for (const [name, content] of [['setup', setupScript], ['update.sh', updateScript], ['network_tuning.sh', tuningScript]]) {
    assert.equal(content.includes('\r\n'), false, `${name} debe mantener saltos de línea LF`);
  }

  // setup: 01-password-auth.conf con ClientAliveInterval 20 / ClientAliveCountMax 3, backup/rollback y sshd -t antes de recargar
  assert.match(setupScript, /01-password-auth\.conf/);
  assert.match(setupScript, /^ClientAliveInterval 20$/m);
  assert.match(setupScript, /^ClientAliveCountMax 3$/m);
  assert.doesNotMatch(setupScript, /^ClientAliveInterval 30$/m);
  assert.doesNotMatch(setupScript, /^ClientAliveCountMax 2$/m);
  assert.match(setupScript, /cp -a "\$AUTH_CONF" "\$AUTH_BAK"/);
  assert.match(setupScript, /mv -f "\$AUTH_BAK" "\$AUTH_CONF"/);
  assert.ok(setupScript.indexOf('sshd -t') > 0 && setupScript.indexOf('sshd -t') < setupScript.indexOf('safe_reload_ssh'));
  assert.ok(utilsScript.includes('if ! sshd -t') && utilsScript.indexOf('if ! sshd -t') < utilsScript.indexOf('systemctl reload ssh'));

  // network_tuning.sh: 99-vpn-speed.conf y 01-password-auth.conf a 20 / 3, backup + rollback conjunto y sshd -t antes de reload
  assert.match(tuningScript, /SSH_CONF="\/etc\/ssh\/sshd_config\.d\/99-vpn-speed\.conf"/);
  assert.match(tuningScript, /SSH_AUTH_CONF="\/etc\/ssh\/sshd_config\.d\/01-password-auth\.conf"/);
  assert.match(tuningScript, /^ClientAliveInterval 20$/m);
  assert.match(tuningScript, /^ClientAliveCountMax 3$/m);
  assert.doesNotMatch(tuningScript, /^ClientAliveInterval 15$/m);
  assert.doesNotMatch(tuningScript, /^ClientAliveCountMax 4$/m);
  assert.match(tuningScript, /cp -a "\$SSH_AUTH_CONF" "\$SSH_AUTH_BACKUP"/);
  assert.match(tuningScript, /mv -f "\$SSH_AUTH_BACKUP" "\$SSH_AUTH_CONF"/);
  assert.match(tuningScript, /mv -f "\$SSH_BACKUP" "\$SSH_CONF"/);
  assert.ok(tuningScript.indexOf('if sshd -t') > 0 && tuningScript.indexOf('if sshd -t') < tuningScript.indexOf('systemctl reload ssh'));

  // update.sh: migra 01-password-auth.conf (30 -> 20/3) y 99-vpn-speed.conf (15 -> 20/3) con backup, sshd -t, rollback y reload seguro
  assert.match(updateScript, /migrate_ssh_keepalive "\/etc\/ssh\/sshd_config\.d\/01-password-auth\.conf" "30"/);
  assert.match(updateScript, /migrate_ssh_keepalive "\/etc\/ssh\/sshd_config\.d\/99-vpn-speed\.conf" "15"/);
  assert.ok(updateScript.includes('ClientAliveInterval 20'));
  assert.ok(updateScript.includes('ClientAliveCountMax 3'));
  assert.match(updateScript, /cp -a "\$conf" "\$bak"/);
  assert.match(updateScript, /mv -f "\$bak" "\$conf"/);
  const keepaliveBlock = updateScript.slice(updateScript.indexOf('migrate_ssh_keepalive()'));
  assert.ok(keepaliveBlock.indexOf('if sshd -t') > 0);
  assert.ok(keepaliveBlock.indexOf('sshd -t') < keepaliveBlock.indexOf('systemctl reload ssh'));
  assert.match(keepaliveBlock, /systemctl reload ssh .* \|\| systemctl reload sshd/);
});

test('VPS-18: traffic collector preserves lastByPid on transient readProcIo failure and serializes concurrent sampleDeltas/flushToDb', async () => {
  let step = 0;
  let listCalls = 0;
  const collector = security.createTrafficCollector({
    listSessions: async () => {
      listCalls++;
      await new Promise((r) => setTimeout(r, 15));
      return [{ user: 'vip01', pid: 5001, etimes: 120 }];
    },
    readProcIo: () => {
      if (step === 1) return 'rchar: 10000\nwchar: 10000\n'; // 10000 bytes
      if (step === 2) return ''; // Fallo puntual leyendo /proc/5001/io
      if (step === 3) throw new Error('EACCES'); // Excepción puntual
      if (step === 4) return 'rchar: 13000\nwchar: 13000\n'; // +3000 bytes reales (NO +13000)
      return '';
    }
  });

  const writes = [];
  const mockDb = { async query(sql, params) { writes.push({ sql, params }); } };

  // 1. Llamadas concurrentes a flushToDb deben deduplicarse (1 solo listSessions y 1 solo UPDATE en DB)
  step = 1;
  await Promise.all([collector.flushToDb(mockDb), collector.flushToDb(mockDb)]);
  assert.equal(listCalls, 1);
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].params, [10000, 'vip01']);

  // 2. Fallo puntual devolviendo '' no debe resetear lastByPid a 0
  step = 2;
  await collector.flushToDb(mockDb);
  assert.equal(writes.length, 1);

  // 3. Fallo puntual lanzando excepción tampoco debe resetear lastByPid a 0
  step = 3;
  await collector.flushToDb(mockDb);
  assert.equal(writes.length, 1);

  // 4. Al recuperarse, solo contabiliza el delta incremental real (+3000), sin duplicar los 10000 previos
  step = 4;
  await collector.flushToDb(mockDb);
  assert.equal(writes.length, 2);
  assert.deepEqual(writes[1].params, [3000, 'vip01']);
  assert.equal(collector.peekTelemetryDeltas().vip01, 13000);
});

test('VPS-23: sessionSecret recovers cleanly if another process creates .session-secret first (EEXIST)', (t) => {
  const dir = fixture(t);
  const filePath = path.join(dir, '.session-secret');
  const origExists = fs.existsSync;
  const origWrite = fs.writeFileSync;
  fs.writeFileSync(filePath, 'pre-existing-secret-from-sibling-process-1234567890', { mode: 0o600 });
  try {
    // Simular TOCTOU: existsSync dice false, pero writeFileSync('wx') falla con EEXIST
    fs.existsSync = (p) => (p === filePath ? false : origExists(p));
    fs.writeFileSync = (p, data, opts) => {
      if (p === filePath && opts && opts.flag === 'wx') {
        const e = new Error('EEXIST');
        e.code = 'EEXIST';
        throw e;
      }
      return origWrite(p, data, opts);
    };
    const secret = security.sessionSecret(dir, {});
    assert.equal(secret, 'pre-existing-secret-from-sibling-process-1234567890');
  } finally {
    fs.existsSync = origExists;
    fs.writeFileSync = origWrite;
  }
});

test('joif.decrypt rejects malformed or non-string payloads with Error("Cifrado inválido.") instead of TypeError', () => {
  const joif = require('./joif');
  for (const bad of ['invalid', '', 'JOIF_VPN_V1:onlytwo', null, undefined, 12345]) {
    assert.throws(
      () => joif.decrypt(bad),
      (err) => err instanceof Error && !(err instanceof TypeError) && err.message === 'Cifrado inválido.'
    );
  }
});
