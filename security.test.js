const {test}=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), os=require('node:os'), path=require('node:path'), {execFileSync}=require('node:child_process');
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

test('Bug 3 & 4 port: network_tuning.sh, swap_manager.sh and protocol_manager.sh enforce LF, AES-128-GCM priority, RAM-aware sysctl, 1GB Swap and PROXY_HIGH_WATER_MARK without V2Ray', () => {
  const readScript = (...parts) => fs.readFileSync(path.join(__dirname, ...parts), 'utf8');
  const tuningScript = readScript('modules', 'system', 'network_tuning.sh');
  const swapScript = readScript('modules', 'system', 'swap_manager.sh');
  const protocolScript = readScript('modules', 'network', 'protocol_manager.sh');

  for (const [name, content] of [
    ['network_tuning.sh', tuningScript],
    ['swap_manager.sh', swapScript],
    ['protocol_manager.sh', protocolScript]
  ]) {
    assert.equal(content.includes('\r\n'), false, `${name} debe mantener saltos de línea LF`);
  }

  // OpenSSH: aes128-gcm@openssh.com primero y LoginGraceTime 20
  const cipherLine = tuningScript.match(/CIPHERS_LIST=\$\(filter_ssh_algos cipher "([^"]+)"\)/);
  assert.ok(cipherLine && cipherLine[1].startsWith('aes128-gcm@openssh.com,'));
  assert.match(tuningScript, /^LoginGraceTime 20$/m);
  assert.ok(tuningScript.includes('/etc/modules-load.d/joif-bbr.conf'));
  assert.ok(tuningScript.includes('TOTAL_RAM_MB') && tuningScript.includes('1048576') && tuningScript.includes('net.ipv4.tcp_notsent_lowat = 32768'));

  // swap_manager.sh: opción 1 GB y --auto
  assert.ok(swapScript.includes('crear_y_activar_swap 1') && swapScript.includes('asegurar_swap_auto') && swapScript.includes('--auto'));

  // protocol_manager.sh: sin flags V2Ray y con ajuste PROXY_HIGH_WATER_MARK
  assert.equal(/v2ray|--v2ray/i.test(protocolScript), false);
  assert.ok(protocolScript.includes('PROXY_HIGH_WATER_MARK'));
});

test('Audit batch: shell scripts enforce LF, managed mode guards, fail-closed update.sh, safe .env writes, no exposed 7300/7200 and clean temp/uninstall', () => {
  const readScript = (...parts) => fs.readFileSync(path.join(__dirname, ...parts), 'utf8');
  const menuScript = readScript('menu.sh');
  const limitadorScript = readScript('limitador.sh');
  const fwScript = readScript('modules', 'network', 'firewall_manager.sh');
  const smartdnsScript = readScript('modules', 'network', 'smartdns_client.sh');
  const tuningScript = readScript('modules', 'system', 'network_tuning.sh');
  const swapScript = readScript('modules', 'system', 'swap_manager.sh');
  const autostartScript = readScript('modules', 'system', 'autostart_manager.sh');
  const setupScript = readScript('setup');
  const updateScript = readScript('update.sh');
  const utilsScript = readScript('core', 'utils.sh');
  const userMgrScript = readScript('modules', 'users', 'user_manager.sh');
  const autolinkScript = readScript('modules', 'tools', 'autolink.sh');
  const backupScript = readScript('modules', 'tools', 'backup_manager.sh');
  const telegramScript = readScript('modules', 'tools', 'telegram_manager.sh');
  const protocolScript = readScript('modules', 'network', 'protocol_manager.sh');
  const cleanerScript = readScript('modules', 'system', 'cleaner.sh');
  const uninstallScript = readScript('modules', 'system', 'uninstall.sh');

  for (const [name, content] of [
    ['setup', setupScript],
    ['update.sh', updateScript],
    ['menu.sh', menuScript],
    ['limitador.sh', limitadorScript],
    ['core/utils.sh', utilsScript],
    ['modules/users/user_manager.sh', userMgrScript],
    ['modules/tools/autolink.sh', autolinkScript],
    ['modules/tools/backup_manager.sh', backupScript],
    ['modules/tools/telegram_manager.sh', telegramScript],
    ['modules/network/protocol_manager.sh', protocolScript],
    ['modules/network/firewall_manager.sh', fwScript],
    ['modules/network/smartdns_client.sh', smartdnsScript],
    ['modules/system/network_tuning.sh', tuningScript],
    ['modules/system/swap_manager.sh', swapScript],
    ['modules/system/autostart_manager.sh', autostartScript],
    ['modules/system/cleaner.sh', cleanerScript],
    ['modules/system/uninstall.sh', uninstallScript]
  ]) {
    assert.equal(content.includes('\r\n'), false, `${name} debe mantener saltos de línea LF`);
  }

  // A-04: update.sh sin respaldo zip externo y con reintento fail-closed + lockfile + tuning automático
  assert.equal(updateScript.includes('repo.juanconnect.online'), false);
  assert.equal(updateScript.includes('joif-repo.zip'), false);
  assert.match(updateScript, /for\s+attempt\s+in\s+1\s+2\s+3/);
  assert.match(updateScript, /sleep\s+2/);
  assert.ok(updateScript.includes('git fetch origin main') && updateScript.includes('git reset --hard origin/main'));
  assert.match(updateScript, /exit\s+1/);
  assert.equal(updateScript.includes('npm --prefix /root/joif-core ci'), false);
  assert.equal(/\bnpm\b[^\n]*\bci\b/.test(updateScript), false);
  assert.ok(updateScript.includes('.joif-lock.sha256') && updateScript.includes('npm --prefix /root/joif-core install --omit=dev'));
  assert.ok(updateScript.includes('aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com'));
  assert.match(updateScript, /ensure_trailing_newline "\$VPN_SPEED_CONF"\s+echo "LoginGraceTime 20" >> "\$VPN_SPEED_CONF"/);
  assert.ok(updateScript.includes("LOWAT_RE='^([[:space:]]*)net\\.ipv4\\.tcp_notsent_lowat[[:space:]]*=[[:space:]]*16384([[:space:]]*(#.*)?)$'"));
  assert.ok(updateScript.includes('grep -qE "$LOWAT_RE" "$SYSCTL_TUNING"'));
  assert.ok(updateScript.includes('sed -i -E "s/${LOWAT_RE}/\\\\1net.ipv4.tcp_notsent_lowat = 32768\\\\2/" "$SYSCTL_TUNING"'));
  assert.ok(updateScript.includes('tcp_notsent_lowat = 32768'));

  // A-02 + M-02 (utils.sh): is_managed_mode e ip6tables independiente de ufw en ensure_firewall_port
  assert.match(utilsScript, /is_managed_mode\(\)/);
  assert.ok(utilsScript.includes('OPERATING_MODE') && utilsScript.includes('AUSPEX_SYNC_URL') && utilsScript.includes('AUSPEX_NODE_TOKEN'));
  assert.equal(/elif command -v ip6tables/.test(utilsScript), false, 'ensure_firewall_port debe ejecutar ip6tables aunque ufw exista');
  assert.match(utilsScript, /ip6tables -L INPUT -n/);
  assert.match(utilsScript, /ip6tables -I INPUT 1 -p "\$proto" --dport "\$port" -j ACCEPT/);

  // A-01, A-02, M-01, M-04, M-05, M-06 (user_manager.sh)
  assert.equal(userMgrScript.includes('JOIF_API_CODE'), false);
  assert.equal(userMgrScript.includes('JOIF_API_BODY'), false);
  assert.ok(userMgrScript.includes('API_HTTP_CODE') && userMgrScript.includes('API_BODY'));
  assert.match(userMgrScript, /eliminar_usuario[\s\S]*joif_api_call "DELETE" "\/api\/users"[\s\S]*\[ "\$API_HTTP_CODE" = "200" \]/);
  assert.match(userMgrScript, /\.session-secret[\s\S]*systemctl is-active --quiet joif-proxy && systemctl restart joif-proxy/);
  assert.match(userMgrScript, /Environment=NODE_ENV=production/);
  assert.match(userMgrScript, /systemctl restart joif\s+systemctl is-active --quiet joif-proxy && systemctl restart joif-proxy[\s\S]*systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram/);
  assert.match(userMgrScript, /API_KEY=\$\{rk\}[\s\S]*systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram/);
  assert.match(userMgrScript, /if is_managed_mode; then[\s\S]*close_external_api_port[\s\S]*else[\s\S]*ensure_firewall_port "\$port_input" "tcp"/);
  for (const fn of [
    'crear_usuario',
    'editar_renovar_usuario',
    'bloquear_desbloquear_usuario',
    'eliminar_usuario',
    'purgar_demos_vencidas'
  ]) {
    const fnStart = userMgrScript.indexOf(`${fn}() {`);
    assert.ok(fnStart >= 0, `falta función ${fn}`);
    const head = userMgrScript.slice(fnStart, fnStart + 200);
    assert.match(head, /if is_managed_mode; then/, `${fn} debe validar is_managed_mode al inicio`);
  }
  assert.ok(userMgrScript.includes('panel.joif.net'));
  assert.match(userMgrScript, /\(\(\s*10#\$u_days\s*<\s*1\s*\)\)/);
  assert.match(userMgrScript, /\(\(\s*10#\$u_lim\s*<\s*1\s*\)\)/);
  assert.ok(userMgrScript.includes('u_days=$((10#$u_days))') && userMgrScript.includes('u_lim=$((10#$u_lim))'));
  assert.match(userMgrScript, /normalize_gb_limit\(\)/);
  assert.ok(userMgrScript.includes('^0+([1-9][0-9]*)$') && userMgrScript.includes('^0+$'));
  assert.equal((userMgrScript.match(/u_gb=\$\(normalize_gb_limit "\$u_gb"\)/g) || []).length, 3, 'crear_usuario debe normalizar u_gb en sus 3 ramas');
  assert.equal((userMgrScript.match(/--argjson data_limit_gb "\$u_gb"/g) || []).length, 3);
  assert.ok(userMgrScript.includes('.user.username // .username // empty'));
  assert.ok(userMgrScript.includes('quota_exhausted') && userMgrScript.includes('CUOTA') && userMgrScript.includes('[CUOTA]'));

  // protocol_manager.sh & firewall_manager.sh hardening
  assert.equal(protocolScript.includes('/tmp/badvpn.zip'), false);
  assert.ok(protocolScript.includes('mktemp -d /tmp/joif-badvpn-XXXXXX'));
  assert.match(protocolScript, /10#\$p_tok\s*==\s*22/);
  assert.match(fwScript, /--status\)[\s\S]*BLOCK_SSRF:-0/);
  const statusBlock = fwScript.slice(fwScript.indexOf('--status)'), fwScript.indexOf('*)', fwScript.indexOf('--status)')));
  assert.match(statusBlock, /if\s+\[\s+-f\s+"\$FW_CONF"\s+\];\s+then[\s\S]*load_fw_conf[\s\S]*BLOCK_SSRF:-0[\s\S]*echo "ON"[\s\S]*exit 0/);
  assert.match(statusBlock, /echo "OFF"[\s\S]*exit 1/);

  // A-02 (autolink.sh & backup_manager.sh)
  const execAuto = autolinkScript.slice(autolinkScript.indexOf('ejecutar_autolink()'), autolinkScript.indexOf('configurar_auspex_sync()'));
  assert.match(execAuto, /if is_managed_mode; then[\s\S]*close_external_api_port[\s\S]*else[\s\S]*ensure_firewall_port "\$api_port" "tcp"/);
  const auspexSync = autolinkScript.slice(autolinkScript.indexOf('configurar_auspex_sync()'), autolinkScript.indexOf('menu_vinculacion()'));
  const tgRestarts = auspexSync.match(/systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram/g) || [];
  assert.equal(tgRestarts.length, 2, 'configurar_auspex_sync debe reiniciar joif-telegram en opciones 1 y 2');
  assert.match(backupScript, /restaurar_backup\(\)\s*\{\s*if is_managed_mode; then/);

  // M-02: puertos 7300/7200 NO expuestos externamente en INPUT
  for (const [name, content] of [
    ['setup', setupScript],
    ['protocol_manager.sh', protocolScript],
    ['autolink.sh', autolinkScript]
  ]) {
    assert.equal(/ensure_firewall_port\s+7[23]00/.test(content), false, `${name} no debe abrir 7300/7200 en firewall`);
    assert.equal(/for\s+p\s+in[^\n]*7300/.test(content), false, `${name} no debe iterar 7300 en firewall`);
  }

  // M-04 & M-06: escritura segura de .env en telegram_manager.sh y protocol_manager.sh, y JOIF_FW_SSRF
  for (const [name, content] of [
    ['telegram_manager.sh', telegramScript],
    ['protocol_manager.sh', protocolScript]
  ]) {
    assert.equal(/sed -i "s\|\^\$\{key\}=/.test(content), false, `${name} no debe usar sed s|...| sobre .env`);
    assert.ok(content.includes("printf '%s=%s\\n' \"$key\" \"$val\""), `${name} debe usar printf '%s=%s\\n'`);
  }
  assert.ok(protocolScript.includes('JOIF_FW_SSRF'));

  // B-01 & B-02: cleaner.sh y uninstall.sh
  assert.equal(cleanerScript.includes('/tmp/limitador.tmp'), false);
  assert.ok(cleanerScript.includes('/var/log/joif-limitador.log.tmp'));
  assert.ok(uninstallScript.includes('/etc/modules-load.d/joif-bbr.conf'));
  assert.ok(uninstallScript.includes('/var/log/joif-limitador.log'));
  assert.ok(uninstallScript.includes('/root/.JOIF_domain'));
  assert.ok(uninstallScript.includes('groupdel joif_tunnels 2>/dev/null || true'));
  assert.equal(uninstallScript.includes('01-password-auth.conf'), false, 'uninstall.sh debe preservar 01-password-auth.conf');
});

test('M-05: validateUserPatch accepts 64-char hex HWID and derives nativeUsername without throwing', () => {
  const existing = { expiration_date: '2099-01-01T00:00:00.000Z' };
  const hex64 = 'a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00';
  assert.equal(hex64.length, 64);

  const patchLong = security.validateUserPatch({ hwid: `  ${hex64}  ` }, existing);
  assert.equal(patchLong.hwid, hex64);
  assert.equal(patchLong.nativeUsername, security.deriveHwidUsername(hex64));
  assert.match(patchLong.nativeUsername, /^h_[0-9a-f]{24}$/);

  const shortHwid = 'device_hwid_123';
  const patchShort = security.validateUserPatch({ hwid: shortHwid }, existing);
  assert.equal(patchShort.hwid, shortHwid);
  assert.equal(patchShort.nativeUsername, shortHwid);

  assert.throws(() => security.validateUserPatch({ hwid: 'bad hwid!' }, existing));
  assert.throws(() => security.validateUserPatch({ hwid: 'x'.repeat(129) }, existing));
});

function resolveBashBin() {
  if (process.platform === 'win32') {
    for (const cand of [
      'C:\\Program Files\\Git\\bin\\bash.exe',
      'C:\\Program Files (x86)\\Git\\bin\\bash.exe'
    ]) {
      if (fs.existsSync(cand)) return cand;
    }
  }
  return 'bash';
}

function runBash(script, extraEnv = {}) {
  return execFileSync(resolveBashBin(), ['-c', script], {
    cwd: __dirname,
    env: { ...process.env, ...extraEnv },
    encoding: 'utf8'
  });
}

const ALL_17_SHELL_SCRIPTS = [
  'setup',
  'update.sh',
  'menu.sh',
  'limitador.sh',
  'core/utils.sh',
  'modules/network/firewall_manager.sh',
  'modules/network/protocol_manager.sh',
  'modules/network/smartdns_client.sh',
  'modules/system/autostart_manager.sh',
  'modules/system/cleaner.sh',
  'modules/system/network_tuning.sh',
  'modules/system/swap_manager.sh',
  'modules/system/uninstall.sh',
  'modules/tools/autolink.sh',
  'modules/tools/backup_manager.sh',
  'modules/tools/telegram_manager.sh',
  'modules/users/user_manager.sh'
];

test('Shell audit: 17/17 scripts use pure LF and pass bash -n', () => {
  assert.equal(ALL_17_SHELL_SCRIPTS.length, 17);
  const bashBin = resolveBashBin();
  for (const rel of ALL_17_SHELL_SCRIPTS) {
    const abs = path.join(__dirname, rel);
    const raw = fs.readFileSync(abs, 'utf8');
    assert.equal(raw.includes('\r'), false, `${rel} contiene bytes CR (\\r)`);
    execFileSync(bashBin, ['-n', rel], { cwd: __dirname, encoding: 'utf8' });
  }
});

test('Git Bash: is_managed_mode() in utils.sh and limitador.sh aligns with backend-security and get_api_key() falls back to NODE_API_SECRET', t => {
  const dir = fixture(t);
  const envFile = path.join(dir, '.env');

  // 1. OPERATING_MODE=MANAGED sin URL/TOKEN -> STANDALONE en utils.sh, limitador.sh y JS
  fs.writeFileSync(envFile, 'OPERATING_MODE=MANAGED\n', 'utf8');
  assert.equal(security.getOperatingMode({ OPERATING_MODE: 'MANAGED' }), 'STANDALONE');
  const outOnlyOp = runBash(
    'source ./core/utils.sh; is_managed_mode && echo MANAGED || echo STANDALONE; ' +
    'source ./limitador.sh; is_managed_mode && echo MANAGED || echo STANDALONE',
    { JOIF_ENV: envFile }
  ).trim().split(/\r?\n/);
  assert.deepEqual(outOnlyOp, ['STANDALONE', 'STANDALONE']);

  // 2. Solo AUSPEX_SYNC_URL sin token -> STANDALONE
  fs.writeFileSync(envFile, 'AUSPEX_SYNC_URL="wss://sync.joif.net/ws/node"\n', 'utf8');
  const outOnlyUrl = runBash(
    'source ./core/utils.sh; is_managed_mode && echo MANAGED || echo STANDALONE; ' +
    'source ./limitador.sh; is_managed_mode && echo MANAGED || echo STANDALONE',
    { JOIF_ENV: envFile }
  ).trim().split(/\r?\n/);
  assert.deepEqual(outOnlyUrl, ['STANDALONE', 'STANDALONE']);

  // 3. AUSPEX_SYNC_URL y AUSPEX_NODE_TOKEN con espacios/comillas + fallback NODE_API_SECRET
  fs.writeFileSync(
    envFile,
    'AUSPEX_SYNC_URL = " wss://sync.joif.net/ws/node "\nAUSPEX_NODE_TOKEN = \' tok-123 \'\nNODE_API_SECRET="fallback-secret-99"\n',
    'utf8'
  );
  const outManaged = runBash(
    'source ./core/utils.sh; is_managed_mode && echo MANAGED || echo STANDALONE; get_api_key; ' +
    'source ./limitador.sh; is_managed_mode && echo MANAGED || echo STANDALONE',
    { JOIF_ENV: envFile }
  ).trim().split(/\r?\n/);
  assert.deepEqual(outManaged, ['MANAGED', 'fallback-secret-99', 'MANAGED']);

  // 4. API_KEY tiene prioridad sobre NODE_API_SECRET
  fs.writeFileSync(envFile, 'API_KEY="primary-key"\nNODE_API_SECRET="fallback-secret-99"\n', 'utf8');
  const keyPrimary = runBash('source ./core/utils.sh; get_api_key', { JOIF_ENV: envFile }).trim();
  assert.equal(keyPrimary, 'primary-key');
});

test('Git Bash: normalize_gb_limit() normalizes decimals/commas and crear_usuario rejects invalid non-numeric input', () => {
  const out = runBash(`
    source ./modules/users/user_manager.sh
    for v in "" "   " "0" "000" "05" "08" "10,5" ".5" ",5" "00.75"; do
      res=$(normalize_gb_limit "$v") || { echo "FAIL:$v"; exit 1; }
      echo "OK:$res"
    done
    for bad in "abc" "-5" "10." "1,2,3" "10 5"; do
      if normalize_gb_limit "$bad" >/dev/null 2>&1; then
        echo "BAD_ACCEPTED:$bad"
        exit 1
      fi
      echo "REJECTED:$bad"
    done
  `).trim().split(/\r?\n/);
  assert.deepEqual(out, [
    'OK:0', 'OK:0', 'OK:0', 'OK:0', 'OK:5', 'OK:8', 'OK:10.5', 'OK:0.5', 'OK:0.5', 'OK:0.75',
    'REJECTED:abc', 'REJECTED:-5', 'REJECTED:10.', 'REJECTED:1,2,3', 'REJECTED:10 5'
  ]);

  const rejectedCreate = runBash(`
    source ./modules/users/user_manager.sh
    is_managed_mode() { return 1; }
    ui_title() { :; }
    ui_subline() { :; }
    sleep() { :; }
    joif_api_call() { echo "API_CALLED_UNEXPECTEDLY"; return 1; }
    date() { echo "2099-01-01T00:00:00+00:00"; }
    printf '1\\nalice\\nsecret123\\n30\\n1\\nno-es-numero\\n' | crear_usuario
  `);
  assert.equal(rejectedCreate.includes('API_CALLED_UNEXPECTEDLY'), false);
  assert.match(rejectedCreate, /inválido/i);
});

test('Git Bash: user_manager.sh \\x1f parser preserves columns when alias or hwid is empty', () => {
  const userMgr = fs.readFileSync(path.join(__dirname, 'modules', 'users', 'user_manager.sh'), 'utf8');
  assert.equal((userMgr.match(/IFS=\$'\\x1f' read/g) || []).length >= 3, true);
  assert.equal((userMgr.match(/join\("\\u001f"\)/g) || []).length >= 3, true);

  const sampleUsers = JSON.stringify([
    {
      username: 'alice',
      alias: '',
      expiration_date: '2099-12-31T00:00:00Z',
      max_connections: 2,
      active_connections: 3,
      time_online: '00:12:34',
      gb_used: '1.25 GB',
      status: 'active',
      hwid: ''
    },
    {
      username: 'h_bob',
      alias: '',
      expiration_date: '2099-12-31T00:00:00Z',
      max_connections: 1,
      active_connections: 0,
      time_online: '00:00:00',
      gb_used: '0.00 MB',
      status: 'revoked',
      hwid: 'HWID-999'
    }
  ]);

  const out = runBash(`
    source ./modules/users/user_manager.sh
    ui_title() { :; }
    ui_subline() { :; }
    pause() { :; }
    sleep() { :; }
    joif_api_call() {
      API_HTTP_CODE="200"
      API_BODY="$MOCK_USERS_JSON"
    }
    jq() {
      local mode="raw"
      if [ "\${1:-}" = "-r" ] || [ "\${1:-}" = "-c" ]; then shift; fi
      if [ "\${1:-}" = "--arg" ]; then
        local target="$3"
        node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); const t=process.argv[1]; const hit=d.find(u=>u.username===t||u.alias===t||u.hwid===t); if(hit) console.log(JSON.stringify(hit));" "$target"
        return 0
      fi
      local expr="\${1:-}"
      node -e '
        const data = JSON.parse(require("fs").readFileSync(0, "utf8"));
        const expr = process.argv[1];
        if (expr === "length") { console.log(data.length); process.exit(0); }
        if (expr === ".username") { console.log(data.username || ""); process.exit(0); }
        const clean = v => String(v ?? "").replace(/[\\r\\n\\u001f]/g, " ");
        if (expr.includes("select((.active_connections // 0) > 0)")) {
          for (const u of data.filter(x => (x.active_connections || 0) > 0)) {
            console.log([u.username||"", u.alias||"", String(u.active_connections||0), String(u.max_connections||0), u.time_online||"00:00:00", u.gb_used||"0.00 MB"].map(clean).join("\\u001f"));
          }
        } else if (expr.includes(".expiration_date")) {
          for (const u of data) {
            console.log([u.username||"", u.alias||"", u.expiration_date||"", String(u.max_connections||0), String(u.active_connections||0), u.gb_used||"0.00 MB", u.status||"", u.hwid||""].map(clean).join("\\u001f"));
          }
        } else {
          for (const u of data) {
            console.log([u.username||"", u.alias||"", u.status||"", u.hwid||""].map(clean).join("\\u001f"));
          }
        }
      ' "$expr"
    }
    echo "===LISTAR==="
    listar_usuarios
    echo "===MONITOR==="
    monitor_conectados
    echo "===SELECT==="
    seleccionar_usuario_desde_api <<< "1"
    echo "SEL=$SELECTED_USER"
  `, { MOCK_USERS_JSON: sampleUsers });

  const plain = out.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
  assert.match(plain, /alice\s+31\/12\/2099\s+3\/2\s+1\.25 GB\s+ACTIVO/);
  assert.match(plain, /h_bob\s+31\/12\/2099\s+0\/1\s+0\.00 MB\s+BLOQ/);
  assert.match(plain, /└ HWID: HWID-999/);
  assert.match(plain, /===MONITOR===[\s\S]*alice\s+3\/2\s+00:12:34\s+1\.25 GB/);
  assert.match(plain, /\[ 1\] alice\s+\[ACTIVO\]/);
  assert.match(plain, /\[ 2\] h_bob\s+\[BLOQ\]\s+\[HWID\]/);
  assert.match(plain, /SEL=alice/);
});

test('Git Bash: protocol_manager.sh & update.sh enforce TimeoutStopSec=5, HWM 1048576, port != 22, main() self-overwrite safety, swap --auto and legacy firewall --apply', t => {
  const protocolScript = fs.readFileSync(path.join(__dirname, 'modules', 'network', 'protocol_manager.sh'), 'utf8');
  const updateScript = fs.readFileSync(path.join(__dirname, 'update.sh'), 'utf8');

  assert.match(protocolScript, /TimeoutStopSec=5/);
  assert.match(protocolScript, /4096-1048576/);
  assert.match(protocolScript, /10#\$cur_hwm/);
  assert.match(protocolScript, /10#\$new_hwm/);
  assert.match(protocolScript, /sanitize_proxy_ports "\$cur_ports"/);

  const portTest = runBash(`
    source ./modules/network/protocol_manager.sh
    sanitize_proxy_ports "080, 8080, 080"
    if sanitize_proxy_ports "80,22,443" >/dev/null 2>&1; then exit 1; fi
    if sanitize_proxy_ports "022" >/dev/null 2>&1; then exit 1; fi
    echo "PORTS_OK"
  `).trim().split(/\r?\n/);
  assert.deepEqual(portTest, ['80,8080', 'PORTS_OK']);

  // Verificar main() en update.sh con auto-sobrescritura simulada, RAM<=1536 sin swap, fallo npm install, TimeoutStopSec=5 y firewall legacy
  assert.match(updateScript, /^main\(\)\s*\{/m);
  assert.match(updateScript, /\nmain "\$@"\n?$/);

  const dir = fixture(t);
  const repoDir = path.join(dir, 'joif-core');
  const binDir = path.join(dir, 'bin');
  const etcDir = path.join(dir, 'etc');
  const callsLog = path.join(dir, 'calls.log');
  fs.mkdirSync(path.join(repoDir, '.git'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'core'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'modules', 'system'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'modules', 'network'), { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(etcDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'menu.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'limitador.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'modules', 'system', 'network_tuning.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'modules', 'network', 'smartdns_client.sh'), '#!/bin/bash\n', 'utf8');

  const proxySvc = path.join(etcDir, 'joif-proxy.service');
  fs.writeFileSync(proxySvc, '[Unit]\nDescription=Proxy\n\n[Service]\nType=simple\nExecStart=/usr/bin/node proxy.js\n\n[Install]\nWantedBy=multi-user.target\n', 'utf8');
  const meminfoFile = path.join(dir, 'meminfo');
  fs.writeFileSync(meminfoFile, 'MemTotal:        1024000 kB\n', 'utf8');

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const repoPosix = toPosix(repoDir);
  const proxyPosix = toPosix(proxySvc);
  const meminfoPosix = toPosix(meminfoFile);
  const callsPosix = toPosix(callsLog);
  const updateCopy = path.join(repoDir, 'update.sh');

  let patched = updateScript
    .replaceAll('/root/joif-core', repoPosix)
    .replaceAll('/etc/systemd/system/joif-proxy.service', proxyPosix)
    .replaceAll('/etc/systemd/system/joif.service', toPosix(path.join(etcDir, 'joif.service')))
    .replaceAll('/etc/systemd/system/joif-api.service', toPosix(path.join(etcDir, 'joif-api.service')))
    .replaceAll('/etc/systemd/system/joif-telegram.service', toPosix(path.join(etcDir, 'joif-telegram.service')))
    .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'sshd_config.d')))
    .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
    .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'limits.d')))
    .replaceAll('/etc/sysctl.d/99-vpn-tuning.conf', toPosix(path.join(etcDir, '99-vpn-tuning.conf')))
    .replaceAll('/proc/meminfo', meminfoPosix)
    .replaceAll('/usr/local/bin/', `${toPosix(path.join(dir, 'ulbin'))}/`)
    .replaceAll('/usr/bin/', `${toPosix(path.join(dir, 'ubin'))}/`)
    .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')))
    .replaceAll('/root/.bashrc', toPosix(path.join(dir, 'bashrc')));
  fs.mkdirSync(path.join(dir, 'ulbin'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'ubin'), { recursive: true });
  fs.writeFileSync(updateCopy, patched, 'utf8');

  fs.writeFileSync(
    path.join(repoDir, 'modules', 'system', 'swap_manager.sh'),
    `#!/bin/bash\necho "SWAP_AUTO:$*" >> "${callsPosix}"\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'modules', 'network', 'firewall_manager.sh'),
    `#!/bin/bash\necho "FW_APPLY:$*" >> "${callsPosix}"\n`,
    'utf8'
  );

  // Stubs de sistema (incluyendo git reset --hard que sobrescribe update.sh al vuelo)
  const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  writeStub('clear', 'exit 0');
  writeStub('systemctl', 'exit 0');
  writeStub('sshd', 'exit 0');
  writeStub('swapon', 'exit 0');
  writeStub('getent', 'exit 0');
  writeStub('groupadd', 'exit 0');
  writeStub('git', `if [ "$1" = "reset" ]; then printf '#!/bin/bash\\nTRUNCATED_MID_RUN (syntax error\\n' > "${toPosix(updateCopy)}"; fi\necho "GIT:$*" >> "${callsPosix}"\nexit 0`);
  writeStub('npm', `echo "NPM:$*" >> "${callsPosix}"\necho "ERR_OOM_TEST" >&2\nexit 1`);

  const runOut = execFileSync(
    resolveBashBin(),
    ['-c', 'export PATH="$1:$PATH"; "$2"', '_', toPosix(binDir), toPosix(updateCopy)],
    {
      cwd: dir,
      env: { ...process.env },
      encoding: 'utf8'
    }
  );

  const calls = fs.readFileSync(callsLog, 'utf8');
  assert.ok(calls.indexOf('SWAP_AUTO:--auto') >= 0, 'swap_manager.sh --auto debe invocarse con RAM <= 1536 MB y sin swap');
  assert.ok(calls.indexOf('SWAP_AUTO:--auto') < calls.indexOf('NPM:'), 'swap_manager.sh --auto debe ejecutarse antes de npm install');
  assert.ok(calls.includes('FW_APPLY:--apply'), 'firewall_manager.sh --apply debe invocarse aunque no exista /etc/joif-firewall.conf');
  assert.match(runOut, /Advertencia: 'npm install' falló/);
  assert.match(runOut, /Actualización aplicada correctamente/);

  const patchedSvc = fs.readFileSync(proxySvc, 'utf8');
  assert.match(patchedSvc, /^\[Service\]\r?\nTimeoutStopSec=5\r?\n/m);
});

test('Git Bash: octal 10# parsing, swapoff verification, autolink MANAGED->STANDALONE, SSH ciphers, telegram ID and uninstall safety', t => {
  // 1. smartdns_client.sh is_valid_ipv4 con 08/09/010 sin errores octales
  const ipv4Out = runBash(`
    source ./modules/network/smartdns_client.sh
    is_valid_ipv4 "186.122.177.239" && echo "V_OK"
    is_valid_ipv4 "0.0.0.0" && echo "V_ZERO_OK"
    for bad in "192.168.08.1" "192.168.09.1" "192.168.010.1" "256.1.1.1"; do
      if is_valid_ipv4 "$bad" 2>err.tmp; then echo "BAD:$bad"; exit 1; fi
      if [ -s err.tmp ]; then cat err.tmp; rm -f err.tmp; exit 1; fi
      rm -f err.tmp
      echo "REJECT:$bad"
    done
  `, {});
  assert.equal(ipv4Out.includes('value too great'), false);
  assert.deepEqual(ipv4Out.trim().split(/\r?\n/), [
    'V_OK', 'V_ZERO_OK',
    'REJECT:192.168.08.1', 'REJECT:192.168.09.1', 'REJECT:192.168.010.1', 'REJECT:256.1.1.1'
  ]);

  // 2. firewall_manager.sh normaliza puertos con ceros iniciales y usa 10# en idx
  const fwScript = fs.readFileSync(path.join(__dirname, 'modules', 'network', 'firewall_manager.sh'), 'utf8');
  assert.match(fwScript, /10#\$idx/);
  const fwOut = runBash(`
    source ./modules/network/firewall_manager.sh
    normalize_port_spec "080"
    normalize_port_spec "080:0443"
    rc=0; normalize_port_spec "022" >/dev/null || rc=$?
    echo "RC22=$rc"
  `).trim().split(/\r?\n/);
  assert.deepEqual(fwOut, ['80', '80:443', 'RC22=2']);

  // 3. backup_manager.sh & swap_manager.sh usan 10# y swap_manager verifica swapoff antes de borrar
  const backupScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'backup_manager.sh'), 'utf8');
  const swapScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'swap_manager.sh'), 'utf8');
  assert.match(backupScript, /10#\$sel_idx/);
  assert.match(swapScript, /10#\$sw_val/);

  const dir = fixture(t);
  const mockSwap = path.join(dir, 'swapfile');
  fs.writeFileSync(mockSwap, 'swap', 'utf8');
  const swapGuardOut = runBash(`
    source ./modules/system/swap_manager.sh
    swapon() { echo "$SWAP_FILE"; }
    swapoff() { return 1; }
    pause() { :; }
    eliminar_swap || true
    [ -f "$SWAP_FILE" ] && echo "SWAPFILE_PRESERVED"
  `, { JOIF_SWAP_FILE: mockSwap.replace(/\\/g, '/') });
  assert.match(swapGuardOut, /SWAPFILE_PRESERVED/);

  // 4. telegram_manager.sh valida TELEGRAM_ADMIN_ID numérico
  const tgOut = runBash(`
    source ./modules/tools/telegram_manager.sh
    is_valid_telegram_admin_id "123456789" && echo "TG_POS"
    is_valid_telegram_admin_id "-1001234567890" && echo "TG_NEG"
    for bad in "abc" "123abc" "--123" ""; do
      if is_valid_telegram_admin_id "$bad"; then exit 1; fi
      echo "TG_BAD:$bad"
    done
  `).trim().split(/\r?\n/);
  assert.deepEqual(tgOut, ['TG_POS', 'TG_NEG', 'TG_BAD:abc', 'TG_BAD:123abc', 'TG_BAD:--123', 'TG_BAD:']);

  // 5. cleaner.sh trunca /var/log/joif-smartdns-failover.log con mktemp seguro
  const smartLog = path.join(dir, 'smartdns.log');
  fs.writeFileSync(smartLog, Array.from({ length: 260 }, (_, i) => `line-${i + 1}`).join('\n') + '\n', 'utf8');
  runBash('source ./modules/system/cleaner.sh; trim_smartdns_log', { JOIF_SMARTDNS_FAILOVER_LOG: smartLog.replace(/\\/g, '/') });
  const trimmedLines = fs.readFileSync(smartLog, 'utf8').trim().split('\n');
  assert.equal(trimmedLines.length, 200);
  assert.equal(trimmedLines[0], 'line-61');
  assert.equal(trimmedLines[199], 'line-260');

  // 6. autolink.sh MANAGED->STANDALONE (ejecución real en Git Bash + verificaciones)
  const autoEnv = path.join(dir, 'autolink.env');
  const autoDb = path.join(dir, 'autolink.sqlite');
  const autoLog = path.join(dir, 'autolink.calls');
  fs.writeFileSync(
    autoEnv,
    'PORT=3000\nAUSPEX_SYNC_URL=wss://sync.joif.net/ws/node\nAUSPEX_NODE_TOKEN=tok-123\nAUSPEX_SERVER_ID=br-01\n',
    'utf8'
  );
  fs.writeFileSync(autoDb, 'sqlite', 'utf8');
  runBash(`
    source ./modules/tools/autolink.sh
    ui_title() { :; }
    ui_subline() { :; }
    ui_line() { :; }
    pause() { :; }
    reopen_external_api_port() { echo "REOPEN:$1" >> "$AUTO_LOG"; }
    systemctl() {
      echo "SYSTEMCTL:$*" >> "$AUTO_LOG"
      if [ "$1" = "list-unit-files" ]; then echo "joif-limitador.service disabled"; return 0; fi
      return 0
    }
    sqlite3() {
      local sql="\${@: -1}"
      echo "SQLITE:$sql" >> "$AUTO_LOG"
      if [[ "$sql" == SELECT* ]]; then
        printf 'alice\\nubuntu\\nnobody\\nsysuser\\n'
      fi
    }
    getent() {
      case "$2" in
        alice) echo "alice:x:1001:1001::/:/bin/false" ;;
        ubuntu) echo "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash" ;;
        nobody) echo "nobody:x:65534:65534::/:/usr/sbin/nologin" ;;
        sysuser) echo "sysuser:x:999:999::/:/usr/sbin/nologin" ;;
      esac
    }
    usermod() { echo "USERMOD:$*" >> "$AUTO_LOG"; }
    configurar_auspex_sync <<< "2"
  `, {
    JOIF_ENV: autoEnv.replace(/\\/g, '/'),
    JOIF_DB: autoDb.replace(/\\/g, '/'),
    AUTO_LOG: autoLog.replace(/\\/g, '/')
  });
  const autoCalls = fs.readFileSync(autoLog, 'utf8');
  assert.ok(autoCalls.indexOf('SYSTEMCTL:stop joif') >= 0);
  assert.ok(autoCalls.indexOf('SYSTEMCTL:stop joif') < autoCalls.indexOf('SQLITE:DELETE FROM admin_config'));
  assert.ok(autoCalls.includes('USERMOD:-U -- alice'));
  assert.equal(autoCalls.includes('ubuntu'), false);
  assert.equal(autoCalls.includes('nobody'), false);
  assert.equal(autoCalls.includes('sysuser'), false);
  assert.ok(autoCalls.includes('SYSTEMCTL:enable joif-limitador'));
  assert.ok(autoCalls.includes('SYSTEMCTL:start joif-limitador'));
  assert.ok(autoCalls.includes('SYSTEMCTL:restart joif-proxy'));
  assert.ok(autoCalls.includes('SYSTEMCTL:restart joif-telegram'));
  assert.equal(fs.readFileSync(autoEnv, 'utf8').includes('AUSPEX_'), false);

  const autolinkScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'autolink.sh'), 'utf8');
  const opt2Block = autolinkScript.slice(autolinkScript.indexOf('        2)'), autolinkScript.indexOf('        *) return 0'));
  assert.ok(opt2Block.indexOf('systemctl stop joif') > 0);
  assert.ok(opt2Block.indexOf('systemctl stop joif') < opt2Block.indexOf('DELETE FROM admin_config'));
  assert.match(opt2Block, /SELECT username FROM users WHERE status = 'active'/);
  assert.match(opt2Block, /10#\$active_uid >= 1000 && 10#\$active_uid <= 65533/);
  assert.match(opt2Block, /usermod -U -- "\$active_u"/);
  assert.match(opt2Block, /systemctl enable joif-limitador/);
  assert.match(opt2Block, /systemctl start joif-limitador/);

  const tuningScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'network_tuning.sh'), 'utf8');
  for (const weak of ['aes128-cbc', 'aes192-cbc', 'aes256-cbc', 'hmac-md5', 'hmac-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1', 'ssh-rsa']) {
    assert.equal(tuningScript.includes(weak), false, `network_tuning.sh no debe incluir algoritmo débil ${weak}`);
  }
  for (const strong of ['aes128-gcm@openssh.com', 'aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com', 'aes128-ctr', 'curve25519-sha256', 'ecdh-sha2-nistp256', 'hmac-sha2-256', 'ssh-ed25519']) {
    assert.ok(tuningScript.includes(strong), `network_tuning.sh debe mantener algoritmo moderno ${strong}`);
  }

  const uninstallScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'uninstall.sh'), 'utf8');
  assert.ok(uninstallScript.indexOf('systemctl stop "$svc"') < uninstallScript.indexOf('BACKUP_DEST='));
  assert.ok(uninstallScript.indexOf('systemctl stop "$svc"') < uninstallScript.indexOf('userdel -f'));
  assert.match(uninstallScript, /ubuntu\|opc\|debian\|admin/);
  assert.match(uninstallScript, /systemctl stop stunnel4/);
});

test('P1-05 (Git Bash): backup_manager.sh validates integrity/users table before stopping services, preserves WAL on failure, and rolls back if mv fails', t => {
  const backupScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'backup_manager.sh'), 'utf8');
  assert.match(backupScript, /PRAGMA integrity_check;/);
  assert.match(backupScript, /sqlite_master[\s\S]*name='users'/);
  assert.match(backupScript, /systemctl is-active --quiet joif/);
  assert.match(backupScript, /\.restore\.tmp/);
  assert.match(backupScript, /_rollback_restore_db/);
  assert.ok(backupScript.indexOf('PRAGMA integrity_check;') < backupScript.indexOf('systemctl stop joif'));
  assert.ok(backupScript.indexOf('PRAGMA integrity_check;') < backupScript.indexOf('-wal'));

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);

  // 1. Archivo corrupto -> aborta antes de detener servicios, preserva -wal/-shm y NO anuncia éxito
  {
    const dir = fixture(t);
    const dbDir = path.join(dir, 'core');
    const bkDir = path.join(dir, 'backups');
    const callsLog = path.join(dir, 'calls.log');
    fs.mkdirSync(dbDir, { recursive: true });
    fs.mkdirSync(bkDir, { recursive: true });
    const dbFile = path.join(dbDir, 'database.sqlite');
    const walFile = `${dbFile}-wal`;
    const shmFile = `${dbFile}-shm`;
    fs.writeFileSync(dbFile, 'ORIG_DB', 'utf8');
    fs.writeFileSync(walFile, 'ORIG_WAL', 'utf8');
    fs.writeFileSync(shmFile, 'ORIG_SHM', 'utf8');
    fs.writeFileSync(path.join(bkDir, 'corrupt.sqlite'), 'CORRUPT_PAYLOAD', 'utf8');

    const res = runBash(`
      source ./modules/tools/backup_manager.sh
      is_managed_mode() { return 1; }
      pause() { :; }
      systemctl() { echo "SYSTEMCTL:$*" >> "$CALLS_LOG"; return 0; }
      sqlite3() {
        local arg2="\${2:-}"
        if [[ "$arg2" == *"PRAGMA integrity_check"* ]]; then
          echo "database disk image is malformed"
          return 1
        fi
        return 0
      }
      rc=0
      restaurar_backup <<< $'1\\ns\\n' || rc=$?
      echo "RC=$rc"
    `, {
      JOIF_DB: toPosix(dbFile),
      JOIF_BACKUP_DIR: toPosix(bkDir),
      CALLS_LOG: toPosix(callsLog)
    });

    assert.match(res, /RC=1/);
    assert.equal(res.includes('restaurada con éxito'), false);
    assert.match(res, /✖/);
    assert.equal(fs.existsSync(callsLog), false, 'No debe detener ni tocar servicios ante backup corrupto');
    assert.equal(fs.readFileSync(walFile, 'utf8'), 'ORIG_WAL');
    assert.equal(fs.readFileSync(shmFile, 'utf8'), 'ORIG_SHM');
    assert.equal(fs.readFileSync(dbFile, 'utf8'), 'ORIG_DB');
  }

  // 2. Archivo vacío o sin tabla users -> aborta sin borrar WAL ni reportar éxito
  {
    const dir = fixture(t);
    const dbDir = path.join(dir, 'core');
    const bkDir = path.join(dir, 'backups');
    fs.mkdirSync(dbDir, { recursive: true });
    fs.mkdirSync(bkDir, { recursive: true });
    const dbFile = path.join(dbDir, 'database.sqlite');
    const walFile = `${dbFile}-wal`;
    fs.writeFileSync(dbFile, 'ORIG_DB', 'utf8');
    fs.writeFileSync(walFile, 'ORIG_WAL', 'utf8');
    fs.writeFileSync(path.join(bkDir, 'empty.sqlite'), '', 'utf8');

    const resEmpty = runBash(`
      source ./modules/tools/backup_manager.sh
      is_managed_mode() { return 1; }
      pause() { :; }
      systemctl() { echo "STOP_CALLED"; return 0; }
      rc=0
      restaurar_backup <<< $'1\\ns\\n' || rc=$?
      echo "RC=$rc"
    `, {
      JOIF_DB: toPosix(dbFile),
      JOIF_BACKUP_DIR: toPosix(bkDir)
    });
    assert.match(resEmpty, /RC=1/);
    assert.equal(resEmpty.includes('STOP_CALLED'), false);
    assert.equal(resEmpty.includes('restaurada con éxito'), false);
    assert.equal(fs.readFileSync(walFile, 'utf8'), 'ORIG_WAL');

    fs.writeFileSync(path.join(bkDir, 'empty.sqlite'), 'SQLITE_NO_USERS_TABLE', 'utf8');
    const resNoUsers = runBash(`
      source ./modules/tools/backup_manager.sh
      is_managed_mode() { return 1; }
      pause() { :; }
      systemctl() { echo "STOP_CALLED"; return 0; }
      sqlite3() {
        if [[ "\${2:-}" == *"PRAGMA integrity_check"* ]]; then echo "ok"; return 0; fi
        if [[ "\${2:-}" == *"sqlite_master"* ]]; then echo ""; return 0; fi
        return 0
      }
      rc=0
      restaurar_backup <<< $'1\\ns\\n' || rc=$?
      echo "RC=$rc"
    `, {
      JOIF_DB: toPosix(dbFile),
      JOIF_BACKUP_DIR: toPosix(bkDir)
    });
    assert.match(resNoUsers, /RC=1/);
    assert.equal(resNoUsers.includes('STOP_CALLED'), false);
    assert.equal(resNoUsers.includes('restaurada con éxito'), false);
    assert.equal(fs.readFileSync(walFile, 'utf8'), 'ORIG_WAL');
  }

  // 3. Fallo al ejecutar mv final -> restaura rollback previo, reinicia servicios, devuelve 1 y NO reporta éxito
  {
    const dir = fixture(t);
    const dbDir = path.join(dir, 'core');
    const bkDir = path.join(dir, 'backups');
    const callsLog = path.join(dir, 'calls.log');
    fs.mkdirSync(dbDir, { recursive: true });
    fs.mkdirSync(bkDir, { recursive: true });
    const dbFile = path.join(dbDir, 'database.sqlite');
    const walFile = `${dbFile}-wal`;
    fs.writeFileSync(dbFile, 'ORIGINAL_ACTIVE_DB', 'utf8');
    fs.writeFileSync(walFile, 'OLD_WAL', 'utf8');
    fs.writeFileSync(path.join(bkDir, 'good.sqlite'), 'NEW_BACKUP_DB', 'utf8');

    const resMvFail = runBash(`
      source ./modules/tools/backup_manager.sh
      is_managed_mode() { return 1; }
      pause() { :; }
      systemctl() {
        echo "SYSTEMCTL:$*" >> "$CALLS_LOG"
        if [ "$1" = "is-active" ]; then
          if [ "$3" = "joif" ] && grep -q "SYSTEMCTL:stop joif" "$CALLS_LOG" 2>/dev/null; then return 1; fi
          return 0
        fi
        return 0
      }
      sqlite3() {
        local db="$1" sql="$2"
        if [[ "$sql" == *"PRAGMA integrity_check"* ]]; then echo "ok"; return 0; fi
        if [[ "$sql" == *"sqlite_master"* ]]; then echo "users"; return 0; fi
        if [[ "$sql" == .backup* ]]; then
          local dest
          dest=$(printf '%s' "$sql" | sed "s/^\\.backup '//; s/'$//")
          cp -f "$db" "$dest"
          return 0
        fi
        return 0
      }
      mv() { return 1; }
      rc=0
      restaurar_backup <<< $'1\\ns\\n' || rc=$?
      echo "RC=$rc"
    `, {
      JOIF_DB: toPosix(dbFile),
      JOIF_BACKUP_DIR: toPosix(bkDir),
      CALLS_LOG: toPosix(callsLog)
    });

    assert.match(resMvFail, /RC=1/);
    assert.match(resMvFail, /✖/);
    assert.equal(resMvFail.includes('restaurada con éxito'), false);
    assert.equal(fs.readFileSync(dbFile, 'utf8'), 'ORIGINAL_ACTIVE_DB', 'Debe restaurar el rollback previo ante fallo de mv');
    assert.equal(fs.existsSync(`${dbFile}.restore.tmp`), false, 'Debe limpiar archivo temporal .restore.tmp');
    const calls = fs.readFileSync(callsLog, 'utf8');
    assert.match(calls, /SYSTEMCTL:restart joif/);
    assert.match(calls, /SYSTEMCTL:restart joif-proxy/);
    assert.match(calls, /SYSTEMCTL:restart joif-limitador/);
  }
});

test('P1-05 (Git Bash): uninstall.sh aborts with exit 1 before purging users or deleting joif-core when backup fails or is corrupt', t => {
  const uninstallScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'uninstall.sh'), 'utf8');
  assert.match(uninstallScript, /BACKUP_OK=0/);
  assert.match(uninstallScript, /PRAGMA integrity_check;/);
  assert.ok(uninstallScript.indexOf('exit 1') > uninstallScript.indexOf('BACKUP_OK'));
  assert.ok(uninstallScript.indexOf('exit 1') < uninstallScript.indexOf('userdel -f'));
  assert.ok(uninstallScript.indexOf('exit 1') < uninstallScript.indexOf('rm -rf /root/joif-core'));

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);

  const runUninstallCase = (sqliteStubBody) => {
    const dir = fixture(t);
    const joifDir = path.join(dir, 'joif-core');
    const rootDir = path.join(dir, 'root');
    const etcDir = path.join(dir, 'etc');
    const binDir = path.join(dir, 'bin');
    const callsLog = path.join(dir, 'calls.log');
    fs.mkdirSync(path.join(joifDir, 'core'), { recursive: true });
    fs.mkdirSync(rootDir, { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'systemd', 'system'), { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    const dbFile = path.join(joifDir, 'database.sqlite');
    const svcFile = path.join(etcDir, 'systemd', 'system', 'joif.service');
    fs.writeFileSync(dbFile, 'IMPORTANT_SQLITE_DATA', 'utf8');
    fs.writeFileSync(svcFile, '[Unit]\nDescription=JOIF\n', 'utf8');
    fs.copyFileSync(path.join(__dirname, 'core', 'utils.sh'), path.join(joifDir, 'core', 'utils.sh'));

    const patchedUninstall = uninstallScript
      .replaceAll('/root/joif-core', toPosix(joifDir))
      .replaceAll('/root/joif-users-backup-', `${toPosix(rootDir)}/joif-users-backup-`)
      .replaceAll('/etc/systemd/system', toPosix(path.join(etcDir, 'systemd', 'system')))
      .replaceAll('/etc/stunnel/stunnel.conf', toPosix(path.join(etcDir, 'stunnel.conf')))
      .replaceAll('/etc/joif-', `${toPosix(etcDir)}/joif-`)
      .replaceAll('/etc/sysctl.d/', `${toPosix(etcDir)}/sysctl.d/`)
      .replaceAll('/etc/modules-load.d/', `${toPosix(etcDir)}/modules-load.d/`)
      .replaceAll('/etc/security/limits.d/', `${toPosix(etcDir)}/limits.d/`)
      .replaceAll('/etc/ssh/sshd_config.d/', `${toPosix(etcDir)}/sshd_config.d/`)
      .replaceAll('/var/log/', `${toPosix(dir)}/var_log/`)
      .replaceAll('/run/', `${toPosix(dir)}/run/`)
      .replaceAll('/usr/local/bin/', `${toPosix(dir)}/ulbin/`)
      .replaceAll('/usr/bin/', `${toPosix(dir)}/ubin/`)
      .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')))
      .replaceAll('/bin/JOIF-badvpn', toPosix(path.join(dir, 'bin_badvpn')))
      .replaceAll('/root/.bashrc', toPosix(path.join(rootDir, '.bashrc')))
      .replaceAll('/root/.JOIF_', `${toPosix(rootDir)}/.JOIF_`)
      .replaceAll('/tmp/core.zip', toPosix(path.join(dir, 'core.zip')));

    const uninstallCopy = path.join(dir, 'uninstall.sh');
    fs.writeFileSync(uninstallCopy, patchedUninstall, 'utf8');

    const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
    writeStub('clear', 'exit 0');
    writeStub('sleep', 'exit 0');
    writeStub('systemctl', `echo "SYSTEMCTL:$*" >> "${toPosix(callsLog)}"\nexit 0`);
    writeStub('userdel', `echo "USERDEL:$*" >> "${toPosix(callsLog)}"\nexit 0`);
    writeStub('sqlite3', sqliteStubBody);

    let exitCode = 0;
    let out = '';
    try {
      out = execFileSync(
        resolveBashBin(),
        ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'s\\ns\\ns\\n\'', '_', toPosix(binDir), toPosix(uninstallCopy)],
        { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
      );
    } catch (e) {
      exitCode = e.status ?? 1;
      out = `${e.stdout || ''}\n${e.stderr || ''}`;
    }
    return { exitCode, out, dbFile, svcFile, callsLog, rootDir };
  };

  // Caso A: sqlite3 .backup falla con exit 1
  const failCase = runUninstallCase('if [[ "$*" == *".backup"* ]]; then exit 1; fi\nexit 0');
  assert.equal(failCase.exitCode, 1);
  assert.match(failCase.out, /Desinstalación abortada/);
  assert.equal(fs.readFileSync(failCase.dbFile, 'utf8'), 'IMPORTANT_SQLITE_DATA');
  assert.equal(fs.existsSync(failCase.svcFile), true, 'No debe borrar .service si aborta respaldo');
  assert.equal(fs.readFileSync(failCase.callsLog, 'utf8').includes('USERDEL:'), false);

  // Caso B: archivo de respaldo queda inválido en PRAGMA integrity_check
  const corruptCase = runUninstallCase(`
    if [[ "$2" == .backup* ]]; then
      dest=$(printf '%s' "$2" | sed "s/^\\.backup '//; s/'$//")
      printf 'CORRUPT' > "$dest"
      exit 0
    fi
    if [[ "$2" == *"PRAGMA integrity_check"* ]]; then
      echo "Error: database disk image is malformed"
      exit 0
    fi
    exit 0
  `);
  assert.equal(corruptCase.exitCode, 1);
  assert.match(corruptCase.out, /Desinstalación abortada/);
  assert.equal(fs.readFileSync(corruptCase.dbFile, 'utf8'), 'IMPORTANT_SQLITE_DATA');
  assert.equal(fs.readFileSync(corruptCase.callsLog, 'utf8').includes('USERDEL:'), false);
  assert.equal(fs.readdirSync(corruptCase.rootDir).filter(f => f.endsWith('.sqlite')).length, 0);
});

test('P1-04 & P2-04 (Git Bash): update.sh saves chmod 600 .patch and prints exact path before git reset --hard', t => {
  const updateScript = fs.readFileSync(path.join(__dirname, 'update.sh'), 'utf8');
  assert.match(updateScript, /git status --porcelain/);
  assert.match(updateScript, /git diff/);
  assert.match(updateScript, /pre-update-\$\(date \+%Y%m%d_%H%M%S\)\.patch/);
  assert.match(updateScript, /chmod 600 "\$patch_file"/);

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const dir = fixture(t);
  const bareDir = path.join(dir, 'origin.git');
  const seedDir = path.join(dir, 'seed');
  const repoDir = path.join(dir, 'joif-core');
  const backupDir = path.join(dir, 'backups');
  const etcDir = path.join(dir, 'etc');
  const binDir = path.join(dir, 'bin');

  fs.mkdirSync(seedDir, { recursive: true });
  fs.mkdirSync(backupDir, { recursive: true });
  fs.mkdirSync(etcDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  // Crear repositorio git real local con rama main y modificación local rastreada
  runBash(`
    set -e
    git init --bare -b main "$BARE_DIR" >/dev/null 2>&1 || { git init --bare "$BARE_DIR" && git -C "$BARE_DIR" symbolic-ref HEAD refs/heads/main; }
    git clone "$BARE_DIR" "$SEED_DIR" >/dev/null 2>&1
    cd "$SEED_DIR"
    git checkout -B main >/dev/null 2>&1
    git config user.email "test@joif.local"
    git config user.name "Test"
    mkdir -p core modules/system modules/network node_modules/ws
    printf '#!/bin/bash\\necho v1\\n' > menu.sh
    printf '#!/bin/bash\\n' > limitador.sh
    printf '#!/bin/bash\\n' > core/utils.sh
    printf '#!/bin/bash\\n' > modules/system/network_tuning.sh
    printf '#!/bin/bash\\n' > modules/system/swap_manager.sh
    printf '#!/bin/bash\\n' > modules/network/smartdns_client.sh
    printf '#!/bin/bash\\n' > modules/network/firewall_manager.sh
    printf '{"lockfileVersion":3}\\n' > package-lock.json
    git add -A
    git commit -m "initial" >/dev/null 2>&1
    git push -u origin main >/dev/null 2>&1
    git clone -b main "$BARE_DIR" "$REPO_DIR" >/dev/null 2>&1
    mkdir -p "$REPO_DIR/node_modules/ws"
    printf '#!/bin/bash\\necho local_custom_patch\\n' >> "$REPO_DIR/menu.sh"
  `, {
    BARE_DIR: toPosix(bareDir),
    SEED_DIR: toPosix(seedDir),
    REPO_DIR: toPosix(repoDir)
  });

  const meminfoFile = path.join(dir, 'meminfo');
  fs.writeFileSync(meminfoFile, 'MemTotal:        2048000 kB\n', 'utf8');
  fs.mkdirSync(path.join(dir, 'ulbin'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'ubin'), { recursive: true });

  const patchedUpdate = updateScript
    .replaceAll('/root/joif-core', toPosix(repoDir))
    .replaceAll('/etc/systemd/system/joif-proxy.service', toPosix(path.join(etcDir, 'joif-proxy.service')))
    .replaceAll('/etc/systemd/system/joif.service', toPosix(path.join(etcDir, 'joif.service')))
    .replaceAll('/etc/systemd/system/joif-api.service', toPosix(path.join(etcDir, 'joif-api.service')))
    .replaceAll('/etc/systemd/system/joif-telegram.service', toPosix(path.join(etcDir, 'joif-telegram.service')))
    .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'sshd_config.d')))
    .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
    .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'limits.d')))
    .replaceAll('/etc/sysctl.d/99-vpn-tuning.conf', toPosix(path.join(etcDir, '99-vpn-tuning.conf')))
    .replaceAll('/proc/meminfo', toPosix(meminfoFile))
    .replaceAll('/usr/local/bin/', `${toPosix(path.join(dir, 'ulbin'))}/`)
    .replaceAll('/usr/bin/', `${toPosix(path.join(dir, 'ubin'))}/`)
    .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')))
    .replaceAll('/root/.bashrc', toPosix(path.join(dir, 'bashrc')));

  const updateCopy = path.join(repoDir, 'update.sh');
  fs.writeFileSync(updateCopy, patchedUpdate, 'utf8');

  const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  writeStub('clear', 'exit 0');
  writeStub('systemctl', 'exit 0');
  writeStub('sshd', 'exit 0');
  writeStub('getent', 'exit 0');
  writeStub('groupadd', 'exit 0');
  writeStub('npm', 'exit 0');

  const out = execFileSync(
    resolveBashBin(),
    ['-c', 'export PATH="$1:$PATH"; "$2"', '_', toPosix(binDir), toPosix(updateCopy)],
    {
      cwd: dir,
      env: { ...process.env, JOIF_BACKUP_DIR: toPosix(backupDir) },
      encoding: 'utf8'
    }
  );

  const patches = fs.readdirSync(backupDir).filter(f => /^pre-update-\d{8}_\d{6}\.patch$/.test(f));
  assert.equal(patches.length, 1, 'Debe crear exactamente un .patch en JOIF_BACKUP_DIR');
  const patchPath = path.join(backupDir, patches[0]);
  const patchText = fs.readFileSync(patchPath, 'utf8');
  assert.match(patchText, /local_custom_patch/);
  assert.ok(out.includes(toPosix(patchPath)), 'Debe imprimir la ruta exacta del .patch antes de resetear');
  assert.equal(fs.readFileSync(path.join(repoDir, 'menu.sh'), 'utf8').includes('local_custom_patch'), false, 'Tras reset --hard origin/main vuelve al remoto');
});

test('P1-04 & P2-04 (Git Bash): setup preserves .env, database.sqlite and .session-secret without .git, stops services, backs up local git patch and verifies /health', t => {
  const setupScript = fs.readFileSync(path.join(__dirname, 'setup'), 'utf8');
  assert.equal(/rm\s+-rf\s+\/root\/joif-core(?![.\w])/.test(setupScript), false, 'setup no debe ejecutar rm -rf /root/joif-core destructivo');
  assert.match(setupScript, /pre-setup-\$\(date \+%Y%m%d_%H%M%S\)/);
  assert.match(setupScript, /sqlite3 \/root\/joif-core\/database\.sqlite "\.backup/);
  assert.match(setupScript, /for svc in joif joif-proxy; do[\s\S]*systemctl stop "\$svc"/);
  assert.match(setupScript, /npm install --omit=dev/);
  assert.match(setupScript, /\/health/);

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);

  const buildSetupHarness = (opts = {}) => {
    const dir = fixture(t);
    const bareDir = path.join(dir, 'origin.git');
    const seedDir = path.join(dir, 'seed');
    const joifDir = path.join(dir, 'joif-core');
    const backupDir = path.join(dir, 'backups');
    const etcDir = path.join(dir, 'etc');
    const rootDir = path.join(dir, 'root');
    const binDir = path.join(dir, 'bin');
    const callsLog = path.join(dir, 'calls.log');

    fs.mkdirSync(seedDir, { recursive: true });
    fs.mkdirSync(backupDir, { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'systemd', 'system'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'ssh', 'sshd_config.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'security', 'limits.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'needrestart'), { recursive: true });
    fs.mkdirSync(rootDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });
    fs.mkdirSync(path.join(dir, 'ulbin'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'ubin'), { recursive: true });

    fs.writeFileSync(path.join(etcDir, 'os-release'), 'PRETTY_NAME="Ubuntu 24.04 LTS"\n', 'utf8');
    fs.writeFileSync(path.join(etcDir, 'shells'), '/bin/sh\n/bin/bash\n', 'utf8');

    runBash(`
      set -e
      git init --bare -b main "$BARE_DIR" >/dev/null 2>&1 || { git init --bare "$BARE_DIR" && git -C "$BARE_DIR" symbolic-ref HEAD refs/heads/main; }
      git clone "$BARE_DIR" "$SEED_DIR" >/dev/null 2>&1
      cd "$SEED_DIR"
      git checkout -B main >/dev/null 2>&1
      git config user.email "test@joif.local"
      git config user.name "Test"
      mkdir -p core modules/network modules/system
      printf '#!/bin/bash\\necho menu_remote\\n' > menu.sh
      printf '#!/bin/bash\\n' > update.sh
      printf '#!/bin/bash\\n' > limitador.sh
      printf '#!/bin/bash\\n' > modules/network/firewall_manager.sh
      printf '#!/bin/bash\\n' > modules/network/smartdns_client.sh
      printf '#!/bin/bash\\n' > modules/system/network_tuning.sh
      printf '{"lockfileVersion":3}\\n' > package-lock.json
      git add -A
      git commit -m "initial" >/dev/null 2>&1
      git push -u origin main >/dev/null 2>&1
    `, { BARE_DIR: toPosix(bareDir), SEED_DIR: toPosix(seedDir) });
    fs.copyFileSync(path.join(__dirname, 'core', 'utils.sh'), path.join(seedDir, 'core', 'utils.sh'));
    runBash(`
      cd "$SEED_DIR"
      git add core/utils.sh
      git commit -m "add utils" >/dev/null 2>&1
      git push origin main >/dev/null 2>&1
    `, { SEED_DIR: toPosix(seedDir) });

    let patchedSetup = setupScript
      .replaceAll('/root/joif-core', toPosix(joifDir))
      .replaceAll('/root/joif-backups', toPosix(backupDir))
      .replaceAll('/root/.JOIF_domain', toPosix(path.join(rootDir, '.JOIF_domain')))
      .replaceAll('/root/.bashrc', toPosix(path.join(rootDir, '.bashrc')))
      .replaceAll('/etc/os-release', toPosix(path.join(etcDir, 'os-release')))
      .replaceAll('/etc/needrestart/needrestart.conf', toPosix(path.join(etcDir, 'needrestart', 'needrestart.conf')))
      .replaceAll('/etc/systemd/system', toPosix(path.join(etcDir, 'systemd', 'system')))
      .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'ssh', 'sshd_config.d')))
      .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'security', 'limits.d')))
      .replaceAll('/etc/shells', toPosix(path.join(etcDir, 'shells')))
      .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
      .replaceAll('/usr/local/bin/', `${toPosix(path.join(dir, 'ulbin'))}/`)
      .replaceAll('/usr/bin/', `${toPosix(path.join(dir, 'ubin'))}/`)
      .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')));

    const setupCopy = path.join(dir, 'setup');
    fs.writeFileSync(setupCopy, patchedSetup, 'utf8');

    const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
    writeStub('id', 'if [ "$1" = "-u" ]; then echo 0; else /usr/bin/id "$@"; fi');
    writeStub('clear', 'exit 0');
    writeStub('sleep', 'exit 0');
    writeStub('apt-get', 'exit 0');
    writeStub('lscpu', 'echo "Model name: Test CPU"');
    writeStub('pkill', 'exit 0');
    writeStub('getent', 'exit 0');
    writeStub('groupadd', 'exit 0');
    writeStub('iptables', 'exit 0');
    writeStub('ip6tables', 'exit 1');
    writeStub('ufw', 'exit 0');
    writeStub('sshd', 'exit 0');
    writeStub('journalctl', 'exit 0');
    writeStub('curl', opts.failHealth
      ? 'if [[ "$*" == *"/health"* ]]; then exit 7; fi\necho "127.0.0.1"'
      : 'if [[ "$*" == *"/health"* ]]; then echo "{\\"ok\\":true}"; exit 0; fi\necho "127.0.0.1"'
    );
    writeStub('npm', opts.failNpm
      ? `echo "NPM:$*" >> "${toPosix(callsLog)}"\nexit 1`
      : `echo "NPM:$*" >> "${toPosix(callsLog)}"\nmkdir -p node_modules/express node_modules/ws\nexit 0`
    );
    writeStub('systemctl', `
      echo "SYSTEMCTL:$*" >> "${toPosix(callsLog)}"
      state_dir="${toPosix(path.join(dir, 'svc_state'))}"
      mkdir -p "$state_dir"
      if [ "$1" = "stop" ]; then
        rm -f "$state_dir/$2"
        exit 0
      fi
      if [ "$1" = "restart" ] || [ "$1" = "start" ]; then
        touch "$state_dir/$2"
        exit 0
      fi
      if [ "$1" = "is-active" ]; then
        svc="\${@: -1}"
        if [ -f "$state_dir/$svc" ]; then exit 0; fi
        # Activos inicialmente antes de detener joif / joif-proxy
        if [ "$svc" = "joif" ] || [ "$svc" = "joif-proxy" ]; then
          if ! grep -q "SYSTEMCTL:stop $svc" "${toPosix(callsLog)}" 2>/dev/null; then exit 0; fi
        fi
        exit 1
      fi
      exit 0
    `);
    writeStub('sqlite3', `
      echo "SQLITE:$*" >> "${toPosix(callsLog)}"
      if [[ "$2" == .backup* ]]; then
        dest=$(printf '%s' "$2" | sed "s/^\\.backup '//; s/'$//")
        cp -f "$1" "$dest"
        exit 0
      fi
      if [[ "$2" == *"PRAGMA integrity_check"* ]]; then echo "ok"; exit 0; fi
      exit 0
    `);

    return { dir, bareDir, joifDir, backupDir, callsLog, setupCopy, binDir };
  };

  // Caso 1: /root/joif-core existe SIN .git con .env, database.sqlite y .session-secret -> respalda y restaura
  {
    const h = buildSetupHarness();
    fs.mkdirSync(h.joifDir, { recursive: true });
    fs.writeFileSync(path.join(h.joifDir, '.env'), 'PORT=3000\nAPI_KEY=preserved-api-key-999\n', 'utf8');
    fs.writeFileSync(path.join(h.joifDir, 'database.sqlite'), 'PRESERVED_SQLITE_BYTES', 'utf8');
    fs.writeFileSync(path.join(h.joifDir, '.session-secret'), 'preserved-session-secret-999', 'utf8');

    const out = execFileSync(
      resolveBashBin(),
      ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'\\n\\n\\n\'', '_', toPosix(h.binDir), toPosix(h.setupCopy)],
      {
        cwd: h.dir,
        env: {
          ...process.env,
          GIT_REPO_URL: `file://${toPosix(h.bareDir)}`,
          JOIF_BACKUP_DIR: toPosix(h.backupDir),
          JOIF_DIR: toPosix(h.joifDir),
          JOIF_ENV: toPosix(path.join(h.joifDir, '.env'))
        },
        encoding: 'utf8'
      }
    );

    assert.match(out, /joif\.service activo y \/health OK/);
    assert.equal(fs.existsSync(path.join(h.joifDir, '.git')), true);
    assert.equal(fs.readFileSync(path.join(h.joifDir, '.env'), 'utf8'), 'PORT=3000\nAPI_KEY=preserved-api-key-999\n');
    assert.equal(fs.readFileSync(path.join(h.joifDir, 'database.sqlite'), 'utf8'), 'PRESERVED_SQLITE_BYTES');
    assert.equal(fs.readFileSync(path.join(h.joifDir, '.session-secret'), 'utf8'), 'preserved-session-secret-999');

    const bakFolders = fs.readdirSync(h.backupDir).filter(f => /^pre-setup-\d{8}_\d{6}$/.test(f));
    assert.equal(bakFolders.length, 1);
    const bakDir = path.join(h.backupDir, bakFolders[0]);
    assert.equal(fs.readFileSync(path.join(bakDir, '.env'), 'utf8'), 'PORT=3000\nAPI_KEY=preserved-api-key-999\n');
    assert.equal(fs.readFileSync(path.join(bakDir, 'database.sqlite'), 'utf8'), 'PRESERVED_SQLITE_BYTES');
    assert.equal(fs.readFileSync(path.join(bakDir, '.session-secret'), 'utf8'), 'preserved-session-secret-999');

    const calls = fs.readFileSync(h.callsLog, 'utf8');
    assert.match(calls, /SYSTEMCTL:stop joif/);
    assert.match(calls, /SYSTEMCTL:stop joif-proxy/);
    assert.match(calls, /SQLITE:.*\.backup/);
    assert.match(calls, /NPM:install --omit=dev/);
  }

  // Caso 2: Si falla git clone con carpeta previa sin .git -> aborta conservando originales y backup
  {
    const h = buildSetupHarness();
    fs.mkdirSync(h.joifDir, { recursive: true });
    fs.writeFileSync(path.join(h.joifDir, '.env'), 'PORT=3000\nAPI_KEY=keep-on-clone-fail\n', 'utf8');
    fs.writeFileSync(path.join(h.joifDir, 'database.sqlite'), 'KEEP_DB_ON_FAIL', 'utf8');

    let rc = 0;
    try {
      execFileSync(
        resolveBashBin(),
        ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'\\n\\n\\n\'', '_', toPosix(h.binDir), toPosix(h.setupCopy)],
        {
          cwd: h.dir,
          env: {
            ...process.env,
            GIT_REPO_URL: `file://${toPosix(path.join(h.dir, 'missing-repo.git'))}`,
            JOIF_BACKUP_DIR: toPosix(h.backupDir)
          },
          encoding: 'utf8'
        }
      );
    } catch (e) {
      rc = e.status ?? 1;
    }
    assert.equal(rc, 1);
    assert.equal(fs.readFileSync(path.join(h.joifDir, '.env'), 'utf8'), 'PORT=3000\nAPI_KEY=keep-on-clone-fail\n');
    assert.equal(fs.readFileSync(path.join(h.joifDir, 'database.sqlite'), 'utf8'), 'KEEP_DB_ON_FAIL');
  }

  // Caso 3: Si /health falla tras arrancar joif -> setup aborta con exit 1
  {
    const h = buildSetupHarness({ failHealth: true });
    let rc = 0;
    try {
      execFileSync(
        resolveBashBin(),
        ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'\\n\\n\\n\'', '_', toPosix(h.binDir), toPosix(h.setupCopy)],
        {
          cwd: h.dir,
          env: {
            ...process.env,
            GIT_REPO_URL: `file://${toPosix(h.bareDir)}`,
            JOIF_BACKUP_DIR: toPosix(h.backupDir)
          },
          encoding: 'utf8'
        }
      );
    } catch (e) {
      rc = e.status ?? 1;
    }
    assert.equal(rc, 1);
  }

  // Caso 4: Si /root/joif-core/.git existe con cambios locales rastreados -> guarda .patch antes de git reset --hard
  {
    const h = buildSetupHarness();
    runBash(`
      git clone -b main "$BARE_DIR" "$JOIF_DIR" >/dev/null 2>&1
      printf 'echo setup_local_edit\\n' >> "$JOIF_DIR/menu.sh"
    `, {
      BARE_DIR: toPosix(h.bareDir),
      JOIF_DIR: toPosix(h.joifDir)
    });

    execFileSync(
      resolveBashBin(),
      ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'\\n\\n\\n\'', '_', toPosix(h.binDir), toPosix(h.setupCopy)],
      {
        cwd: h.dir,
        env: {
          ...process.env,
          GIT_REPO_URL: `file://${toPosix(h.bareDir)}`,
          JOIF_BACKUP_DIR: toPosix(h.backupDir),
          JOIF_DIR: toPosix(h.joifDir),
          JOIF_ENV: toPosix(path.join(h.joifDir, '.env'))
        },
        encoding: 'utf8'
      }
    );

    const patches = fs.readdirSync(h.backupDir).filter(f => /^pre-setup-\d{8}_\d{6}\.patch$/.test(f));
    assert.equal(patches.length, 1);
    assert.match(fs.readFileSync(path.join(h.backupDir, patches[0]), 'utf8'), /setup_local_edit/);
    assert.equal(fs.readFileSync(path.join(h.joifDir, 'menu.sh'), 'utf8').includes('setup_local_edit'), false);
  }

  // Caso 5: Si npm install --omit=dev falla -> setup aborta con exit 1
  {
    const h = buildSetupHarness({ failNpm: true });
    let rc = 0;
    try {
      execFileSync(
        resolveBashBin(),
        ['-c', 'export PATH="$1:$PATH"; "$2" <<< $\'\\n\\n\\n\'', '_', toPosix(h.binDir), toPosix(h.setupCopy)],
        {
          cwd: h.dir,
          env: {
            ...process.env,
            GIT_REPO_URL: `file://${toPosix(h.bareDir)}`,
            JOIF_BACKUP_DIR: toPosix(h.backupDir)
          },
          encoding: 'utf8'
        }
      );
    } catch (e) {
      rc = e.status ?? 1;
    }
    assert.equal(rc, 1);
  }
});

test('P1-06 (Git Bash): autolink.sh rejects remote http:// portal URLs and allows https:// plus local http://127.0.0.1/localhost/[::1]', t => {
  const autolinkScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'autolink.sh'), 'utf8');
  assert.match(autolinkScript, /is_safe_autolink_portal_url\(\)/);
  assert.match(autolinkScript, /127\\\.0\\\.0\\\.1\|localhost\|\\\[::1\\\]/);

  const urlChecks = runBash(`
    source ./modules/tools/autolink.sh
    for good in "https://shop.joif.net" "https://panel.joif.net:8443/v1" "http://127.0.0.1" "http://127.0.0.1:3000" "http://localhost:8080/api" "http://[::1]:3000"; do
      is_safe_autolink_portal_url "$good" || { echo "GOOD_REJECTED:$good"; exit 1; }
      echo "ALLOW:$good"
    done
    for bad in "http://shop.joif.net" "http://192.168.1.50:3000" "http://localhost.evil.com" "http://127.0.0.1.evil.com" "http://localhost@evil.com" "ftp://shop.joif.net" "https://" ""; do
      if is_safe_autolink_portal_url "$bad"; then echo "BAD_ALLOWED:$bad"; exit 1; fi
      echo "BLOCK:$bad"
    done
  `).trim().split(/\r?\n/);

  assert.equal(urlChecks.filter(l => l.startsWith('ALLOW:')).length, 6);
  assert.equal(urlChecks.filter(l => l.startsWith('BLOCK:')).length, 8);

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const dir = fixture(t);
  const joifDir = path.join(dir, 'joif-core');
  const envFile = path.join(joifDir, '.env');
  const curlLog = path.join(dir, 'curl.log');
  const etcDir = path.join(dir, 'etc');
  fs.mkdirSync(path.join(joifDir, 'core'), { recursive: true });
  fs.mkdirSync(path.join(etcDir, 'ssh', 'sshd_config.d'), { recursive: true });
  fs.writeFileSync(path.join(etcDir, 'shells'), '/bin/sh\n/bin/bash\n', 'utf8');
  fs.copyFileSync(path.join(__dirname, 'core', 'utils.sh'), path.join(joifDir, 'core', 'utils.sh'));
  fs.writeFileSync(envFile, 'PORT=3000\nAPI_KEY=local-node-secret-abc\n', 'utf8');
  const autolinkCopy = path.join(dir, 'autolink.sh');
  fs.writeFileSync(
    autolinkCopy,
    autolinkScript
      .replaceAll('/root/.JOIF_domain', toPosix(path.join(dir, '.JOIF_domain')))
      .replaceAll('/etc/shells', toPosix(path.join(etcDir, 'shells')))
      .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'ssh', 'sshd_config.d')))
      .replaceAll('/etc/ssh', toPosix(path.join(etcDir, 'ssh')))
      .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
      .replaceAll('/root/joif-core', toPosix(joifDir)),
    'utf8'
  );

  const runAutolinkCli = (portalUrl, token) => runBash(`
    source "$AUTOLINK_COPY"
    get_cached_public_ip() { echo "203.0.113.10"; }
    ensure_firewall_port() { :; }
    close_external_api_port() { :; }
    persist_firewall() { :; }
    safe_reload_ssh() { return 0; }
    sshd() { return 0; }
    systemctl() { return 0; }
    sleep() { :; }
    jq() { echo '{"ok":true}'; }
    curl() {
      echo "CURL:$*" >> "$CURL_LOG"
      if [[ "$*" == *"ipwho.is"* ]]; then echo '{"country_code":"AR","country":"Argentina"}'; return 0; fi
      if [[ "$*" == *"/health"* ]]; then echo '{"ok":true}'; return 0; fi
      echo '{"success":true}'
      return 0
    }
    rc=0
    ejecutar_autolink "$TARGET_PORTAL" "$TARGET_TOKEN" "nodo-test" "cli" || rc=$?
    echo "RC=$rc"
  `, {
    AUTOLINK_COPY: toPosix(autolinkCopy),
    JOIF_DIR: toPosix(joifDir),
    JOIF_ENV: toPosix(envFile),
    CURL_LOG: toPosix(curlLog),
    TARGET_PORTAL: portalUrl,
    TARGET_TOKEN: token
  });

  // 1. Remoto HTTP bloqueado antes de enviar Authorization: Bearer
  const remoteHttpOut = runAutolinkCli('http://remote.joif.net', 'joif_live_secret');
  assert.match(remoteHttpOut, /RC=1/);
  assert.match(remoteHttpOut, /rechazada/i);
  assert.equal(fs.existsSync(curlLog), false, 'No debe enviar credenciales a portal http:// remoto');

  // 2. HTTPS remoto permitido
  const httpsOut = runAutolinkCli('https://shop.joif.net/', 'joif_live_https');
  assert.match(httpsOut, /RC=0/);
  let sentLog = fs.readFileSync(curlLog, 'utf8');
  assert.match(sentLog, /https:\/\/shop\.joif\.net\/api\/admin\/servers/);
  assert.match(sentLog, /Authorization: Bearer joif_live_https/);

  // 3. HTTP loopback 127.0.0.1 permitido
  fs.writeFileSync(curlLog, '', 'utf8');
  const localHttpOut = runAutolinkCli('http://127.0.0.1:3000', 'joif_live_local');
  assert.match(localHttpOut, /RC=0/);
  sentLog = fs.readFileSync(curlLog, 'utf8');
  assert.match(sentLog, /http:\/\/127\.0\.0\.1:3000\/api\/admin\/servers/);
  assert.match(sentLog, /Authorization: Bearer joif_live_local/);
});

test('P1-03 (Git Bash): telegram_manager.sh enforces positive TELEGRAM_ADMIN_USER_ID for negative group IDs, allows clearing on positive ID, and shows both in status', t => {
  const tgScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'telegram_manager.sh'), 'utf8');
  assert.match(tgScript, /\^\[0-9\]\+\(,\[0-9\]\+\)\*\$/);
  assert.match(tgScript, /set_env_tg "TELEGRAM_ADMIN_USER_ID"/);
  assert.match(tgScript, /show_telegram_status/);

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const dir = fixture(t);
  const envFile = path.join(dir, '.env');
  const svcFile = path.join(dir, 'joif-telegram.service');

  // 1. Validación unitaria de TELEGRAM_ADMIN_USER_ID
  const idCheck = runBash(`
    source ./modules/tools/telegram_manager.sh
    is_valid_telegram_admin_user_ids "123456789" && echo "OK_ONE"
    is_valid_telegram_admin_user_ids "111,222,333" && echo "OK_LIST"
    for bad in "" "0" "111,0" "-100123" "abc" "111," ",111" "111 222"; do
      if is_valid_telegram_admin_user_ids "$bad"; then echo "BAD_OK:$bad"; exit 1; fi
      echo "BAD:$bad"
    done
  `).trim().split(/\r?\n/);
  assert.equal(idCheck[0], 'OK_ONE');
  assert.equal(idCheck[1], 'OK_LIST');
  assert.equal(idCheck.filter(l => l.startsWith('BAD:')).length, 8);

  // 2. Grupo negativo sin TELEGRAM_ADMIN_USER_ID -> falla y NO guarda ID de grupo en .env
  const resMissing = runBash(`
    source ./modules/tools/telegram_manager.sh
    ui_title() { :; }
    pause() { :; }
    sleep() { :; }
    systemctl() { return 0; }
    rc=0
    activar_bot <<< $'123:BOTTOKEN\\n-1001234567890\\n\\n' || rc=$?
    echo "RC=$rc"
  `, { JOIF_ENV: toPosix(envFile), JOIF_TG_SVC: toPosix(svcFile) });
  assert.match(resMissing, /RC=1/);
  assert.equal(fs.existsSync(envFile), false);

  // 3. Grupo negativo con lista válida -> guarda TELEGRAM_ADMIN_ID y TELEGRAM_ADMIN_USER_ID en .env
  const resGroupOk = runBash(`
    source ./modules/tools/telegram_manager.sh
    ui_title() { :; }
    pause() { :; }
    sleep() { :; }
    systemctl() { return 0; }
    rc=0
    activar_bot <<< $'123:BOTTOKEN\\n-1001234567890\\n111222, 333444\\n' || rc=$?
    echo "RC=$rc"
    show_telegram_status
  `, { JOIF_ENV: toPosix(envFile), JOIF_TG_SVC: toPosix(svcFile) });
  assert.match(resGroupOk, /RC=0/);
  const envGroup = fs.readFileSync(envFile, 'utf8');
  assert.match(envGroup, /^TELEGRAM_ADMIN_ID=-1001234567890$/m);
  assert.match(envGroup, /^TELEGRAM_ADMIN_USER_ID=111222,333444$/m);
  assert.match(resGroupOk, /TELEGRAM_ADMIN_ID[\s\S]*-1001234567890/);
  assert.match(resGroupOk, /TELEGRAM_ADMIN_USER_ID[\s\S]*111222,333444/);

  // 4. Cambio a ID positivo con '-' -> limpia TELEGRAM_ADMIN_USER_ID previo
  const resClear = runBash(`
    source ./modules/tools/telegram_manager.sh
    ui_title() { :; }
    pause() { :; }
    sleep() { :; }
    systemctl() { return 0; }
    rc=0
    activar_bot <<< $'123:BOTTOKEN\\n987654321\\n-\\n' || rc=$?
    echo "RC=$rc"
  `, { JOIF_ENV: toPosix(envFile), JOIF_TG_SVC: toPosix(svcFile) });
  assert.match(resClear, /RC=0/);
  const envCleared = fs.readFileSync(envFile, 'utf8');
  assert.match(envCleared, /^TELEGRAM_ADMIN_ID=987654321$/m);
  assert.equal(/^TELEGRAM_ADMIN_USER_ID=/m.test(envCleared), false);
});

test('P2-06 (Git Bash): network_tuning.sh captures sysctl --system output and warns with error lines on non-zero exit', t => {
  const tuningScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'network_tuning.sh'), 'utf8');
  assert.equal(/sysctl --system\s*>\s*\/dev\/null/.test(tuningScript), false);
  assert.match(tuningScript, /sysctl_out=\$\(sysctl --system 2>&1\)/);
  assert.match(tuningScript, /sysctl_rc=\$\?/);
  assert.match(tuningScript, /sysctl_rc" -ne 0/);

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const runTuning = (sysctlStub) => {
    const dir = fixture(t);
    const etcDir = path.join(dir, 'etc');
    const binDir = path.join(dir, 'bin');
    fs.mkdirSync(path.join(etcDir, 'modules-load.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'sysctl.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'ssh', 'sshd_config.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'security', 'limits.d'), { recursive: true });
    fs.mkdirSync(path.join(etcDir, 'systemd', 'system'), { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    const meminfoFile = path.join(dir, 'meminfo');
    fs.writeFileSync(meminfoFile, 'MemTotal:        1024000 kB\n', 'utf8');

    const patchedTuning = tuningScript
      .replaceAll('/etc/modules-load.d', toPosix(path.join(etcDir, 'modules-load.d')))
      .replaceAll('/etc/sysctl.d', toPosix(path.join(etcDir, 'sysctl.d')))
      .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'ssh', 'sshd_config.d')))
      .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'security', 'limits.d')))
      .replaceAll('/etc/systemd/system', toPosix(path.join(etcDir, 'systemd', 'system')))
      .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
      .replaceAll('/proc/meminfo', toPosix(meminfoFile))
      .replaceAll('/usr/local/bin/badvpn-udpgw', toPosix(path.join(dir, 'no_badvpn')))
      .replaceAll('/usr/bin/badvpn-udpgw', toPosix(path.join(dir, 'no_badvpn2')));

    const tuningCopy = path.join(dir, 'network_tuning.sh');
    fs.writeFileSync(tuningCopy, patchedTuning, 'utf8');

    const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
    writeStub('clear', 'exit 0');
    writeStub('modprobe', 'exit 0');
    writeStub('sshd', 'exit 0');
    writeStub('systemctl', 'exit 0');
    writeStub('ssh', 'exit 0');
    writeStub('sysctl', sysctlStub);

    return execFileSync(
      resolveBashBin(),
      ['-c', 'export PATH="$1:$PATH"; "$2" <<< ""', '_', toPosix(binDir), toPosix(tuningCopy)],
      { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
    );
  };

  const failOut = runTuning('echo \'sysctl: setting key "net.ipv4.tcp_notsent_lowat": Invalid argument\' >&2\nexit 255');
  assert.match(failOut, /advertencias\/errores \(código 255\)/);
  assert.match(failOut, /Invalid argument/);
  assert.equal(failOut.includes('aplicados con éxito'), false);

  const okOut = runTuning('exit 0');
  assert.match(okOut, /Módulo TCP BBR, búferes y colas FQ aplicados con éxito/);
});

test('Telegram ops (Git Bash): telegram_manager.sh hardens systemd unit & menu, update.sh idempotently migrates joif-telegram.service, 17/17 bash -n and 0 CRLF', t => {
  const tgScript = fs.readFileSync(path.join(__dirname, 'modules', 'tools', 'telegram_manager.sh'), 'utf8');
  const updateScript = fs.readFileSync(path.join(__dirname, 'update.sh'), 'utf8');

  assert.equal(/\[MODO ALFA\]|\[ALFA\]|\(Alpha\)|\[Alfa\]/.test(tgScript), false, 'telegram_manager.sh no debe conservar etiquetas Alfa/Alpha');
  assert.match(tgScript, /^Environment=NODE_ENV=production$/m);
  assert.match(tgScript, /^Environment=NODE_OPTIONS=--max-old-space-size=96$/m);
  assert.match(tgScript, /^TimeoutStopSec=5$/m);
  assert.match(tgScript, /^MemoryHigh=96M$/m);

  const expectedCommands = [
    '/status', '/online', '/usuario', '/por_vencer',
    '/demo', '/crear', '/renovar', '/bloquear',
    '/desbloquear', '/reset_trafico', '/purgar', '/backup'
  ];
  for (const cmd of expectedCommands) {
    assert.ok(tgScript.includes(cmd), `telegram_manager.sh debe listar ${cmd}`);
  }

  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);

  // 1. Ejecución real en Git Bash de activar_bot() y menu_telegram()
  {
    const dir = fixture(t);
    const envFile = path.join(dir, '.env');
    const svcFile = path.join(dir, 'joif-telegram.service');

    const out = runBash(`
      source ./modules/tools/telegram_manager.sh
      draw_header() { :; }
      ui_title() { :; }
      pause() { :; }
      sleep() { :; }
      systemctl() { return 0; }
      activar_bot <<< $'123:TESTTOKEN\\n987654321\\n\\n'
      echo "===MENU==="
      menu_telegram <<< $'0\\n'
    `, {
      JOIF_ENV: toPosix(envFile),
      JOIF_TG_SVC: toPosix(svcFile)
    });

    const svcRaw = fs.readFileSync(svcFile, 'utf8');
    assert.match(svcRaw, /^Description=JOIF Cloud Telegram Admin Bot$/m);
    assert.match(svcRaw, /^Environment=NODE_ENV=production$/m);
    assert.match(svcRaw, /^Environment=NODE_OPTIONS=--max-old-space-size=96$/m);
    assert.match(svcRaw, /^TimeoutStopSec=5$/m);
    assert.match(svcRaw, /^MemoryHigh=96M$/m);
    assert.equal(svcRaw.includes('\r'), false, 'joif-telegram.service generado debe usar LF puro');

    const plainMenu = out.slice(out.indexOf('===MENU===')).replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
    assert.match(plainMenu, /BOT DE ADMINISTRACIÓN Y ALERTAS TELEGRAM/);
    assert.equal(/ALFA/i.test(plainMenu), false);
    for (const cmd of expectedCommands) {
      assert.ok(plainMenu.includes(cmd), `menu_telegram debe mostrar ${cmd}`);
    }
    assert.match(plainMenu, /TELEGRAM_ADMIN_USER_ID/);
    assert.match(plainMenu, /2 pasos/);
  }

  // 2. Migración idempotente de joif-telegram.service en update.sh (Git Bash)
  {
    const dir = fixture(t);
    const bareDir = path.join(dir, 'origin.git');
    const seedDir = path.join(dir, 'seed');
    const repoDir = path.join(dir, 'joif-core');
    const etcDir = path.join(dir, 'etc');
    const binDir = path.join(dir, 'bin');
    const callsLog = path.join(dir, 'calls.log');
    fs.mkdirSync(seedDir, { recursive: true });
    fs.mkdirSync(etcDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });
    fs.mkdirSync(path.join(dir, 'ulbin'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'ubin'), { recursive: true });

    runBash(`
      set -e
      git init --bare -b main "$BARE_DIR" >/dev/null 2>&1 || { git init --bare "$BARE_DIR" && git -C "$BARE_DIR" symbolic-ref HEAD refs/heads/main; }
      git clone "$BARE_DIR" "$SEED_DIR" >/dev/null 2>&1
      cd "$SEED_DIR"
      git checkout -B main >/dev/null 2>&1
      git config user.email "test@joif.local"
      git config user.name "Test"
      mkdir -p core modules/system modules/network node_modules/ws
      printf '#!/bin/bash\\n' > menu.sh
      printf '#!/bin/bash\\n' > limitador.sh
      printf '#!/bin/bash\\n' > core/utils.sh
      printf '#!/bin/bash\\n' > modules/system/network_tuning.sh
      printf '#!/bin/bash\\n' > modules/system/swap_manager.sh
      printf '#!/bin/bash\\n' > modules/network/smartdns_client.sh
      printf '#!/bin/bash\\n' > modules/network/firewall_manager.sh
      printf '{"lockfileVersion":3}\\n' > package-lock.json
      git add -A
      git commit -m "initial" >/dev/null 2>&1
      git push -u origin main >/dev/null 2>&1
      git clone -b main "$BARE_DIR" "$REPO_DIR" >/dev/null 2>&1
      mkdir -p "$REPO_DIR/node_modules/ws"
    `, {
      BARE_DIR: toPosix(bareDir),
      SEED_DIR: toPosix(seedDir),
      REPO_DIR: toPosix(repoDir)
    });

    const tgSvc = path.join(etcDir, 'joif-telegram.service');
    const meminfoFile = path.join(dir, 'meminfo');
    fs.writeFileSync(meminfoFile, 'MemTotal:        2048000 kB\n', 'utf8');

    const patchedUpdate = updateScript
      .replaceAll('/root/joif-core', toPosix(repoDir))
      .replaceAll('/etc/systemd/system/joif-proxy.service', toPosix(path.join(etcDir, 'joif-proxy.service')))
      .replaceAll('/etc/systemd/system/joif.service', toPosix(path.join(etcDir, 'joif.service')))
      .replaceAll('/etc/systemd/system/joif-api.service', toPosix(path.join(etcDir, 'joif-api.service')))
      .replaceAll('/etc/systemd/system/joif-telegram.service', toPosix(tgSvc))
      .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'sshd_config.d')))
      .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
      .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'limits.d')))
      .replaceAll('/etc/sysctl.d/99-vpn-tuning.conf', toPosix(path.join(etcDir, '99-vpn-tuning.conf')))
      .replaceAll('/proc/meminfo', toPosix(meminfoFile))
      .replaceAll('/usr/local/bin/', `${toPosix(path.join(dir, 'ulbin'))}/`)
      .replaceAll('/usr/bin/', `${toPosix(path.join(dir, 'ubin'))}/`)
      .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')))
      .replaceAll('/root/.bashrc', toPosix(path.join(dir, 'bashrc')));

    const updateCopy = path.join(repoDir, 'update.sh');
    fs.writeFileSync(updateCopy, patchedUpdate, 'utf8');

    const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
    writeStub('clear', 'exit 0');
    writeStub('sshd', 'exit 0');
    writeStub('getent', 'exit 0');
    writeStub('groupadd', 'exit 0');
    writeStub('npm', 'exit 0');
    writeStub('systemctl', `
      echo "SYSTEMCTL:$*" >> "${toPosix(callsLog)}"
      if [ "$1" = "is-active" ] && [ "$3" = "joif-telegram" ]; then exit 0; fi
      if [ "$1" = "is-active" ]; then exit 1; fi
      exit 0
    `);

    const runPatchedUpdate = () => execFileSync(
      resolveBashBin(),
      ['-c', 'export PATH="$1:$PATH"; "$2"', '_', toPosix(binDir), toPosix(updateCopy)],
      { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
    );

    // Caso A: unit legado sin NODE_ENV ni TimeoutStopSec
    fs.writeFileSync(
      tgSvc,
      '[Unit]\nDescription=JOIF Cloud Telegram Admin Bot (Alpha)\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/node /root/joif-core/telegram-bot.js\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n',
      'utf8'
    );
    fs.writeFileSync(callsLog, '', 'utf8');
    runPatchedUpdate();

    const migrated = fs.readFileSync(tgSvc, 'utf8');
    assert.match(migrated, /^\[Service\][\s\S]*^Environment=NODE_ENV=production$/m);
    assert.match(migrated, /^\[Service\][\s\S]*^Environment=NODE_OPTIONS=--max-old-space-size=96$/m);
    assert.match(migrated, /^\[Service\][\s\S]*^TimeoutStopSec=5$/m);
    assert.match(migrated, /^\[Service\][\s\S]*^MemoryHigh=96M$/m);

    const callsA = fs.readFileSync(callsLog, 'utf8');
    const reloadIdx = callsA.indexOf('SYSTEMCTL:daemon-reload');
    const restartIdx = callsA.indexOf('SYSTEMCTL:restart joif-telegram');
    assert.ok(reloadIdx >= 0 && restartIdx > reloadIdx, 'systemctl daemon-reload debe ejecutarse antes de reiniciar joif-telegram');

    // Caso B: segunda pasada idempotente -> sin duplicados ni daemon-reload redundante
    fs.writeFileSync(callsLog, '', 'utf8');
    runPatchedUpdate();

    const secondPass = fs.readFileSync(tgSvc, 'utf8');
    assert.equal((secondPass.match(/^Environment=NODE_ENV=production$/gm) || []).length, 1);
    assert.equal((secondPass.match(/^Environment=NODE_OPTIONS=--max-old-space-size=96$/gm) || []).length, 1);
    assert.equal((secondPass.match(/^TimeoutStopSec=5$/gm) || []).length, 1);
    assert.equal((secondPass.match(/^MemoryHigh=96M$/gm) || []).length, 1);
    const callsB = fs.readFileSync(callsLog, 'utf8');
    assert.equal(callsB.includes('SYSTEMCTL:daemon-reload'), false);
    assert.ok(callsB.includes('SYSTEMCTL:restart joif-telegram'));

    // Caso C: unit parcial con NODE_ENV=production existente, pero sin TimeoutStopSec=
    fs.writeFileSync(
      tgSvc,
      '[Unit]\nDescription=Bot\n\n[Service]\nEnvironment=NODE_ENV=production\nType=simple\nExecStart=/usr/bin/node /root/joif-core/telegram-bot.js\n',
      'utf8'
    );
    fs.writeFileSync(callsLog, '', 'utf8');
    runPatchedUpdate();

    const partialMigrated = fs.readFileSync(tgSvc, 'utf8');
    assert.equal((partialMigrated.match(/^Environment=NODE_ENV=production$/gm) || []).length, 1);
    assert.match(partialMigrated, /^TimeoutStopSec=5$/m);
    const callsC = fs.readFileSync(callsLog, 'utf8');
    assert.ok(callsC.indexOf('SYSTEMCTL:daemon-reload') >= 0);
    assert.ok(callsC.indexOf('SYSTEMCTL:daemon-reload') < callsC.indexOf('SYSTEMCTL:restart joif-telegram'));
  }

  // 3. Sintaxis bash -n en los 17 scripts + 0 bytes CRLF (\r) en todos los archivos modificados
  const bashBin = resolveBashBin();
  for (const rel of ALL_17_SHELL_SCRIPTS) {
    execFileSync(bashBin, ['-n', rel], { cwd: __dirname, encoding: 'utf8' });
  }
  const modifiedFiles = [
    'modules/tools/telegram_manager.sh',
    'update.sh',
    'security.test.js',
    'README.md',
    'API_DOCUMENTATION.md',
    'JOIF_AGENT_INTEGRATION_SPEC.md'
  ];
  for (const rel of modifiedFiles) {
    const rawBuf = fs.readFileSync(path.join(__dirname, rel));
    assert.equal(rawBuf.includes(13), false, `${rel} contiene bytes CR (\\r)`);
  }
});

test('BadVPN static release workflow, fail-closed SHA-256 download, anti-SSRF isolation, and fresh-VPS setup/update hardening', t => {
  const workflowRaw = fs.readFileSync(path.join(__dirname, '.github', 'workflows', 'build-badvpn.yml'), 'utf8');
  const protocolScript = fs.readFileSync(path.join(__dirname, 'modules', 'network', 'protocol_manager.sh'), 'utf8');
  const tuningScript = fs.readFileSync(path.join(__dirname, 'modules', 'system', 'network_tuning.sh'), 'utf8');
  const setupScript = fs.readFileSync(path.join(__dirname, 'setup'), 'utf8');
  const updateScript = fs.readFileSync(path.join(__dirname, 'update.sh'), 'utf8');

  for (const [rel, raw] of [
    ['.github/workflows/build-badvpn.yml', workflowRaw],
    ['modules/network/protocol_manager.sh', protocolScript],
    ['modules/system/network_tuning.sh', tuningScript],
    ['setup', setupScript],
    ['update.sh', updateScript]
  ]) {
    assert.equal(raw.includes('\r'), false, `${rel} debe usar saltos LF sin CR`);
  }

  // 1. Workflow estático multi-arquitectura con commit fijo + SHA256SUMS.txt
  assert.match(workflowRaw, /07268f02706e78e282e19641b5d1d41e8e89bf31/);
  assert.match(workflowRaw, /badvpn-udpgw-linux-amd64/);
  assert.match(workflowRaw, /badvpn-udpgw-linux-arm64/);
  assert.match(workflowRaw, /SHA256SUMS\.txt/);
  assert.match(workflowRaw, /-DCMAKE_EXE_LINKER_FLAGS="-static"/);
  assert.match(workflowRaw, /statically linked/);

  // 2. protocol_manager.sh: descarga fail-closed con SHA256SUMS, fallback CMake 3.5+ / GCC 14+, User=nobody + Group=joif_tunnels, stunnel4 real check
  assert.match(protocolScript, /download_prebuilt_badvpn\(\)/);
  assert.match(protocolScript, /SHA256SUMS\.txt/);
  assert.match(protocolScript, /07268f02706e78e282e19641b5d1d41e8e89bf31/);
  assert.match(protocolScript, /-DCMAKE_POLICY_VERSION_MINIMUM=3\.5/);
  assert.match(protocolScript, /Wno-error=incompatible-pointer-types/);
  assert.match(protocolScript, /User=nobody/);
  assert.match(protocolScript, /Group=joif_tunnels/);
  assert.match(protocolScript, /systemctl is-active --quiet stunnel4/);

  // 3. network_tuning.sh: mantiene BadVPN aislado en User=nobody + Group=joif_tunnels
  assert.match(tuningScript, /User=nobody/);
  assert.match(tuningScript, /Group=joif_tunnels/);
  assert.match(tuningScript, /TimeoutStopSec=5/);

  // 4. setup: DPkg::Lock::Timeout=60, iptables-persistent, auto-SWAP antes de npm install, TimeoutStopSec=5 en joif.service
  assert.match(setupScript, /DPkg::Lock::Timeout=60/);
  assert.match(setupScript, /iptables-persistent/);
  assert.match(setupScript, /swap_manager\.sh --auto/);
  assert.ok(setupScript.indexOf('swap_manager.sh --auto') < setupScript.indexOf('npm install --omit=dev'));
  assert.match(setupScript, /TimeoutStopSec=5/);

  // 5. Git Bash: prueba funcional de download_prebuilt_badvpn (SHA-256 bueno vs corrupto/rechazado)
  const crypto = require('node:crypto');
  const toPosix = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const dir = fixture(t);
  const srcRepo = path.join(dir, 'repo');
  const binDir = path.join(dir, 'bin');
  const releaseDir = path.join(dir, 'release');
  const destBin = path.join(dir, 'out', 'badvpn-udpgw');
  fs.mkdirSync(path.join(srcRepo, 'core'), { recursive: true });
  fs.mkdirSync(path.join(srcRepo, 'modules', 'network'), { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(releaseDir, { recursive: true });
  fs.writeFileSync(path.join(srcRepo, 'core', 'utils.sh'), '#!/bin/bash\nplain=""\nyellow=""\ngreen=""\nred=""\n', 'utf8');
  fs.writeFileSync(path.join(srcRepo, 'modules', 'network', 'protocol_manager.sh'), protocolScript, 'utf8');

  const fakeBinary = Buffer.from('#!/bin/bash\necho "usage: --listen-addr"\nexit 0\n', 'utf8');
  const goodHash = crypto.createHash('sha256').update(fakeBinary).digest('hex');
  fs.writeFileSync(path.join(releaseDir, 'badvpn-udpgw-linux-amd64'), fakeBinary, { mode: 0o755 });
  fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS.txt'), `${goodHash}  badvpn-udpgw-linux-amd64\n`, 'utf8');

  const writeStub = (name, body) => fs.writeFileSync(path.join(binDir, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  writeStub('uname', 'echo "x86_64"');
  writeStub('curl', `
    out=""
    url=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -o) out="$2"; shift 2 ;;
        http*|file*) url="$1"; shift ;;
        *) shift ;;
      esac
    done
    fname="\${url##*/}"
    src="${toPosix(releaseDir)}/$fname"
    [ -f "$src" ] || exit 22
    cp -f "$src" "$out"
  `);

  const okRes = execFileSync(
    resolveBashBin(),
    ['-c', 'export PATH="$1:$PATH"; export JOIF_BADVPN_RELEASE_URL="https://example.invalid/rel"; export JOIF_BADVPN_DEST="$2"; source "$3"; download_prebuilt_badvpn && [ -x "$2" ] && echo "SHA_OK"', '_', toPosix(binDir), toPosix(destBin), toPosix(path.join(srcRepo, 'modules', 'network', 'protocol_manager.sh'))],
    { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
  );
  assert.match(okRes, /SHA_OK/);

  // Caso checksum adulterado -> fail-closed (borra destino previo para comprobar que no lo instala)
  fs.rmSync(destBin, { force: true });
  fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS.txt'), `${'0'.repeat(64)}  badvpn-udpgw-linux-amd64\n`, 'utf8');
  const badRes = execFileSync(
    resolveBashBin(),
    ['-c', 'export PATH="$1:$PATH"; export JOIF_BADVPN_RELEASE_URL="https://example.invalid/rel"; export JOIF_BADVPN_DEST="$2"; source "$3"; if download_prebuilt_badvpn; then echo "UNEXPECTED_OK"; else echo "SHA_REJECTED"; fi', '_', toPosix(binDir), toPosix(destBin), toPosix(path.join(srcRepo, 'modules', 'network', 'protocol_manager.sh'))],
    { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
  );
  assert.match(badRes, /SHA_REJECTED/);
  assert.equal(fs.existsSync(destBin), false, 'checksum inválido no debe instalar binario');

  // 6. Git Bash: prueba funcional de migración BadVPN User=root -> nobody + Group=joif_tunnels + TimeoutStopSec=5 en update.sh
  const etcDir = path.join(dir, 'etc');
  const callsLog = path.join(dir, 'update-calls.log');
  const updRepo = path.join(dir, 'joif-upd');
  fs.mkdirSync(path.join(updRepo, '.git'), { recursive: true });
  fs.mkdirSync(path.join(updRepo, 'core'), { recursive: true });
  fs.mkdirSync(path.join(updRepo, 'modules', 'system'), { recursive: true });
  fs.mkdirSync(path.join(updRepo, 'modules', 'network'), { recursive: true });
  fs.mkdirSync(path.join(updRepo, 'node_modules', 'ws'), { recursive: true });
  fs.mkdirSync(etcDir, { recursive: true });
  fs.writeFileSync(path.join(updRepo, 'menu.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(updRepo, 'limitador.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(updRepo, 'modules', 'system', 'network_tuning.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(updRepo, 'modules', 'network', 'smartdns_client.sh'), '#!/bin/bash\n', 'utf8');
  fs.writeFileSync(path.join(updRepo, 'modules', 'network', 'firewall_manager.sh'), '#!/bin/bash\nexit 0\n', 'utf8');
  fs.writeFileSync(path.join(etcDir, 'badvpn-7300.service'), '[Unit]\nDescription=BadVPN 7300\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/local/bin/badvpn-udpgw --listen-addr 127.0.0.1:7300\n', 'utf8');
  fs.writeFileSync(path.join(etcDir, 'joif.service'), '[Unit]\nDescription=JOIF\n\n[Service]\nType=simple\nEnvironment=NODE_ENV=production\nExecStart=/usr/bin/node server.js\n', 'utf8');

  const patchedUpdate = updateScript
    .replaceAll('/root/joif-core', toPosix(updRepo))
    .replaceAll('/etc/systemd/system/badvpn-', `${toPosix(etcDir)}/badvpn-`)
    .replaceAll('/etc/systemd/system/joif.service', toPosix(path.join(etcDir, 'joif.service')))
    .replaceAll('/etc/systemd/system/joif-proxy.service', toPosix(path.join(etcDir, 'joif-proxy.service')))
    .replaceAll('/etc/systemd/system/joif-api.service', toPosix(path.join(etcDir, 'joif-api.service')))
    .replaceAll('/etc/systemd/system/joif-telegram.service', toPosix(path.join(etcDir, 'joif-telegram.service')))
    .replaceAll('/etc/ssh/sshd_config.d', toPosix(path.join(etcDir, 'sshd_config.d')))
    .replaceAll('/run/sshd', toPosix(path.join(dir, 'run_sshd')))
    .replaceAll('/etc/security/limits.d', toPosix(path.join(etcDir, 'limits.d')))
    .replaceAll('/etc/sysctl.d/99-vpn-tuning.conf', toPosix(path.join(etcDir, '99-vpn-tuning.conf')))
    .replaceAll('/usr/local/bin/', `${toPosix(path.join(dir, 'ulbin'))}/`)
    .replaceAll('/usr/bin/', `${toPosix(path.join(dir, 'ubin'))}/`)
    .replaceAll('/bin/menu', toPosix(path.join(dir, 'bin_menu')))
    .replaceAll('/root/.bashrc', toPosix(path.join(dir, '.bashrc')));
  fs.writeFileSync(path.join(updRepo, 'update.sh'), patchedUpdate, 'utf8');

  writeStub('clear', 'exit 0');
  writeStub('git', 'if [ "$1" = "status" ]; then exit 0; fi\nexit 0');
  writeStub('sshd', 'exit 0');
  writeStub('getent', 'exit 0');
  writeStub('groupadd', 'exit 0');
  writeStub('npm', 'exit 0');
  writeStub('systemctl', `echo "SYSTEMCTL:$*" >> "${toPosix(callsLog)}"\nif [ "$1" = "is-active" ]; then exit 0; fi\nexit 0`);

  execFileSync(
    resolveBashBin(),
    ['-c', 'export PATH="$1:$PATH"; "$2"', '_', toPosix(binDir), toPosix(path.join(updRepo, 'update.sh'))],
    { cwd: dir, env: { ...process.env }, encoding: 'utf8' }
  );

  const migratedBad = fs.readFileSync(path.join(etcDir, 'badvpn-7300.service'), 'utf8');
  assert.match(migratedBad, /^User=nobody$/m);
  assert.equal(/^User=root$/m.test(migratedBad), false);
  assert.match(migratedBad, /^Group=joif_tunnels$/m);
  assert.match(migratedBad, /^TimeoutStopSec=5$/m);

  const migratedJoif = fs.readFileSync(path.join(etcDir, 'joif.service'), 'utf8');
  assert.match(migratedJoif, /^TimeoutStopSec=5$/m);
});
