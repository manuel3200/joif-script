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
