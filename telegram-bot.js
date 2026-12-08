'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const os = require('node:os');
const { execFile } = require('node:child_process');
try { require('dotenv').config(); } catch (_) {}
const security = require('./backend-security');

const MUTATING_COMMANDS = new Set([
  '/demo',
  '/crear',
  '/renovar',
  '/bloquear',
  '/desbloquear',
  '/purgar',
  '/reset_trafico',
  '/backup'
]);
const COOLDOWN_COMMANDS = new Set(['/backup', '/crear', '/purgar']);
const DEFAULT_RATE_LIMIT_MAX = 15;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60 * 1000;
const DEFAULT_COOLDOWN_MS = 30 * 1000;
const DEFAULT_PENDING_TTL_MS = 60 * 1000;
const DEFAULT_MAX_PENDING = 100;
const DEFAULT_RAM_COOLDOWN_MS = 15 * 60 * 1000;
const DEFAULT_DISK_COOLDOWN_MS = 30 * 60 * 1000;
const DEFAULT_HEALTH_FAIL_THRESHOLD = 3;

function parseAdminUserIds(rawValue) {
  const out = new Set();
  const items = (Array.isArray(rawValue) || rawValue instanceof Set)
    ? Array.from(rawValue)
    : String(rawValue ?? '').split(',');
  for (const item of items) {
    const clean = String(item ?? '').trim();
    if (/^[1-9]\d*$/.test(clean)) out.add(clean);
  }
  return out;
}

function hasUnsafeMessageMetadata(msg) {
  if (!msg || typeof msg !== 'object') return true;
  if (msg.sender_chat !== undefined && msg.sender_chat !== null) return true;
  if (msg.forward_origin !== undefined && msg.forward_origin !== null) return true;
  if (msg.forward_date !== undefined && msg.forward_date !== null) return true;
  if (msg.forward_from !== undefined && msg.forward_from !== null) return true;
  if (msg.forward_from_chat !== undefined && msg.forward_from_chat !== null) return true;
  if (msg.via_bot !== undefined && msg.via_bot !== null) return true;
  if (msg.is_automatic_forward === true) return true;
  return false;
}

function isAuthorizedSenderInChat(from, chat, adminChatId, adminUserIds) {
  if (!chat || chat.id === undefined || chat.id === null) return false;
  if (!from || typeof from !== 'object' || from.id === undefined || from.id === null) return false;
  if (from.is_bot === true) return false;

  const targetChatId = adminChatId !== undefined && adminChatId !== null ? String(adminChatId).trim() : '';
  const chatId = String(chat.id).trim();
  const fromId = String(from.id).trim();
  if (!targetChatId || !chatId || !fromId) return false;
  if (!/^-?[1-9]\d*$/.test(targetChatId) || !/^[1-9]\d*$/.test(fromId)) return false;
  if (chatId !== targetChatId) return false;

  const allowedUsers = parseAdminUserIds(adminUserIds);
  const isGroupOrNonPrivate = targetChatId.startsWith('-') || chat.type !== 'private';
  if (isGroupOrNonPrivate) {
    if (allowedUsers.size === 0) return false;
    return allowedUsers.has(fromId);
  }

  return fromId === targetChatId || allowedUsers.has(fromId);
}

function isAuthorizedTelegramMessage(msg, adminChatId, adminUserIds) {
  if (!msg || typeof msg !== 'object') return false;
  if (typeof msg.text !== 'string' || !msg.text.trim()) return false;
  if (hasUnsafeMessageMetadata(msg)) return false;
  return isAuthorizedSenderInChat(msg.from, msg.chat, adminChatId, adminUserIds);
}

function isAuthorizedTelegramCallback(cq, adminChatId, adminUserIds) {
  if (!cq || typeof cq !== 'object') return false;
  if (cq.data !== undefined && (typeof cq.data !== 'string' || !cq.data.trim())) return false;
  if (!cq.message || typeof cq.message !== 'object') return false;
  if (hasUnsafeMessageMetadata(cq.message)) return false;
  return isAuthorizedSenderInChat(cq.from, cq.message.chat, adminChatId, adminUserIds);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function redactSecrets(text, botToken = '', apiKey = '') {
  let out = text instanceof Error
    ? (text.stack || text.message || String(text))
    : String(text ?? '');

  out = out.replace(/bot\d+:[A-Za-z0-9_-]+/g, 'bot<REDACTED>');

  const token = String(botToken ?? '').trim();
  if (token) {
    out = out.split(`bot${token}`).join('bot<REDACTED>');
    out = out.split(token).join('<REDACTED>');
  }

  const key = String(apiKey ?? '').trim();
  if (key && key.length >= 3) {
    out = out.split(key).join('<REDACTED>');
  }

  return out;
}

function isSafeUserIdentifier(raw) {
  return typeof raw === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(raw) && raw !== '.' && raw !== '..';
}

function resolveUserExpiresMs(user) {
  const ms = Number(user?.expires_at_ms);
  if (Number.isFinite(ms) && ms > 0) return ms;
  return Date.parse(user?.expiration_date);
}

function getUserStatusInfo(user, currentNow) {
  const expMs = resolveUserExpiresMs(user);
  const bytesUsed = Number(user?.bytes_used) > 0 ? Number(user.bytes_used) : 0;
  const limitBytes = Number(user?.data_limit_bytes) > 0 ? Number(user.data_limit_bytes) : 0;

  if (user?.status === 'revoked') {
    return { label: 'BLOQUEADO', icon: '🔒', expMs, bytesUsed, limitBytes };
  }
  if (user?.status === 'quota_exhausted' || (limitBytes > 0 && bytesUsed >= limitBytes)) {
    return { label: 'CUOTA AGOTADA', icon: '📊', expMs, bytesUsed, limitBytes };
  }
  if (user?.status === 'expired' || !Number.isFinite(expMs) || expMs <= currentNow) {
    return { label: 'VENCIDO', icon: '⌛', expMs, bytesUsed, limitBytes };
  }
  if (user?.status === 'active') {
    return { label: 'ACTIVO', icon: '🟢', expMs, bytesUsed, limitBytes };
  }
  return {
    label: String(user?.status || 'DESCONOCIDO').toUpperCase(),
    icon: '⚪',
    expMs,
    bytesUsed,
    limitBytes
  };
}

function createAbortLinkedSignal(signals) {
  const valid = signals.filter(Boolean);
  if (valid.length === 0) return { signal: undefined, cleanup: () => {} };
  if (valid.length === 1) return { signal: valid[0], cleanup: () => {} };
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any(valid), cleanup: () => {} };
  }

  const controller = new AbortController();
  const listeners = [];
  const onAbort = (src) => {
    if (!controller.signal.aborted) controller.abort(src.reason);
  };
  for (const sig of valid) {
    if (sig.aborted) {
      controller.abort(sig.reason);
      return { signal: controller.signal, cleanup: () => {} };
    }
    const handler = () => onAbort(sig);
    sig.addEventListener('abort', handler, { once: true });
    listeners.push({ sig, handler });
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      for (const { sig, handler } of listeners) {
        sig.removeEventListener('abort', handler);
      }
    }
  };
}

function createTelegramBot(options = {}) {
  const env = options.env || process.env;
  const botToken = String(options.botToken ?? env.TELEGRAM_BOT_TOKEN ?? '').trim();
  const adminId = String(options.adminId ?? env.TELEGRAM_ADMIN_ID ?? '').trim();
  const adminUserIds = parseAdminUserIds(
    options.adminUserIds !== undefined ? options.adminUserIds : env.TELEGRAM_ADMIN_USER_ID
  );
  const apiPort = Number(options.apiPort ?? env.PORT) || 3000;
  const apiKey = String(options.apiKey ?? env.API_KEY ?? env.NODE_API_SECRET ?? '').trim();
  const operatingMode = options.operatingMode
    ? String(options.operatingMode).trim().toUpperCase()
    : security.getOperatingMode(env);

  const tgApiBase = options.tgApiBase || `https://api.telegram.org/bot${botToken}`;
  const localApiBase = options.localApiUrl || options.apiUrl || `http://127.0.0.1:${apiPort}`;
  const dbPath = options.dbPath || env.JOIF_DB || path.resolve(__dirname, 'database.sqlite');
  const smartDnsStatePath = options.smartDnsStatePath || '/run/joif-smartdns-state';
  const diskPath = options.diskPath || '/';

  const fetchImpl = options.fetch || ((...args) => globalThis.fetch(...args));
  const fsImpl = options.fs || fs;
  const execFileImpl = options.execFile || execFile;
  const osImpl = options.os || os;
  const logger = options.logger || options.console || console;
  const nowFn = options.now || (() => Date.now());

  const rateLimitMax = Number(options.rateLimitMax) || DEFAULT_RATE_LIMIT_MAX;
  const rateLimitWindowMs = Number(options.rateLimitWindowMs) || DEFAULT_RATE_LIMIT_WINDOW_MS;
  const cooldownMs = Number(options.cooldownMs) || DEFAULT_COOLDOWN_MS;
  const pendingTtlMs = Number(options.pendingTtlMs) || DEFAULT_PENDING_TTL_MS;
  const maxPendingActions = Number(options.maxPendingActions) || DEFAULT_MAX_PENDING;
  const ramAlertCooldownMs = Number(options.ramAlertCooldownMs) || DEFAULT_RAM_COOLDOWN_MS;
  const diskAlertCooldownMs = Number(options.diskAlertCooldownMs) || DEFAULT_DISK_COOLDOWN_MS;
  const healthFailThreshold = Number(options.healthFailThreshold) || DEFAULT_HEALTH_FAIL_THRESHOLD;
  const alertIntervalMs = Number(options.alertIntervalMs) || 60000;
  const pollTimeoutSec = Number(options.pollTimeoutSec) || 25;

  const commandLimiter = security.createRateLimiter({
    windowMs: rateLimitWindowMs,
    max: rateLimitMax,
    maxEntries: 1000
  });
  const commandCooldowns = new Map();
  const pendingActions = new Map();

  let offset = Number(options.initialOffset) || 0;
  let stopped = false;
  let pollAbortController = null;
  let sleepAbortTimer = null;
  let sleepAbortResolve = null;
  let alertTimer = null;
  let pollPromise = null;

  let lastRamAlert = -Infinity;
  let lastDiskAlert = -Infinity;
  let lastSmartDnsState = null;
  let healthConsecutiveFailures = 0;
  let healthDownAlerted = false;

  function logError(prefix, err) {
    const raw = err instanceof Error
      ? `${err.message || String(err)}${err.cause?.message ? ` (${err.cause.message})` : ''}`
      : String(err ?? '');
    logger.error(prefix, redactSecrets(raw, botToken, apiKey));
  }

  function logAudit(fromId, cmd) {
    const safeId = String(fromId || 'unknown').replace(/[\r\n\s]/g, '');
    const safeCmd = redactSecrets(String(cmd || '').replace(/[\r\n\s]/g, ''), botToken, apiKey);
    logger.log(`[TG-BOT][AUDIT] admin=${safeId} cmd=${safeCmd}`);
  }

  function prunePending(currentNow) {
    for (const [token, entry] of pendingActions.entries()) {
      if (!entry || entry.expiresAt <= currentNow) {
        pendingActions.delete(token);
      }
    }
  }

  function createPendingAction({ adminUserId, chatId, threadId, action, target, label }) {
    const currentNow = nowFn();
    prunePending(currentNow);
    while (pendingActions.size >= maxPendingActions) {
      const oldest = pendingActions.keys().next().value;
      if (oldest === undefined) break;
      pendingActions.delete(oldest);
    }
    const token = crypto.randomBytes(8).toString('hex');
    const entry = {
      adminUserId: String(adminUserId),
      chatId: String(chatId),
      threadId: Number.isInteger(Number(threadId)) && Number(threadId) > 0 ? Number(threadId) : undefined,
      action,
      target,
      label: label || action,
      expiresAt: currentNow + pendingTtlMs
    };
    pendingActions.set(token, entry);
    return { token, entry };
  }

  function checkCommandCooldown(cmd) {
    if (!COOLDOWN_COMMANDS.has(cmd)) return { allowed: true, retryAfterSec: 0 };
    const lastAt = commandCooldowns.get(cmd);
    if (lastAt === undefined) return { allowed: true, retryAfterSec: 0 };
    const elapsed = nowFn() - lastAt;
    if (elapsed >= cooldownMs) return { allowed: true, retryAfterSec: 0 };
    return {
      allowed: false,
      retryAfterSec: Math.max(1, Math.ceil((cooldownMs - elapsed) / 1000))
    };
  }

  function markCommandCooldown(cmd) {
    if (COOLDOWN_COMMANDS.has(cmd)) {
      commandCooldowns.set(cmd, nowFn());
    }
  }

  async function tgCall(method, payload = {}, callOpts = {}) {
    const timeoutMs = method === 'getUpdates' ? (pollTimeoutSec + 10) * 1000 : 10000;
    const timeoutSignal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
    const { signal, cleanup } = createAbortLinkedSignal([callOpts.signal, timeoutSignal]);
    try {
      const res = await fetchImpl(`${tgApiBase}/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        ...(signal ? { signal } : {})
      });
      const data = await res.json().catch(() => ({ ok: false, description: `HTTP ${res.status}` }));
      if (!res.ok || !data?.ok) {
        const result = { ...(data && typeof data === 'object' ? data : {}), ok: false, status: res.status };
        if (method !== 'getUpdates' && method !== 'editMessageText') {
          logError(`[TG-BOT] Error en ${method}:`, result.description || `HTTP ${res.status}`);
        }
        return result;
      }
      return data;
    } catch (e) {
      if (stopped && (callOpts.signal?.aborted || e?.name === 'AbortError')) {
        return { ok: false, aborted: true };
      }
      logError(`[TG-BOT] Error en ${method}:`, e);
      throw e;
    } finally {
      cleanup();
    }
  }

  async function sendMsg(text, opts = {}) {
    try {
      const targetChatId = opts.chatId || adminId;
      const payload = {
        chat_id: targetChatId,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true
      };
      const tid = Number(opts.threadId);
      if (Number.isInteger(tid) && tid > 0) {
        payload.message_thread_id = tid;
      }
      if (opts.replyMarkup) {
        payload.reply_markup = opts.replyMarkup;
      }
      return await tgCall('sendMessage', payload);
    } catch (e) {
      logError('[TG-BOT] Error enviando mensaje:', e);
      return { ok: false };
    }
  }

  async function editOrSendMsg(chatId, messageId, threadId, text, replyMarkup = { inline_keyboard: [] }) {
    if (messageId !== undefined && messageId !== null) {
      try {
        const res = await tgCall('editMessageText', {
          chat_id: chatId,
          message_id: messageId,
          text,
          parse_mode: 'HTML',
          disable_web_page_preview: true,
          ...(replyMarkup ? { reply_markup: replyMarkup } : {})
        });
        if (res && res.ok) return res;
      } catch (_) {}
    }
    return sendMsg(text, { chatId, threadId, replyMarkup });
  }

  async function answerCallbackQuery(callbackQueryId, text = '', showAlert = false) {
    if (!callbackQueryId) return { ok: false };
    try {
      return await tgCall('answerCallbackQuery', {
        callback_query_id: callbackQueryId,
        ...(text ? { text: String(text).slice(0, 200) } : {}),
        ...(showAlert ? { show_alert: true } : {})
      });
    } catch (_) {
      return { ok: false };
    }
  }

  async function sendDocumentBuffer(fileBuffer, filename, caption, opts = {}) {
    const targetChatId = opts.chatId || adminId;
    const timeoutSignal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(30000)
      : undefined;
    const { signal, cleanup } = createAbortLinkedSignal([timeoutSignal]);
    try {
      const form = new FormData();
      form.append('chat_id', String(targetChatId));
      const tid = Number(opts.threadId);
      if (Number.isInteger(tid) && tid > 0) {
        form.append('message_thread_id', String(tid));
      }
      if (caption) {
        form.append('caption', caption);
        form.append('parse_mode', 'HTML');
      }
      form.append('document', new Blob([fileBuffer], { type: 'application/x-sqlite3' }), filename);
      const res = await fetchImpl(`${tgApiBase}/sendDocument`, {
        method: 'POST',
        body: form,
        ...(signal ? { signal } : {})
      });
      const data = await res.json().catch(() => ({ ok: false, description: `HTTP ${res.status}` }));
      if (!res.ok || !data?.ok) {
        logError('[TG-BOT] Error en sendDocument:', data?.description || `HTTP ${res.status}`);
        return { ok: false, status: res.status };
      }
      return data;
    } catch (e) {
      logError('[TG-BOT] Error enviando documento:', e);
      return { ok: false };
    } finally {
      cleanup();
    }
  }

  async function localApi(method, apiPath, body) {
    const opts = {
      method,
      headers: { 'x-api-key': apiKey, 'Content-Type': 'application/json' },
      signal: typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(10000)
        : undefined
    };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const res = await fetchImpl(`${localApiBase}${apiPath}`, opts);
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function execFileAsync(file, args, execOpts) {
    return new Promise((resolve, reject) => {
      execFileImpl(file, args, execOpts, (err, stdout, stderr) => {
        if (err) reject(err);
        else resolve({ stdout, stderr });
      });
    });
  }

  function readDiskUsagePercent() {
    try {
      if (typeof fsImpl.statfsSync !== 'function') return null;
      const stat = fsImpl.statfsSync(diskPath);
      const total = Number(stat?.blocks);
      if (!Number.isFinite(total) || total <= 0) return null;
      const avail = Number.isFinite(Number(stat.bavail)) ? Number(stat.bavail) : Number(stat.bfree);
      if (!Number.isFinite(avail) || avail < 0) return null;
      const used = Math.max(0, total - avail);
      return Number(((used / total) * 100).toFixed(1));
    } catch (_) {
      return null;
    }
  }

  function makeQuickCallbackData(op, username) {
    const direct = `qa:${op}:${username}`;
    if (Buffer.byteLength(direct, 'utf8') <= 64) return direct;
    const { token } = createPendingAction({
      adminUserId: 'any',
      chatId: adminId,
      action: `menu_${op}`,
      target: username,
      label: `${op} ${username}`
    });
    return `qm:${token}`;
  }

  function formatManagedBlockedMsg(label) {
    return (
      `🔒 <b>Nodo en modo MANAGED</b>\n` +
      `La operación <code>${escapeHtml(label)}</code> está deshabilitada localmente.\n` +
      `Gestioná usuarios desde <b>@joif_auspex_ops_bot</b> o <b>panel.joif.net</b>.`
    );
  }

  async function requestTwoStepConfirmation({ adminUserId, chatId, threadId, action, target, label, promptHtml }) {
    const { token } = createPendingAction({
      adminUserId,
      chatId,
      threadId,
      action,
      target,
      label
    });
    return sendMsg(promptHtml, {
      chatId,
      threadId,
      replyMarkup: {
        inline_keyboard: [[
          { text: '✅ Confirmar', callback_data: `act:ok:${token}` },
          { text: '❌ Cancelar', callback_data: `act:no:${token}` }
        ]]
      }
    });
  }

  async function executeMutatingAction(action, target) {
    if (action === 'purge') {
      const { ok, data } = await localApi('POST', '/api/users/purge-demos', { grace_hours: 0 });
      if (!ok) return `❌ Error en purga: ${escapeHtml(data?.error || 'Error')}`;
      return `🧹 ${escapeHtml(data?.message || 'Purga completada.')}`;
    }
    if (action === 'revoke') {
      const { ok, data } = await localApi('POST', `/api/users/${encodeURIComponent(target)}/revoke`);
      if (!ok) return `❌ Error bloqueando <code>${escapeHtml(target)}</code>: ${escapeHtml(data?.error || 'Error')}`;
      return `🔒 Cuenta <code>${escapeHtml(target)}</code> bloqueada y desconectada.`;
    }
    if (action === 'unlock') {
      const { ok, data } = await localApi('POST', `/api/users/${encodeURIComponent(target)}/unlock`);
      if (!ok) return `❌ Error desbloqueando <code>${escapeHtml(target)}</code>: ${escapeHtml(data?.error || 'Error')}`;
      return `🔓 Cuenta <code>${escapeHtml(target)}</code> reactivada.`;
    }
    if (action === 'renew30') {
      const { ok, data } = await localApi('PATCH', `/api/users/${encodeURIComponent(target)}`, { add_days: 30 });
      if (!ok) return `❌ Error renovando <code>${escapeHtml(target)}</code>: ${escapeHtml(data?.error || 'Error')}`;
      return `✅ Cuenta <code>${escapeHtml(target)}</code> renovada <b>+30 días</b>.`;
    }
    if (action === 'reset_traffic') {
      const { ok, data } = await localApi('PATCH', `/api/users/${encodeURIComponent(target)}`, { reset_traffic: true });
      if (!ok) return `❌ Error reiniciando tráfico de <code>${escapeHtml(target)}</code>: ${escapeHtml(data?.error || 'Error')}`;
      return `🔄 Tráfico reiniciado a <b>0.00 MB</b> para <code>${escapeHtml(data?.user?.username || target)}</code>.`;
    }
    return '❌ Acción desconocida.';
  }

  async function handleCommand(text, meta = {}) {
    const trimmed = String(text ?? '').trim();
    if (!trimmed) return;
    const parts = trimmed.split(/\s+/);
    const cmd = (parts[0] || '').toLowerCase().split('@')[0];
    const fromId = String(meta.fromId ?? adminId ?? 'admin').trim();
    const chatId = String(meta.chatId ?? adminId).trim();
    const threadId = meta.threadId;
    const replyOpts = { chatId, threadId };

    const rate = commandLimiter(fromId, nowFn());
    if (!rate.allowed) {
      return sendMsg(`⏳ Demasiados comandos. Espera <b>${rate.retryAfterSec}s</b> antes de intentar de nuevo.`, replyOpts);
    }

    if (operatingMode === 'MANAGED' && MUTATING_COMMANDS.has(cmd)) {
      logAudit(fromId, `${cmd}:blocked_managed`);
      return sendMsg(formatManagedBlockedMsg(cmd), replyOpts);
    }

    if (cmd === '/start' || cmd === '/help') {
      logAudit(fromId, cmd);
      const modeNote = operatingMode === 'MANAGED'
        ? `\n\n🔒 <i>Modo MANAGED: los comandos de gestión de cuentas se administran desde @joif_auspex_ops_bot o panel.joif.net.</i>`
        : '';
      return sendMsg(
        `🤖 <b>JOIF Cloud Bot</b>\n` +
        `Nodo: <code>${escapeHtml(osImpl.hostname())}</code>\n\n` +
        `<b>Comandos disponibles:</b>\n` +
        `• /status — Estado de RAM, CPU, disco, online y servicios\n` +
        `• /online — Conexiones activas en tiempo real\n` +
        `• /usuario &lt;user|hwid&gt; (o /info) — Consulta de cuenta\n` +
        `• /por_vencer [horas] — Cuentas próximas a vencer\n` +
        `• /demo [alias] — Crea cuenta Demo 6h (2 conn)\n` +
        `• /crear &lt;usuario&gt; &lt;dias&gt; [conex=1] [gb=0] — Crea cuenta VIP\n` +
        `• /renovar &lt;usuario&gt; &lt;dias&gt; — Suma días a una cuenta\n` +
        `• /bloquear &lt;usuario&gt; — Bloquea y desconecta (2 pasos)\n` +
        `• /desbloquear &lt;usuario&gt; — Reactiva cuenta\n` +
        `• /reset_trafico &lt;usuario&gt; — Reinicia tráfico consumido\n` +
        `• /purgar — Elimina cuentas Demo vencidas (2 pasos)\n` +
        `• /backup — Respaldo atómico SQLite${modeNote}`,
        replyOpts
      );
    }

    if (cmd === '/status') {
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('GET', '/api/system/status');
      if (!ok) return sendMsg(`❌ Error consultando estado: ${escapeHtml(data?.error || 'API no disponible')}`, replyOpts);
      const s = data.services || {};
      const on = (v) => (v ? '🟢' : '🔴');
      const diskPct = readDiskUsagePercent();
      const diskLine = diskPct !== null ? `• Disco (/): <b>${escapeHtml(diskPct)}%</b>\n` : '';
      return sendMsg(
        `📊 <b>Estado del Nodo: ${escapeHtml(data.hostname)}</b>\n` +
        `• RAM: <b>${escapeHtml(data.ram_percent)}%</b> (${escapeHtml(data.ram_used_mb)}M / ${escapeHtml(data.ram_total_mb)}M)\n` +
        diskLine +
        `• Load: <code>${escapeHtml((data.load_avg || [0]).join(', '))}</code>\n` +
        `• Usuarios: <b>${escapeHtml(data.active_users)}</b> activos / ${escapeHtml(data.total_users)} total\n` +
        `• Online ahora: <b>${escapeHtml(data.online_connections)}</b>\n` +
        `• Tráfico total: <b>${escapeHtml(data.total_gb_used)}</b>\n\n` +
        `${on(s.ssh)} SSH  ${on(s.ws_proxy)} WS  ${on(s.stunnel)} SSL  ${on(s.badvpn_7300)} BadVPN\n` +
        `${on(s.limitador)} Limitador  ${on(s.firewall)} Firewall  ${on(s.bbr)} BBR  ${on(s.smartdns)} SmartDNS`,
        replyOpts
      );
    }

    if (cmd === '/online') {
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('GET', '/api/users');
      if (!ok) return sendMsg(`❌ Error consultando usuarios online: ${escapeHtml(data?.error || 'API no disponible')}`, replyOpts);
      const users = Array.isArray(data) ? data : [];
      const online = users
        .filter((u) => Number(u?.active_connections) > 0)
        .sort((a, b) => Number(b.active_connections) - Number(a.active_connections));
      if (online.length === 0) {
        return sendMsg('📡 <b>Usuarios Online (0)</b>\nNo hay conexiones activas en este momento.', replyOpts);
      }
      const shown = online.slice(0, 30);
      const lines = shown.map((u) => {
        const displayName = u.alias || u.username;
        const active = Number(u.active_connections) || 0;
        const max = Number(u.max_connections) || 1;
        const used = u.gb_used || '0.00 MB';
        return `• <b>${escapeHtml(displayName)}</b> — <code>${escapeHtml(active)}/${escapeHtml(max)}</code> — ${escapeHtml(used)}`;
      });
      const extra = online.length > 30 ? `\n<i>...y ${online.length - 30} más.</i>` : '';
      return sendMsg(`📡 <b>Usuarios Online (${online.length})</b>\n\n${lines.join('\n')}${extra}`, replyOpts);
    }

    if (cmd === '/usuario' || cmd === '/info') {
      const query = parts.slice(1).join(' ').trim();
      if (!query) return sendMsg('Uso: <code>/usuario &lt;user|hwid&gt;</code>', replyOpts);
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('GET', '/api/users');
      if (!ok) return sendMsg(`❌ Error consultando cuenta: ${escapeHtml(data?.error || 'API no disponible')}`, replyOpts);
      const users = Array.isArray(data) ? data : [];
      const q = query.toLowerCase();
      const match =
        users.find((u) => String(u?.username || '').trim().toLowerCase() === q) ||
        users.find((u) => u?.hwid && String(u.hwid).trim().toLowerCase() === q) ||
        users.find((u) => u?.alias && String(u.alias).trim().toLowerCase() === q);
      if (!match) {
        return sendMsg(`🔍 No se encontró ninguna cuenta para <code>${escapeHtml(query)}</code>.`, replyOpts);
      }
      const currentNow = nowFn();
      const info = getUserStatusInfo(match, currentNow);
      const expStr = Number.isFinite(info.expMs) ? new Date(info.expMs).toISOString().slice(0, 10) : 'N/D';
      const daysLeft = Number.isFinite(info.expMs) ? Math.max(0, Math.ceil((info.expMs - currentNow) / 86400000)) : 0;
      const activeConn = Number(match.active_connections) || 0;
      const maxConn = Number(match.max_connections) || 1;
      const trafficUsed = match.gb_used || '0.00 MB';
      const trafficLimit = match.limit_data ? ` / ${escapeHtml(match.limit_data)}` : '';
      const aliasLine = match.alias && match.alias !== match.username
        ? `🏷 Alias: <code>${escapeHtml(match.alias)}</code>\n`
        : '';
      const hwidLine = match.hwid ? `📱 HWID: <code>${escapeHtml(match.hwid)}</code>\n` : '';
      const msgHtml =
        `👤 <b>Cuenta: <code>${escapeHtml(match.username)}</code></b>\n` +
        aliasLine +
        hwidLine +
        `${info.icon} Estado: <b>${escapeHtml(info.label)}</b>\n` +
        `📅 Vence: <code>${escapeHtml(expStr)}</code> (<b>${daysLeft} días</b>)\n` +
        `🔌 Conexiones: <b>${escapeHtml(activeConn)}/${escapeHtml(maxConn)}</b>\n` +
        `📊 Tráfico: <b>${escapeHtml(trafficUsed)}</b>${trafficLimit}`;

      let replyMarkup;
      if (operatingMode !== 'MANAGED' && isSafeUserIdentifier(match.username)) {
        const toggleBtn = match.status === 'revoked'
          ? { text: '🔓 Reactivar', callback_data: makeQuickCallbackData('ulk', match.username) }
          : { text: '🔒 Bloquear', callback_data: makeQuickCallbackData('blk', match.username) };
        replyMarkup = {
          inline_keyboard: [
            [
              { text: '➕ +30d', callback_data: makeQuickCallbackData('r30', match.username) },
              { text: '🔄 Reset tráfico', callback_data: makeQuickCallbackData('rst', match.username) }
            ],
            [toggleBtn]
          ]
        };
      }
      return sendMsg(msgHtml, { ...replyOpts, replyMarkup });
    }

    if (cmd === '/por_vencer') {
      const hours = parts[1] === undefined ? 48 : Number(parts[1]);
      if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
        return sendMsg('Uso: <code>/por_vencer [horas 1..720]</code>', replyOpts);
      }
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('GET', '/api/users');
      if (!ok) return sendMsg(`❌ Error consultando cuentas: ${escapeHtml(data?.error || 'API no disponible')}`, replyOpts);
      const currentNow = nowFn();
      const cutoff = currentNow + hours * 3600 * 1000;
      const users = Array.isArray(data) ? data : [];
      const expiring = users
        .map((u) => ({ u, info: getUserStatusInfo(u, currentNow) }))
        .filter(({ u, info }) => (
          u?.status === 'active' &&
          info.label === 'ACTIVO' &&
          Number.isFinite(info.expMs) &&
          info.expMs > currentNow &&
          info.expMs <= cutoff
        ))
        .sort((a, b) => a.info.expMs - b.info.expMs);

      if (expiring.length === 0) {
        return sendMsg(`⏳ No hay cuentas activas por vencer en las próximas <b>${hours}h</b>.`, replyOpts);
      }
      const shown = expiring.slice(0, 30);
      const lines = shown.map(({ u, info }) => {
        const displayName = u.alias || u.username;
        const hrsLeft = Math.max(1, Math.ceil((info.expMs - currentNow) / 3600000));
        const expDate = new Date(info.expMs).toISOString().slice(0, 16).replace('T', ' ');
        return `• <b>${escapeHtml(displayName)}</b> — <b>${hrsLeft}h</b> (<code>${escapeHtml(expDate)}Z</code>)`;
      });
      const extra = expiring.length > 30 ? `\n<i>...y ${expiring.length - 30} más.</i>` : '';
      return sendMsg(`⏳ <b>Por vencer (&lt;= ${hours}h): ${expiring.length}</b>\n\n${lines.join('\n')}${extra}`, replyOpts);
    }

    if (cmd === '/demo') {
      logAudit(fromId, cmd);
      const rawAlias = (parts[1] || crypto.randomBytes(2).toString('hex')).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 26);
      const username = rawAlias.startsWith('demo-') ? rawAlias : `demo-${rawAlias || crypto.randomBytes(2).toString('hex')}`;
      const password = crypto.randomBytes(6).toString('base64url');
      const exp = new Date(nowFn() + 6 * 3600 * 1000).toISOString();
      const { ok, data } = await localApi('POST', '/api/users', {
        username,
        password,
        expiration_date: exp,
        max_connections: 2,
        data_limit_gb: 0
      });
      if (!ok) return sendMsg(`❌ No se pudo crear demo: ${escapeHtml(data?.error || 'Error')}`, replyOpts);
      return sendMsg(
        `✅ <b>Cuenta Demo Creada (6 Horas)</b>\n\n` +
        `👤 Usuario: <code>${escapeHtml(username)}</code>\n` +
        `🔑 Clave: <tg-spoiler>${escapeHtml(password)}</tg-spoiler>\n` +
        `📱 Conexiones: <b>2</b>\n` +
        `🖥 Servidor: <code>${escapeHtml(osImpl.hostname())}</code>`,
        replyOpts
      );
    }

    if (cmd === '/crear') {
      const rawUser = parts[1];
      const days = Number(parts[2]);
      const conex = parts[3] === undefined ? 1 : Number(parts[3]);
      const rawGb = parts[4] === undefined ? 0 : Number(String(parts[4]).replace(',', '.'));
      if (!rawUser || !Number.isInteger(days) || days < 1 || days > 3650 ||
          !Number.isInteger(conex) || conex < 1 || conex > 100 ||
          !Number.isFinite(rawGb) || rawGb < 0 || rawGb > 100000) {
        return sendMsg('Uso: <code>/crear &lt;usuario&gt; &lt;dias&gt; [conex=1] [gb=0]</code>', replyOpts);
      }
      let username;
      try {
        username = security.linuxName(rawUser);
      } catch (e) {
        return sendMsg(`❌ ${escapeHtml(e.message)}`, replyOpts);
      }
      const cd = checkCommandCooldown(cmd);
      if (!cd.allowed) {
        return sendMsg(`⏳ Espera <b>${cd.retryAfterSec}s</b> antes de ejecutar <code>/crear</code> nuevamente.`, replyOpts);
      }
      markCommandCooldown(cmd);
      logAudit(fromId, cmd);

      const password = crypto.randomBytes(6).toString('base64url').replace(/:/g, '');
      const expMs = nowFn() + days * 86400000;
      const expIso = new Date(expMs).toISOString();
      const { ok, data } = await localApi('POST', '/api/users', {
        username,
        password,
        expiration_date: expIso,
        expires_at_ms: expMs,
        max_connections: conex,
        data_limit_gb: rawGb
      });
      if (!ok) return sendMsg(`❌ No se pudo crear cuenta: ${escapeHtml(data?.error || 'Error')}`, replyOpts);
      const quotaText = rawGb > 0 ? `${escapeHtml(rawGb)} GB` : 'Ilimitado';
      return sendMsg(
        `✅ <b>Cuenta VIP Creada</b>\n\n` +
        `👤 Usuario: <code>${escapeHtml(username)}</code>\n` +
        `🔑 Clave: <tg-spoiler>${escapeHtml(password)}</tg-spoiler>\n` +
        `📅 Vigencia: <b>${days} días</b> (<code>${escapeHtml(expIso.slice(0, 10))}</code>)\n` +
        `📱 Conexiones: <b>${conex}</b>\n` +
        `📦 Cuota: <b>${quotaText}</b>\n` +
        `🖥 Servidor: <code>${escapeHtml(osImpl.hostname())}</code>`,
        replyOpts
      );
    }

    if (cmd === '/renovar') {
      const user = parts[1];
      const days = Number(parts[2]);
      if (!isSafeUserIdentifier(user) || !Number.isInteger(days) || days < 1 || days > 3650) {
        return sendMsg('Uso: <code>/renovar usuario 30</code>', replyOpts);
      }
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('PATCH', `/api/users/${encodeURIComponent(user)}`, { add_days: days });
      if (!ok) return sendMsg(`❌ Error renovando ${escapeHtml(user)}: ${escapeHtml(data?.error || 'Error')}`, replyOpts);
      return sendMsg(`✅ Cuenta <code>${escapeHtml(user)}</code> renovada <b>+${days} días</b>.`, replyOpts);
    }

    if (cmd === '/bloquear') {
      const user = parts[1];
      if (!isSafeUserIdentifier(user)) return sendMsg('Uso: <code>/bloquear usuario</code>', replyOpts);
      logAudit(fromId, `${cmd}:pending`);
      return requestTwoStepConfirmation({
        adminUserId: fromId,
        chatId,
        threadId,
        action: 'revoke',
        target: user,
        label: `Bloquear ${user}`,
        promptHtml: `⚠️ <b>Confirmar bloqueo</b>\n¿Bloquear y desconectar la cuenta <code>${escapeHtml(user)}</code>?\n<i>Expira en 60s.</i>`
      });
    }

    if (cmd === '/desbloquear') {
      const user = parts[1];
      if (!isSafeUserIdentifier(user)) return sendMsg('Uso: <code>/desbloquear usuario</code>', replyOpts);
      logAudit(fromId, cmd);
      const { ok, data } = await localApi('POST', `/api/users/${encodeURIComponent(user)}/unlock`);
      if (!ok) return sendMsg(`❌ Error desbloqueando ${escapeHtml(user)}: ${escapeHtml(data?.error || 'Error')}`, replyOpts);
      return sendMsg(`🔓 Cuenta <code>${escapeHtml(user)}</code> reactivada.`, replyOpts);
    }

    if (cmd === '/reset_trafico') {
      const user = parts[1];
      if (!isSafeUserIdentifier(user)) return sendMsg('Uso: <code>/reset_trafico usuario</code>', replyOpts);
      logAudit(fromId, cmd);
      const resultText = await executeMutatingAction('reset_traffic', user);
      return sendMsg(resultText, replyOpts);
    }

    if (cmd === '/purgar') {
      const cd = checkCommandCooldown(cmd);
      if (!cd.allowed) {
        return sendMsg(`⏳ Espera <b>${cd.retryAfterSec}s</b> antes de ejecutar <code>/purgar</code> nuevamente.`, replyOpts);
      }
      logAudit(fromId, `${cmd}:pending`);
      return requestTwoStepConfirmation({
        adminUserId: fromId,
        chatId,
        threadId,
        action: 'purge',
        target: 'demos',
        label: 'Purgar demos vencidas',
        promptHtml: `⚠️ <b>Confirmar purga</b>\n¿Eliminar todas las cuentas <b>Demo vencidas</b> del nodo?\n<i>Expira en 60s.</i>`
      });
    }

    if (cmd === '/backup') {
      const cd = checkCommandCooldown(cmd);
      if (!cd.allowed) {
        return sendMsg(`⏳ Espera <b>${cd.retryAfterSec}s</b> antes de generar otro <code>/backup</code>.`, replyOpts);
      }
      if (!fsImpl.existsSync(dbPath)) {
        return sendMsg('❌ No se encontró la base de datos SQLite en el nodo.', replyOpts);
      }
      markCommandCooldown(cmd);
      logAudit(fromId, cmd);

      const tmpDir = fsImpl.mkdtempSync(path.join(osImpl.tmpdir(), 'joif-tg-backup-'));
      try {
        try { fsImpl.chmodSync(tmpDir, 0o700); } catch (_) {}
        const stamp = new Date(nowFn()).toISOString().replace(/[-:T]/g, '').slice(0, 15);
        const filename = `joif-backup-${stamp}.sqlite`;
        const backupFile = path.join(tmpDir, filename);
        const sqlDest = backupFile.replace(/'/g, "''");

        await execFileAsync('sqlite3', [dbPath, `.backup '${sqlDest}'`], {
          shell: false,
          timeout: 15000
        });
        try { fsImpl.chmodSync(backupFile, 0o600); } catch (_) {}

        const fileBuf = fsImpl.readFileSync(backupFile);
        const sent = await sendDocumentBuffer(
          fileBuf,
          filename,
          `💾 <b>Backup SQLite WAL-safe</b>\nNodo: <code>${escapeHtml(osImpl.hostname())}</code>`,
          replyOpts
        );
        if (!sent || !sent.ok) {
          return sendMsg('❌ Error enviando el backup por Telegram.', replyOpts);
        }
        return sent;
      } catch (e) {
        logError('[TG-BOT] Error en /backup:', e);
        return sendMsg('❌ No se pudo generar el respaldo SQLite.', replyOpts);
      } finally {
        try { fsImpl.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
      }
    }
  }

  async function handleCallbackQuery(cq) {
    if (!isAuthorizedTelegramCallback(cq, adminId, adminUserIds)) {
      return { handled: false, authorized: false };
    }
    if (typeof cq.data !== 'string' || !cq.data.trim()) {
      await answerCallbackQuery(cq.id, 'Acción inválida.', true);
      return { handled: false, status: 'invalid_data' };
    }

    const fromId = String(cq.from.id).trim();
    const chatId = String(cq.message.chat.id).trim();
    const messageId = cq.message.message_id;
    const threadId = cq.message.message_thread_id;
    const dataStr = cq.data.trim();

    if (operatingMode === 'MANAGED') {
      logAudit(fromId, 'cb:blocked_managed');
      await answerCallbackQuery(cq.id, '🔒 Nodo en modo MANAGED: acción deshabilitada.', true);
      await sendMsg(formatManagedBlockedMsg('callback'), { chatId, threadId });
      return { handled: true, status: 'blocked_managed' };
    }

    const qaMatch = dataStr.match(/^qa:(r30|rst|blk|ulk):([A-Za-z0-9_.-]{1,128})$/);
    if (qaMatch) {
      const [, op, username] = qaMatch;
      const opMeta = {
        r30: { action: 'renew30', label: `+30d a ${username}`, q: `¿Renovar <b>+30 días</b> la cuenta <code>${escapeHtml(username)}</code>?` },
        rst: { action: 'reset_traffic', label: `Reset tráfico ${username}`, q: `¿Reiniciar el <b>tráfico consumido</b> de <code>${escapeHtml(username)}</code>?` },
        blk: { action: 'revoke', label: `Bloquear ${username}`, q: `¿<b>Bloquear y desconectar</b> la cuenta <code>${escapeHtml(username)}</code>?` },
        ulk: { action: 'unlock', label: `Reactivar ${username}`, q: `¿<b>Reactivar</b> la cuenta <code>${escapeHtml(username)}</code>?` }
      }[op];
      await answerCallbackQuery(cq.id, 'Confirma la acción');
      await requestTwoStepConfirmation({
        adminUserId: fromId,
        chatId,
        threadId,
        action: opMeta.action,
        target: username,
        label: opMeta.label,
        promptHtml: `⚠️ <b>Confirmar acción</b>\n${opMeta.q}\n<i>Expira en 60s.</i>`
      });
      return { handled: true, status: 'prompted' };
    }

    const qmMatch = dataStr.match(/^qm:([0-9a-f]{16})$/);
    if (qmMatch) {
      const qmToken = qmMatch[1];
      const menuEntry = pendingActions.get(qmToken);
      if (!menuEntry || menuEntry.expiresAt <= nowFn()) {
        pendingActions.delete(qmToken);
        await answerCallbackQuery(cq.id, '⌛ Botón expirado. Ejecuta /usuario nuevamente.', true);
        return { handled: true, status: 'expired' };
      }
      pendingActions.delete(qmToken);
      const op = menuEntry.action.replace(/^menu_/, '');
      const opMap = {
        r30: { action: 'renew30', text: `¿Renovar <b>+30 días</b> la cuenta <code>${escapeHtml(menuEntry.target)}</code>?` },
        rst: { action: 'reset_traffic', text: `¿Reiniciar el <b>tráfico</b> de <code>${escapeHtml(menuEntry.target)}</code>?` },
        blk: { action: 'revoke', text: `¿<b>Bloquear</b> la cuenta <code>${escapeHtml(menuEntry.target)}</code>?` },
        ulk: { action: 'unlock', text: `¿<b>Reactivar</b> la cuenta <code>${escapeHtml(menuEntry.target)}</code>?` }
      };
      const chosen = opMap[op];
      if (!chosen) {
        await answerCallbackQuery(cq.id, 'Acción desconocida.', true);
        return { handled: true, status: 'invalid' };
      }
      await answerCallbackQuery(cq.id, 'Confirma la acción');
      await requestTwoStepConfirmation({
        adminUserId: fromId,
        chatId,
        threadId,
        action: chosen.action,
        target: menuEntry.target,
        label: menuEntry.label,
        promptHtml: `⚠️ <b>Confirmar acción</b>\n${chosen.text}\n<i>Expira en 60s.</i>`
      });
      return { handled: true, status: 'prompted' };
    }

    const actMatch = dataStr.match(/^act:(ok|no):([0-9a-f]{16})$/);
    if (!actMatch) {
      await answerCallbackQuery(cq.id, 'Acción no reconocida.', true);
      return { handled: true, status: 'unknown' };
    }

    const [, decision, token] = actMatch;
    const currentNow = nowFn();
    const pending = pendingActions.get(token);

    if (!pending) {
      await answerCallbackQuery(cq.id, '⌛ Solicitud expirada o ya utilizada.', true);
      return { handled: true, status: 'missing' };
    }

    if (pending.expiresAt <= currentNow) {
      pendingActions.delete(token);
      await answerCallbackQuery(cq.id, '⌛ Confirmación expirada (TTL 60s).', true);
      await editOrSendMsg(chatId, messageId, threadId, '⌛ Confirmación expirada. Ejecuta el comando nuevamente.');
      return { handled: true, status: 'expired' };
    }

    if (pending.adminUserId !== fromId || pending.chatId !== chatId) {
      await answerCallbackQuery(cq.id, '⛔ Solo el administrador que inició esta acción puede confirmarla.', true);
      return { handled: true, status: 'forbidden_user' };
    }

    // Consumo atómico de un solo uso antes de ejecutar
    pendingActions.delete(token);

    if (decision === 'no') {
      logAudit(fromId, `cb:cancel:${pending.action}`);
      await answerCallbackQuery(cq.id, 'Operación cancelada.');
      await editOrSendMsg(chatId, messageId, threadId, `❌ Operación cancelada (${escapeHtml(pending.label)}).`);
      return { handled: true, status: 'cancelled' };
    }

    if (pending.action === 'purge') {
      const cd = checkCommandCooldown('/purgar');
      if (!cd.allowed) {
        await answerCallbackQuery(cq.id, `⏳ Espera ${cd.retryAfterSec}s antes de purgar nuevamente.`, true);
        await editOrSendMsg(chatId, messageId, threadId, `⏳ Espera <b>${cd.retryAfterSec}s</b> antes de ejecutar <code>/purgar</code> nuevamente.`);
        return { handled: true, status: 'cooldown' };
      }
      markCommandCooldown('/purgar');
    }

    logAudit(fromId, `cb:${pending.action}`);
    await answerCallbackQuery(cq.id, '⏳ Procesando...');
    const resultText = await executeMutatingAction(pending.action, pending.target);
    await editOrSendMsg(chatId, messageId, threadId, resultText);
    return { handled: true, status: 'executed' };
  }

  async function checkAlerts() {
    const currentNow = nowFn();

    // 1. Caída / recuperación de joif.service (GET /health)
    let healthOk = false;
    try {
      const healthRes = await localApi('GET', '/health');
      healthOk = Boolean(healthRes?.ok) && (!healthRes.data || healthRes.data.status === undefined || healthRes.data.status === 'ok' || healthRes.data.ok === true);
    } catch (_) {
      healthOk = false;
    }

    if (healthOk) {
      if (healthDownAlerted) {
        healthDownAlerted = false;
        healthConsecutiveFailures = 0;
        await sendMsg(
          `✅ <b>API Local Recuperada (joif.service) en ${escapeHtml(osImpl.hostname())}</b>\n` +
          `<code>GET /health</code> volvió a responder correctamente.`
        );
      } else {
        healthConsecutiveFailures = 0;
      }
    } else {
      healthConsecutiveFailures += 1;
      if (healthConsecutiveFailures >= healthFailThreshold && !healthDownAlerted) {
        healthDownAlerted = true;
        await sendMsg(
          `🚨 <b>Caída de API Local (joif.service) en ${escapeHtml(osImpl.hostname())}</b>\n` +
          `<code>GET /health</code> falló ${healthConsecutiveFailures} ciclos consecutivos.`
        );
      }
    }

    // 2. Alerta RAM >= 90%
    try {
      const { ok, data } = await localApi('GET', '/api/system/status');
      if (ok && Number(data?.ram_percent) >= 90 && (currentNow - lastRamAlert) >= ramAlertCooldownMs) {
        lastRamAlert = currentNow;
        await sendMsg(
          `⚠️ <b>Alerta RAM Alta en ${escapeHtml(data.hostname || osImpl.hostname())}</b>\n` +
          `Uso actual: <b>${escapeHtml(data.ram_percent)}%</b> (${escapeHtml(data.ram_used_mb)}M / ${escapeHtml(data.ram_total_mb)}M)`
        );
      }
    } catch (e) {
      logError('[TG-BOT] Error en checkAlerts(status):', e);
    }

    // 3. Alerta disco '/' >= 90% (cooldown 30m)
    try {
      const diskPercent = readDiskUsagePercent();
      if (diskPercent !== null && diskPercent >= 90 && (currentNow - lastDiskAlert) >= diskAlertCooldownMs) {
        lastDiskAlert = currentNow;
        await sendMsg(
          `💾 <b>Alerta Disco Alto (<code>${escapeHtml(diskPath)}</code>) en ${escapeHtml(osImpl.hostname())}</b>\n` +
          `Uso actual: <b>${escapeHtml(diskPercent)}%</b>`
        );
      }
    } catch (e) {
      logError('[TG-BOT] Error en checkAlerts(disk):', e);
    }

    // 4. Transiciones SmartDNS Failover
    try {
      if (fsImpl.existsSync(smartDnsStatePath)) {
        const cur = fsImpl.readFileSync(smartDnsStatePath, 'utf8').trim();
        if (lastSmartDnsState && cur !== lastSmartDnsState) {
          if (cur === 'FAILOVER') {
            await sendMsg(`🚨 <b>Smart DNS en FAILOVER (${escapeHtml(osImpl.hostname())})</b>\nArgentina no respondió; DNAT suspendido temporalmente para mantener internet local.`);
          } else if (cur === 'ACTIVE' && lastSmartDnsState === 'FAILOVER') {
            await sendMsg(`✅ <b>Smart DNS Recuperado (${escapeHtml(osImpl.hostname())})</b>\nArgentina volvió a responder; DNAT reactivado automáticamente.`);
          }
        }
        lastSmartDnsState = cur;
      }
    } catch (e) {
      logError('[TG-BOT] Error en checkAlerts(smartdns):', e);
    }
  }

  function interruptibleSleep(ms) {
    if (stopped) return Promise.resolve();
    return new Promise((resolve) => {
      sleepAbortResolve = resolve;
      sleepAbortTimer = setTimeout(() => {
        sleepAbortTimer = null;
        sleepAbortResolve = null;
        resolve();
      }, ms);
    });
  }

  async function runPollLoop() {
    while (!stopped) {
      pollAbortController = new AbortController();
      try {
        const data = await tgCall(
          'getUpdates',
          { offset, timeout: pollTimeoutSec, allowed_updates: ['message', 'callback_query'] },
          { signal: pollAbortController.signal }
        );
        if (stopped) break;
        if (data && data.ok && Array.isArray(data.result)) {
          for (const upd of data.result) {
            if (stopped) break;
            offset = upd.update_id + 1;
            if (upd.message) {
              if (!isAuthorizedTelegramMessage(upd.message, adminId, adminUserIds)) continue;
              await handleCommand(upd.message.text, {
                fromId: upd.message.from.id,
                chatId: upd.message.chat.id,
                threadId: upd.message.message_thread_id,
                messageId: upd.message.message_id
              });
            } else if (upd.callback_query) {
              if (!isAuthorizedTelegramCallback(upd.callback_query, adminId, adminUserIds)) continue;
              await handleCallbackQuery(upd.callback_query);
            }
          }
        } else if (!data?.aborted) {
          const delayMs = Math.max(3000, (Number(data?.parameters?.retry_after) || 5) * 1000);
          await interruptibleSleep(delayMs);
        }
      } catch (e) {
        if (stopped || pollAbortController?.signal?.aborted) break;
        logError('[TG-BOT] Error:', e);
        await interruptibleSleep(5000);
      } finally {
        pollAbortController = null;
      }
    }
  }

  function pollLoop() {
    if (!pollPromise) {
      pollPromise = runPollLoop().finally(() => {
        pollPromise = null;
      });
    }
    return pollPromise;
  }

  function start() {
    stopped = false;
    if (!alertTimer) {
      alertTimer = setInterval(() => {
        checkAlerts().catch((e) => logError('[TG-BOT] Error en timer alertas:', e));
      }, alertIntervalMs);
      if (typeof alertTimer.unref === 'function') alertTimer.unref();
    }
    return pollLoop();
  }

  async function stop() {
    stopped = true;
    if (alertTimer) {
      clearInterval(alertTimer);
      alertTimer = null;
    }
    if (pollAbortController) {
      pollAbortController.abort(new Error('Bot stopped'));
    }
    if (sleepAbortTimer) {
      clearTimeout(sleepAbortTimer);
      sleepAbortTimer = null;
    }
    if (sleepAbortResolve) {
      const res = sleepAbortResolve;
      sleepAbortResolve = null;
      res();
    }
    if (pollPromise) {
      await pollPromise;
    }
  }

  return {
    tgCall,
    sendMsg,
    localApi,
    handleCommand,
    handleCallbackQuery,
    checkAlerts,
    pollLoop,
    start,
    stop,
    getPendingCount: () => pendingActions.size
  };
}

let defaultBot = null;
function getDefaultBot() {
  if (!defaultBot) {
    defaultBot = createTelegramBot();
  }
  return defaultBot;
}

function handleCommand(text, meta) {
  return getDefaultBot().handleCommand(text, meta);
}

function handleCallbackQuery(cq) {
  return getDefaultBot().handleCallbackQuery(cq);
}

function pollLoop() {
  return getDefaultBot().pollLoop();
}

function checkAlerts() {
  return getDefaultBot().checkAlerts();
}

if (require.main === module) {
  const botToken = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const adminId = (process.env.TELEGRAM_ADMIN_ID || '').trim();
  const adminUserIds = parseAdminUserIds(process.env.TELEGRAM_ADMIN_USER_ID);
  const operatingMode = security.getOperatingMode(process.env);

  if (!botToken || !adminId) {
    console.error('[TG-BOT] Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_ADMIN_ID en .env. Bot detenido.');
    process.exit(1);
  }
  if (adminId.startsWith('-') && adminUserIds.size === 0) {
    console.error('[TG-BOT] TELEGRAM_ADMIN_ID es un grupo/canal y falta TELEGRAM_ADMIN_USER_ID; los comandos entrantes serán rechazados.');
  }

  const bot = createTelegramBot({
    botToken,
    adminId,
    adminUserIds,
    operatingMode
  });
  defaultBot = bot;

  let shuttingDown = false;
  const shutdown = (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[TG-BOT] Señal ${sig} recibida, deteniendo pollLoop...`);
    bot.stop().then(() => process.exit(0), () => process.exit(0));
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));

  console.log(`[TG-BOT] Iniciado (${operatingMode}) para admin ${adminId}`);
  bot.sendMsg(`🤖 <b>JOIF Cloud Bot conectado</b> en <code>${escapeHtml(os.hostname())}</code>. Envía /help para ver comandos.`);
  bot.start();
}

module.exports = {
  parseAdminUserIds,
  isAuthorizedTelegramMessage,
  isAuthorizedTelegramCallback,
  redactSecrets,
  escapeHtml,
  handleCommand,
  handleCallbackQuery,
  pollLoop,
  checkAlerts,
  createTelegramBot
};
