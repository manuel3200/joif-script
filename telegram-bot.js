'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');
const os = require('node:os');
try { require('dotenv').config(); } catch (_) {}
const security = require('./backend-security');

const BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
const ADMIN_ID = (process.env.TELEGRAM_ADMIN_ID || '').trim();
const API_PORT = Number(process.env.PORT) || 3000;
const API_KEY = (process.env.API_KEY || process.env.NODE_API_SECRET || '').trim();
const OPERATING_MODE = security.getOperatingMode(process.env);
const MANAGED_BLOCKED_COMMANDS = new Set(['/demo', '/renovar', '/bloquear', '/desbloquear', '/purgar']);

const TG_API = `https://api.telegram.org/bot${BOT_TOKEN}`;
const LOCAL_API = `http://127.0.0.1:${API_PORT}`;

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

const ADMIN_USER_IDS = parseAdminUserIds(process.env.TELEGRAM_ADMIN_USER_ID);

function isAuthorizedTelegramMessage(msg, adminChatId, adminUserIds) {
  if (!msg || typeof msg !== 'object') return false;
  if (typeof msg.text !== 'string' || !msg.text.trim()) return false;
  if (!msg.chat || msg.chat.id === undefined || msg.chat.id === null) return false;
  if (!msg.from || msg.from.id === undefined || msg.from.id === null) return false;
  if (msg.from.is_bot === true) return false;

  const targetChatId = adminChatId !== undefined && adminChatId !== null ? String(adminChatId).trim() : '';
  const chatId = String(msg.chat.id).trim();
  const fromId = String(msg.from.id).trim();
  if (!targetChatId || !chatId || !fromId) return false;
  if (!/^-?[1-9]\d*$/.test(targetChatId) || !/^[1-9]\d*$/.test(fromId)) return false;
  if (chatId !== targetChatId) return false;

  const allowedUsers = parseAdminUserIds(adminUserIds);
  const isGroupOrNonPrivate = targetChatId.startsWith('-') || msg.chat.type !== 'private';
  if (isGroupOrNonPrivate) {
    if (allowedUsers.size === 0) return false;
    return allowedUsers.has(fromId);
  }

  return fromId === targetChatId || allowedUsers.has(fromId);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function tgCall(method, payload = {}) {
  const timeoutMs = method === 'getUpdates' ? 35000 : 10000;
  const res = await fetch(`${TG_API}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs)
  });
  const data = await res.json().catch(() => ({ ok: false, description: `HTTP ${res.status}` }));
  if (!res.ok || !data?.ok) {
    return { ...(data && typeof data === 'object' ? data : {}), ok: false, status: res.status };
  }
  return data;
}

async function sendMsg(text) {
  try {
    await tgCall('sendMessage', {
      chat_id: ADMIN_ID,
      text,
      parse_mode: 'HTML',
      disable_web_page_preview: true
    });
  } catch (e) {
    console.error('[TG-BOT] Error enviando mensaje:', e.message);
  }
}

async function localApi(method, path, body) {
  const opts = {
    method,
    headers: { 'x-api-key': API_KEY, 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(10000)
  };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const res = await fetch(`${LOCAL_API}${path}`, opts);
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

async function handleCommand(text) {
  const parts = text.trim().split(/\s+/);
  const cmd = (parts[0] || '').toLowerCase().split('@')[0];

  if (OPERATING_MODE === 'MANAGED' && MANAGED_BLOCKED_COMMANDS.has(cmd)) {
    return sendMsg(
      `🔒 <b>Nodo en modo MANAGED</b>\n` +
      `El comando <code>${escapeHtml(cmd)}</code> está deshabilitado localmente.\n` +
      `Gestioná usuarios desde <b>@joif_auspex_ops_bot</b> o <b>panel.joif.net</b>.`
    );
  }

  if (cmd === '/start' || cmd === '/help') {
    const modeNote = OPERATING_MODE === 'MANAGED'
      ? `\n\n🔒 <i>Modo MANAGED: los comandos de gestión de cuentas se administran desde @joif_auspex_ops_bot o panel.joif.net.</i>`
      : '';
    return sendMsg(
      `🤖 <b>JOIF Cloud Bot [Modo Alfa]</b>\n` +
      `Nodo: <code>${escapeHtml(os.hostname())}</code>\n\n` +
      `<b>Comandos disponibles:</b>\n` +
      `• /status — Estado de RAM, CPU, online y servicios\n` +
      `• /demo [alias] — Crea cuenta Demo 6h (2 conn)\n` +
      `• /renovar &lt;usuario&gt; &lt;dias&gt; — Suma días a una cuenta\n` +
      `• /bloquear &lt;usuario&gt; — Bloquea y desconecta\n` +
      `• /desbloquear &lt;usuario&gt; — Reactiva cuenta\n` +
      `• /purgar — Elimina cuentas Demo vencidas${modeNote}`
    );
  }

  if (cmd === '/status') {
    const { ok, data } = await localApi('GET', '/api/system/status');
    if (!ok) return sendMsg(`❌ Error consultando estado: ${escapeHtml(data.error || 'API no disponible')}`);
    const s = data.services || {};
    const on = (v) => (v ? '🟢' : '🔴');
    return sendMsg(
      `📊 <b>Estado del Nodo: ${escapeHtml(data.hostname)}</b>\n` +
      `• RAM: <b>${escapeHtml(data.ram_percent)}%</b> (${escapeHtml(data.ram_used_mb)}M / ${escapeHtml(data.ram_total_mb)}M)\n` +
      `• Load: <code>${escapeHtml((data.load_avg || [0]).join(', '))}</code>\n` +
      `• Usuarios: <b>${escapeHtml(data.active_users)}</b> activos / ${escapeHtml(data.total_users)} total\n` +
      `• Online ahora: <b>${escapeHtml(data.online_connections)}</b>\n` +
      `• Tráfico total: <b>${escapeHtml(data.total_gb_used)}</b>\n\n` +
      `${on(s.ssh)} SSH  ${on(s.ws_proxy)} WS  ${on(s.stunnel)} SSL  ${on(s.badvpn_7300)} BadVPN\n` +
      `${on(s.limitador)} Limitador  ${on(s.firewall)} Firewall  ${on(s.bbr)} BBR  ${on(s.smartdns)} SmartDNS`
    );
  }

  if (cmd === '/demo') {
    const rawAlias = (parts[1] || crypto.randomBytes(2).toString('hex')).replace(/[^A-Za-z0-9_-]/g, '');
    const username = rawAlias.startsWith('demo-') ? rawAlias : `demo-${rawAlias}`;
    const password = crypto.randomBytes(4).toString('hex');
    const exp = new Date(Date.now() + 6 * 3600 * 1000).toISOString();
    const { ok, data } = await localApi('POST', '/api/users', {
      username,
      password,
      expiration_date: exp,
      max_connections: 2,
      data_limit_gb: 0
    });
    if (!ok) return sendMsg(`❌ No se pudo crear demo: ${escapeHtml(data.error || 'Error')}`);
    return sendMsg(
      `✅ <b>Cuenta Demo Creada (6 Horas)</b>\n\n` +
      `👤 Usuario: <code>${escapeHtml(username)}</code>\n` +
      `🔑 Clave: <code>${escapeHtml(password)}</code>\n` +
      `📱 Conexiones: <b>2</b>\n` +
      `🖥 Servidor: <code>${escapeHtml(os.hostname())}</code>`
    );
  }

  if (cmd === '/renovar') {
    const user = parts[1];
    const days = Number(parts[2]);
    if (!user || !Number.isInteger(days) || days < 1) {
      return sendMsg('Uso: <code>/renovar usuario 30</code>');
    }
    const { ok, data } = await localApi('PATCH', `/api/users/${encodeURIComponent(user)}`, { add_days: days });
    if (!ok) return sendMsg(`❌ Error renovando ${escapeHtml(user)}: ${escapeHtml(data.error || 'Error')}`);
    return sendMsg(`✅ Cuenta <code>${escapeHtml(user)}</code> renovada <b>+${days} días</b>.`);
  }

  if (cmd === '/bloquear') {
    const user = parts[1];
    if (!user) return sendMsg('Uso: <code>/bloquear usuario</code>');
    const { ok, data } = await localApi('POST', `/api/users/${encodeURIComponent(user)}/revoke`);
    if (!ok) return sendMsg(`❌ Error bloqueando ${escapeHtml(user)}: ${escapeHtml(data.error || 'Error')}`);
    return sendMsg(`🔒 Cuenta <code>${escapeHtml(user)}</code> bloqueada y desconectada.`);
  }

  if (cmd === '/desbloquear') {
    const user = parts[1];
    if (!user) return sendMsg('Uso: <code>/desbloquear usuario</code>');
    const { ok, data } = await localApi('POST', `/api/users/${encodeURIComponent(user)}/unlock`);
    if (!ok) return sendMsg(`❌ Error desbloqueando ${escapeHtml(user)}: ${escapeHtml(data.error || 'Error')}`);
    return sendMsg(`🔓 Cuenta <code>${escapeHtml(user)}</code> reactivada.`);
  }

  if (cmd === '/purgar') {
    const { ok, data } = await localApi('POST', '/api/users/purge-demos', { grace_hours: 0 });
    if (!ok) return sendMsg(`❌ Error en purga: ${escapeHtml(data.error || 'Error')}`);
    return sendMsg(`🧹 ${escapeHtml(data.message || 'Purga completada.')}`);
  }
}

// Monitor de alertas automáticas (RAM >= 90% y transiciones de SmartDNS Failover)
let lastRamAlert = 0;
let lastSmartDnsState = null;

async function checkAlerts() {
  try {
    const { ok, data } = await localApi('GET', '/api/system/status');
    if (ok && Number(data.ram_percent) >= 90 && Date.now() - lastRamAlert > 15 * 60 * 1000) {
      lastRamAlert = Date.now();
      await sendMsg(`⚠️ <b>Alerta RAM Alta en ${escapeHtml(data.hostname)}</b>\nUso actual: <b>${escapeHtml(data.ram_percent)}%</b> (${escapeHtml(data.ram_used_mb)}M / ${escapeHtml(data.ram_total_mb)}M)`);
    }
  } catch (_) {}

  try {
    if (fs.existsSync('/run/joif-smartdns-state')) {
      const cur = fs.readFileSync('/run/joif-smartdns-state', 'utf8').trim();
      if (lastSmartDnsState && cur !== lastSmartDnsState) {
        if (cur === 'FAILOVER') {
          await sendMsg(`🚨 <b>Smart DNS en FAILOVER (${escapeHtml(os.hostname())})</b>\nArgentina no respondió; DNAT suspendido temporalmente para mantener internet local.`);
        } else if (cur === 'ACTIVE' && lastSmartDnsState === 'FAILOVER') {
          await sendMsg(`✅ <b>Smart DNS Recuperado (${escapeHtml(os.hostname())})</b>\nArgentina volvió a responder; DNAT reactivado automáticamente.`);
        }
      }
      lastSmartDnsState = cur;
    }
  } catch (_) {}
}

let offset = 0;
async function pollLoop() {
  while (true) {
    try {
      const data = await tgCall('getUpdates', { offset, timeout: 25, allowed_updates: ['message'] });
      if (data && data.ok && Array.isArray(data.result)) {
        for (const upd of data.result) {
          offset = upd.update_id + 1;
          const msg = upd.message;
          if (!isAuthorizedTelegramMessage(msg, ADMIN_ID, ADMIN_USER_IDS)) continue;
          await handleCommand(msg.text);
        }
      } else {
        const delayMs = Math.max(3000, (Number(data?.parameters?.retry_after) || 5) * 1000);
        await new Promise((r) => setTimeout(r, delayMs));
      }
    } catch (e) {
      console.error('[TG-BOT] Error:', e && e.message ? e.message : e);
      await new Promise((r) => setTimeout(r, 5000));
    }
  }
}

if (require.main === module) {
  if (!BOT_TOKEN || !ADMIN_ID) {
    console.error('[TG-BOT] Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_ADMIN_ID en .env. Bot detenido.');
    process.exit(1);
  }
  if (ADMIN_ID.startsWith('-') && ADMIN_USER_IDS.size === 0) {
    console.error('[TG-BOT] TELEGRAM_ADMIN_ID es un grupo/canal y falta TELEGRAM_ADMIN_USER_ID; los comandos entrantes serán rechazados.');
  }
  console.log(`[TG-BOT] Iniciado en modo Alfa (${OPERATING_MODE}) para admin ${ADMIN_ID}`);
  sendMsg(`🤖 <b>JOIF Cloud Bot [Alfa] conectado</b> en <code>${escapeHtml(os.hostname())}</code>. Envía /help para ver comandos.`);
  setInterval(checkAlerts, 60000).unref();
  pollLoop();
}

module.exports = {
  parseAdminUserIds,
  isAuthorizedTelegramMessage,
  escapeHtml,
  handleCommand,
  pollLoop,
  checkAlerts
};
