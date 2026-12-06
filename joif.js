'use strict';
const crypto = require('node:crypto');
const DEFAULT_KEY = Buffer.from('JoifVPNAppEncrypKey2026!#*123456', 'utf8');
function resolveConfigKey(env = process.env) {
  const raw = env ? env.JOIF_CONFIG_KEY : undefined;
  if (raw === undefined || raw === null) {
    return DEFAULT_KEY;
  }
  if (typeof raw !== 'string') {
    throw Error('JOIF_CONFIG_KEY inválida: debe ser una cadena de 32 bytes UTF-8 o 64 caracteres hex.');
  }
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const utf8Key = Buffer.from(raw, 'utf8');
  if (utf8Key.length === 32) {
    return utf8Key;
  }
  throw Error('JOIF_CONFIG_KEY inválida: debe tener exactamente 32 bytes UTF-8 o 64 caracteres hexadecimales.');
}
function encrypt(config, env = process.env) {
  const key = resolveConfigKey(env);
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(config), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return 'JOIF_VPN_V1:' + iv.toString('base64') + ':' + data.toString('base64');
}
function decrypt(data, env = process.env) {
  if (typeof data !== 'string') throw Error('Cifrado inválido.');
  const parts = data.split(':');
  if (parts.length !== 3 || parts[0] !== 'JOIF_VPN_V1') throw Error('Cifrado inválido.');
  const iv = Buffer.from(parts[1], 'base64'), bytes = Buffer.from(parts[2], 'base64');
  if (iv.length !== 12 || bytes.length < 17) throw Error('Cifrado inválido.');
  const key = resolveConfigKey(env);
  const cipher = crypto.createDecipheriv('aes-256-gcm', key, iv); cipher.setAuthTag(bytes.subarray(-16));
  return JSON.parse(Buffer.concat([cipher.update(bytes.subarray(0,-16)), cipher.final()]).toString('utf8'));
}
module.exports = { encrypt, decrypt, resolveConfigKey };
