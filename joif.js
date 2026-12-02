'use strict';
const crypto = require('node:crypto');
const KEY = Buffer.from("JoifVPNAppEncrypKey2026!#*123456");
function encrypt(config) {
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(config), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return 'JOIF_VPN_V1:' + iv.toString('base64') + ':' + data.toString('base64');
}
function decrypt(data) {
  if (typeof data !== 'string') throw Error('Cifrado inválido.');
  const parts = data.split(':');
  if (parts.length !== 3 || parts[0] !== 'JOIF_VPN_V1') throw Error('Cifrado inválido.');
  const iv = Buffer.from(parts[1], 'base64'), bytes = Buffer.from(parts[2], 'base64');
  if (iv.length !== 12 || bytes.length < 17) throw Error('Cifrado inválido.');
  const cipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv); cipher.setAuthTag(bytes.subarray(-16));
  return JSON.parse(Buffer.concat([cipher.update(bytes.subarray(0,-16)), cipher.final()]).toString('utf8'));
}
module.exports = { encrypt, decrypt };
