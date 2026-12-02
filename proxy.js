'use strict';

const net = require('node:net');
const path = require('node:path');
try { require('dotenv').config(); } catch {}
const security = require('./backend-security');

const PROXY_PORT = Number(process.env.PROXY_PORT) || 80;
const SSH_PORT = Number(process.env.SSH_PORT) || 22;
const ALLOWED_TARGET_PORTS = new Set([22, 143, 7300, SSH_PORT]);

function parsePorts(input, fallback = [80]) {
  if (Array.isArray(input)) {
    const clean = [...new Set(input.map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536))];
    return clean.length > 0 ? clean : fallback;
  }
  if (typeof input === 'number' && Number.isInteger(input) && input > 0 && input < 65536) {
    return [input];
  }
  if (typeof input === 'string' && input.trim()) {
    const clean = [...new Set(
      input.split(/[\s,]+/).map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536)
    )];
    return clean.length > 0 ? clean : fallback;
  }
  return fallback;
}

const RESPONSE_101 = Buffer.from(
  'HTTP/1.1 101 Switching Protocols\r\n' +
  'Upgrade: websocket\r\n' +
  'Connection: Upgrade\r\n\r\n'
);

const RESPONSE_200 = Buffer.from(
  'HTTP/1.1 200 Connection Established\r\n\r\n'
);

function parseTarget(headerValue, defaultPort) {
  if (!headerValue || typeof headerValue !== 'string') return defaultPort;
  const cleaned = headerValue.trim();
  const match = cleaned.match(/^(?:https?:\/\/)?(?:127\.0\.0\.1|localhost)?:?(\d{1,5})$/i);
  if (match) {
    const port = Number(match[1]);
    if (ALLOWED_TARGET_PORTS.has(port)) return port;
  }
  return defaultPort;
}

function parseAndValidateRequestLine(firstLine) {
  if (typeof firstLine !== 'string') return { valid: false };
  const parts = firstLine.trim().split(/\s+/);
  const method = (parts[0] || '').toUpperCase();
  const rawTarget = parts[1] || '';
  if (!method || !rawTarget) return { valid: true, method, normalizedPath: '', rawTarget };

  const rawPath = rawTarget.split(/[?#]/)[0];
  if (
    rawPath.includes('..') ||
    rawPath.includes('\\') ||
    rawPath.includes('\0') ||
    /%(?:2e|2f|5c|00)/i.test(rawPath)
  ) {
    return { valid: false };
  }

  let pathOnly = rawPath;
  if (/^https?:\/\//i.test(rawPath)) {
    const schemeEnd = rawPath.indexOf('://') + 3;
    const slashIdx = rawPath.indexOf('/', schemeEnd);
    pathOnly = slashIdx === -1 ? '/' : rawPath.slice(slashIdx);
  }

  let decoded = pathOnly;
  try {
    decoded = decodeURIComponent(pathOnly);
  } catch (_) {
    return { valid: false };
  }

  if (
    decoded.includes('..') ||
    decoded.includes('\\') ||
    decoded.includes('\0') ||
    /%(?:2e|2f|5c|00)/i.test(decoded)
  ) {
    return { valid: false };
  }

  let normalizedPath = decoded;
  if (normalizedPath.startsWith('/')) {
    normalizedPath = normalizedPath.replace(/\/{2,}/g, '/');
    const posixNorm = path.posix.normalize(normalizedPath);
    if (posixNorm.includes('..')) return { valid: false };
    // Preserve single trailing slash semantics for '/api/check/' vs '/api/check'
    normalizedPath = (normalizedPath.length > 1 && normalizedPath.endsWith('/') && !posixNorm.endsWith('/'))
      ? posixNorm + '/'
      : posixNorm;
  }

  return { valid: true, method, decodedPath: normalizedPath, normalizedPath, rawTarget };
}

function rewriteBufferWithSignedClientIp(buffer, headerEnd, delimiterLength, remoteIp, secret) {
  const headerText = buffer.subarray(0, headerEnd).toString('latin1');
  const bodyPart = buffer.subarray(headerEnd + delimiterLength);
  const lines = headerText.split(/\r?\n/);
  const reqMethod = ((lines[0] || '').trim().split(/\s+/)[0] || '').toUpperCase();
  const dropBody = reqMethod === 'GET' || reqMethod === 'HEAD' || reqMethod === 'OPTIONS';
  const filtered = lines.filter((line, idx) => {
    if (idx === 0) return true;
    return !/^\s*(x-joif-client-ip|x-joif-client-ts|x-joif-client-sig|connection|keep-alive|proxy-connection)\s*:/i.test(line);
  });
  filtered.push('Connection: close');
  if (secret) {
    const signed = security.signProxyClientIp(secret, remoteIp || 'unknown');
    filtered.push(`X-Joif-Client-IP: ${signed.ip}`);
    filtered.push(`X-Joif-Client-Ts: ${signed.ts}`);
    filtered.push(`X-Joif-Client-Sig: ${signed.sig}`);
  }
  const rebuiltHeader = Buffer.from(filtered.join('\r\n') + '\r\n\r\n', 'latin1');
  return (!dropBody && bodyPart.length > 0) ? Buffer.concat([rebuiltHeader, bodyPart]) : rebuiltHeader;
}

function createProxyServer(options = {}) {
  let database = options.db;
  if (!database) {
    try {
      database = require('./db');
    } catch {
      database = null;
    }
  }
  const defaultSshPort = options.sshPort || SSH_PORT;
  const apiPort = options.apiPort || Number(process.env.PORT) || 3000;
  const v2rayPort = Number(options.v2rayPort ?? process.env.V2RAY_PORT) || 0;
  const rawV2Path = String(options.v2rayPath || process.env.V2RAY_PATH || '/v2ray').trim();
  const v2rayPath = rawV2Path.startsWith('/') ? rawV2Path : '/' + rawV2Path;
  const managedMode = options.managed !== undefined
    ? Boolean(options.managed)
    : security.getOperatingMode() === 'MANAGED';
  let leaseCache = { at: 0, expired: false };
  async function checkManagedLeaseExpired() {
    if (!managedMode) return false;
    if (typeof options.isLeaseExpired === 'function') {
      return Boolean(await options.isLeaseExpired());
    }
    if (!database || typeof database.getConfig !== 'function') return false;
    const now = Date.now();
    if (now - leaseCache.at < 2000) return leaseCache.expired;
    try {
      const flag = (await database.getConfig('auspex_lease_expired', '0')) === '1';
      const expAt = Number(await database.getConfig('auspex_auth_lease_expires_at', '0'));
      const expired = flag || (Number.isFinite(expAt) && expAt > 0 && expAt <= now);
      leaseCache = { at: now, expired };
      return expired;
    } catch (_) {
      return false;
    }
  }
  let ipSignSecret = options.proxyIpSecret || null;
  if (!ipSignSecret) {
    try {
      ipSignSecret = security.proxyIpSecret(__dirname);
    } catch (_) {
      ipSignSecret = null;
    }
  }

  const server = net.createServer({ allowHalfOpen: true }, (clientSocket) => {
    // 1. Optimización para latencia cero en juegos (Desactivar Nagle)
    clientSocket.setNoDelay(true);
    // 2. Anti-desconexiones en redes móviles (Keepalive cada 15 segundos)
    clientSocket.setKeepAlive(true, 15000);

    // Timeout de 10s para recibir el payload inicial HTTP
    const handshakeTimeout = setTimeout(() => {
      clientSocket.destroy();
    }, 10000);
    const clearHandshakeTimer = () => clearTimeout(handshakeTimeout);
    clientSocket.on('close', clearHandshakeTimer);
    const onHandshakeEnd = () => clientSocket.destroy();
    clientSocket.on('end', onHandshakeEnd);

    let chunks = [];
    let totalLength = 0;
    let tail = Buffer.alloc(0);

    const onData = async (chunk) => {
      const prevLength = totalLength;
      totalLength += chunk.length;

      // Escanear delimitador sin Buffer.concat O(N^2) y validando límite de 16 KB antes de concatenar
      const maxSearchInChunk = Math.max(0, 16384 + 4 - prevLength);
      const searchSlice = chunk.length > maxSearchInChunk ? chunk.subarray(0, maxSearchInChunk) : chunk;
      const searchBuf = tail.length > 0 ? Buffer.concat([tail, searchSlice]) : searchSlice;

      const crlfIdx = searchBuf.indexOf('\r\n\r\n');
      const lfIdx = searchBuf.indexOf('\n\n');
      let relEnd = -1;
      let delimiterLength = 4;
      if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx <= lfIdx)) {
        relEnd = crlfIdx;
        delimiterLength = 4;
      } else if (lfIdx !== -1) {
        relEnd = lfIdx;
        delimiterLength = 2;
      }

      if (relEnd === -1) {
        if (totalLength > 16384) {
          clearHandshakeTimer();
          clientSocket.removeListener('data', onData);
          chunks = [];
          tail = Buffer.alloc(0);
          clientSocket.destroy();
          return;
        }
        chunks.push(chunk);
        const tailStart = Math.max(0, searchBuf.length - 3);
        tail = Buffer.from(searchBuf.subarray(tailStart));
        return;
      }

      const headerEnd = prevLength - tail.length + relEnd;
      if (headerEnd > 16384) {
        clearHandshakeTimer();
        clientSocket.removeListener('data', onData);
        chunks = [];
        tail = Buffer.alloc(0);
        clientSocket.destroy();
        return;
      }

      chunks.push(chunk);

      // Cabeceras completas recibidas
      clearHandshakeTimer();
      clientSocket.removeListener('data', onData);
      clientSocket.removeListener('end', onHandshakeEnd);

      const buffer = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalLength);
      chunks = [];
      tail = Buffer.alloc(0);

      const headerText = buffer.subarray(0, headerEnd).toString('latin1');
      const remainingBytes = buffer.subarray(headerEnd + delimiterLength);

      const firstLine = headerText.split(/\r?\n/)[0] || '';
      const reqLine = parseAndValidateRequestLine(firstLine);
      if (!reqLine.valid) {
        try {
          clientSocket.write(
            'HTTP/1.1 400 Bad Request\r\n' +
            'Content-Type: application/json\r\n' +
            'Connection: close\r\n\r\n' +
            '{"error":"Ruta HTTP inválida."}\r\n'
          );
          clientSocket.destroy();
        } catch (_) {}
        return;
      }

      const isReadOrPost = /^(GET|POST|OPTIONS|HEAD)$/.test(reqLine.method);
      const isHttpMethod = /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/.test(reqLine.method);
      const isBodilessMethod = reqLine.method === 'GET' || reqLine.method === 'HEAD' || reqLine.method === 'OPTIONS';

      // Evaluar exclusivamente sobre reqLine.method y reqLine.decodedPath (decodificado, sin query string, anclado ^...$)
      // En modo MANAGED: NO permitir GET /api/check ni /check sin :id (son rutas admin en server.js)
      const isPublicCheckOrHealth = isReadOrPost &&
        /^\/(?:api\/check\/[^/]+|check\/[^/]+|checkuser(?:\/[^/]+)?|api\/checkuser(?:\/[^/]+)?|health|api\/health)$/i.test(reqLine.decodedPath);
      const isAdminApiOrPanel = isHttpMethod &&
        /^\/(?:api(?:\/.*)?|panel(?:\/.*)?|check(?:\/.*)?)$/i.test(reqLine.decodedPath);

      // En modo MANAGED, cerrar puerta trasera del puerto 80: solo permitir /check/:id, /checkUser*, /health* hacia :3000
      if (managedMode && isAdminApiOrPanel && !isPublicCheckOrHealth) {
        try {
          clientSocket.write(
            'HTTP/1.1 403 Forbidden\r\n' +
            'Content-Type: application/json\r\n' +
            'Connection: close\r\n\r\n' +
            '{"error":"Acceso administrativo bloqueado en puerto 80 (modo MANAGED)."}\r\n'
          );
          clientSocket.destroy();
        } catch (_) {}
        return;
      }

      if (isPublicCheckOrHealth || (!managedMode && isAdminApiOrPanel)) {
        if (clientSocket.destroyed) return;
        const forwardedBuffer = rewriteBufferWithSignedClientIp(
          buffer,
          headerEnd,
          delimiterLength,
          clientSocket.remoteAddress,
          ipSignSecret
        );
        let apiResponded = false;
        const apiSocket = net.createConnection({ port: apiPort, host: '127.0.0.1' }, () => {
          if (clientSocket.destroyed) {
            apiSocket.destroy();
            return;
          }
          apiSocket.write(forwardedBuffer);
          if (!isBodilessMethod) {
            clientSocket.pipe(apiSocket);
          } else {
            clientSocket.resume();
          }
          apiSocket.pipe(clientSocket);
        });
        apiSocket.once('data', () => { apiResponded = true; });
        clientSocket.on('end', () => {
          if (apiResponded) {
            try { apiSocket.destroy(); } catch (_) {}
            clientSocket.destroy();
          }
        });
        apiSocket.setTimeout(15000, () => apiSocket.destroy());
        apiSocket.on('error', () => {
          try {
            if (!clientSocket.destroyed) {
              clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAPI local inalcanzable.\r\n');
            }
            clientSocket.destroy();
          } catch (_) {}
        });
        clientSocket.on('error', () => {
          try { apiSocket.destroy(); } catch (_) {}
        });
        apiSocket.on('close', (hadError) => {
          if (hadError || clientSocket.writableLength === 0) {
            clientSocket.destroy();
          } else {
            clientSocket.end();
            const flushTimer = setTimeout(() => clientSocket.destroy(), 2000);
            if (typeof flushTimer.unref === 'function') flushTimer.unref();
            clientSocket.once('finish', () => {
              clearTimeout(flushTimer);
              clientSocket.destroy();
            });
          }
        });
        clientSocket.on('close', () => {
          try { apiSocket.destroy(); } catch (_) {}
        });
        return;
      }

      // Multiplexado opcional V2Ray / Xray WebSocket por ruta (ej. GET /v2ray HTTP/1.1 -> 127.0.0.1:V2RAY_PORT)
      if (v2rayPort > 0 && v2rayPort < 65536) {
        if (reqLine.decodedPath === v2rayPath || reqLine.decodedPath.startsWith(v2rayPath + '/')) {
          if (clientSocket.destroyed || clientSocket.readableEnded) {
            clientSocket.destroy();
            return;
          }
          const v2Socket = net.createConnection({ port: v2rayPort, host: '127.0.0.1' }, () => {
            if (clientSocket.destroyed || clientSocket.readableEnded) {
              v2Socket.destroy();
              clientSocket.destroy();
              return;
            }
            v2Socket.setNoDelay(true);
            v2Socket.setKeepAlive(true, 15000);
            v2Socket.write(buffer);
            clientSocket.pipe(v2Socket);
            v2Socket.pipe(clientSocket);
          });
          v2Socket.setTimeout(300000, () => v2Socket.destroy());
          v2Socket.on('error', () => {
            try {
              if (!clientSocket.destroyed) {
                clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBackend V2Ray local inalcanzable.\r\n');
              }
              clientSocket.destroy();
            } catch (_) {}
          });
          clientSocket.on('error', () => { try { v2Socket.destroy(); } catch (_) {} });
          v2Socket.on('close', () => clientSocket.destroy());
          clientSocket.on('close', () => v2Socket.destroy());
          return;
        }
      }

      // 3. Extraer cabeceras relevantes
      let hwid = null;
      let realHost = null;

      for (const line of headerText.split(/\r?\n/)) {
        const colon = line.indexOf(':');
        if (colon === -1) continue;
        const key = line.slice(0, colon).trim().toLowerCase();
        const value = line.slice(colon + 1).trim().replace(/^["']|["']$/g, '');

        if (key === 'x-hwid' || key === 'hwid' || key === 'x-device-id') {
          hwid = value;
        } else if (key === 'x-real-host') {
          realHost = value;
        }
      }

      // 4. En modo MANAGED con lease offline vencido: bloquear nuevos logins/túneles sin cortar sesiones activas
      if (await checkManagedLeaseExpired()) {
        if (clientSocket.destroyed || clientSocket.readableEnded) {
          clientSocket.destroy();
          return;
        }
        clientSocket.write(
          'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nNodo sin sincronización con Auspex (lease offline vencido).\r\n'
        );
        clientSocket.destroy();
        return;
      }
      if (clientSocket.destroyed || clientSocket.readableEnded) {
        clientSocket.destroy();
        return;
      }

      // 4b. Validación de HWID contra SQLite si se proporcionó (soporta multi-asiento HWID, v_<24hex> y h_<24hex>)
      if (hwid && database) {
        try {
          let derived = hwid;
          try { derived = security.deriveHwidUsername(hwid); } catch (_) {}
          const result = await database.query(
            'SELECT username, status, expiration_date, COALESCE(expires_at_ms, 0) AS expires_at_ms, COALESCE(bytes_used, 0) AS bytes_used, COALESCE(data_limit_bytes, 0) AS data_limit_bytes, COALESCE(multilogin_locked_until_ms, 0) AS multilogin_locked_until_ms FROM users WHERE hwid = ? COLLATE NOCASE OR username = ? COLLATE NOCASE OR username = ? COLLATE NOCASE LIMIT 50',
            [hwid, hwid, derived]
          );
          if (clientSocket.destroyed || clientSocket.readableEnded) {
            clientSocket.destroy();
            return;
          }

          if (!result || result.rowCount === 0 || !Array.isArray(result.rows) || result.rows.length === 0) {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nDispositivo no autorizado.\r\n');
            clientSocket.destroy();
            return;
          }

          const selected = typeof security.selectBestMatchingUser === 'function'
            ? security.selectBestMatchingUser(result.rows, hwid, derived)
            : null;
          const isValid = selected ? selected.activeValid : false;

          if (!isValid) {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nCuenta suspendida o expirada.\r\n');
            clientSocket.destroy();
            return;
          }
        } catch (err) {
          console.error('[PROXY] Error consultando base de datos:', err.message);
          clientSocket.destroy();
          return;
        }
      }

      if (clientSocket.destroyed || clientSocket.readableEnded) {
        clientSocket.destroy();
        return;
      }

      // 5. Determinar puerto de destino seguro (local 127.0.0.1)
      const targetPort = parseTarget(realHost, defaultSshPort);

      // 6. Conexión rápida a SSH / Dropbear local (sin timeout corto para preservar túneles SSH en reposo)
      const sshSocket = net.createConnection({ port: targetPort, host: '127.0.0.1' }, () => {
        if (clientSocket.destroyed || clientSocket.readableEnded) {
          sshSocket.destroy();
          clientSocket.destroy();
          return;
        }
        sshSocket.setNoDelay(true);
        sshSocket.setKeepAlive(true, 15000);

        // Responder con HTTP 101 si es WebSocket o HTTP 200 Connection Established si es HTTP Proxy estándar
        const isWs = /upgrade\s*:\s*websocket/i.test(headerText) || /connection\s*:\s*upgrade/i.test(headerText);
        clientSocket.write(isWs ? RESPONSE_101 : RESPONSE_200);

        // Si llegaron bytes pipelined (SSH greeting inicial junto al payload), enviarlos de inmediato
        if (remainingBytes.length > 0) {
          sshSocket.write(remainingBytes);
        }

        // Streaming bidireccional no bloqueante con libuv
        clientSocket.pipe(sshSocket);
        sshSocket.pipe(clientSocket);
      });

      sshSocket.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => sshSocket.destroy());
      sshSocket.on('close', () => clientSocket.destroy());
      clientSocket.on('close', () => sshSocket.destroy());
    };

    clientSocket.on('data', onData);
    clientSocket.on('error', () => clientSocket.destroy());
  });

  return server;
}

function parseCliArgs() {
  const args = process.argv.slice(2);
  let proxyPorts = parsePorts(process.env.PROXY_PORTS || process.env.PROXY_PORT, [80]);
  let sshPort = Number(process.env.SSH_PORT) || 22;
  let v2rayPort = Number(process.env.V2RAY_PORT) || 0;
  let v2rayPath = process.env.V2RAY_PATH || '/v2ray';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '-p' || arg === '--port' || arg === '--ports') {
      proxyPorts = parsePorts(args[++i], proxyPorts);
    } else if (arg === '-s' || arg === '--ssh' || arg === '--target') {
      const val = Number(args[++i]);
      if (val > 0 && val < 65536) sshPort = val;
    } else if (arg === '--v2ray-port') {
      const val = Number(args[++i]);
      if (val >= 0 && val < 65536) v2rayPort = val;
    } else if (arg === '--v2ray-path') {
      if (args[i + 1]) v2rayPath = args[++i];
    } else if (/^\d+(?:,\d+)*$/.test(arg)) {
      proxyPorts = parsePorts(arg, proxyPorts);
    }
  }
  return { proxyPort: proxyPorts[0], proxyPorts, sshPort, v2rayPort, v2rayPath };
}

if (require.main === module) {
  const { proxyPorts, sshPort, v2rayPort, v2rayPath } = parseCliArgs();
  const mode = security.getOperatingMode();
  const servers = [];

  for (const port of proxyPorts) {
    const server = createProxyServer({ proxyPort: port, sshPort, v2rayPort, v2rayPath });
    server.on('error', (err) => {
      console.error(`❌ [PROXY-NODE] Error en el servidor proxy (Puerto ${port}):`, err.message);
      process.exit(1);
    });
    server.listen(port, '0.0.0.0', () => {
      console.log(`🚀 [PROXY-NODE] WebSocket Proxy activo en 0.0.0.0:${port} (Modo: ${mode})`);
    });
    servers.push(server);
  }

  console.log(`➡️ [PROXY-NODE] SSH -> 127.0.0.1:${sshPort} | Puertos: ${proxyPorts.join(', ')} | Rutas admin puerto 80: ${mode === 'MANAGED' ? 'BLOQUEADAS' : '/panel habilitado'}`);
  if (v2rayPort > 0) {
    console.log(`➡️ [PROXY-NODE] Multiplexado V2Ray/Xray activo: ${v2rayPath} -> 127.0.0.1:${v2rayPort}`);
  }

  const shutdown = () => {
    let remaining = servers.length;
    if (remaining === 0) return process.exit(0);
    for (const s of servers) {
      s.close(() => {
        remaining--;
        if (remaining <= 0) process.exit(0);
      });
    }
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createProxyServer, parseTarget, parsePorts, parseAndValidateRequestLine, rewriteBufferWithSignedClientIp, RESPONSE_101 };
