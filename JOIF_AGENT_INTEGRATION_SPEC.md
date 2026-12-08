# 🐲 Especificación de Integración de API - JOIF Cloud (v2.0)

> **Documento para Desarrolladores y Agentes de IA:**  
> Esta especificación define el contrato exacto para conectar aplicaciones backend (tienda online, panel de revendedores, generador de cuentas free como `https://sv-free.joif.net/`, bot de Telegram o trabajador privado) con nodos VPS ejecutando **JOIF Cloud**.

---

## 1. Arquitectura y Conceptos Clave

1. **Modos de Operación (`STANDALONE` vs `MANAGED`):**
   - **Base de datos SQLite:** `/root/joif-core/database.sqlite` (modo WAL, `chmod 0600`), con ejecución directa y serializada de cuentas Linux (`useradd`, `chpasswd`/`chpasswd -e`, `chage`, `pkill -KILL -u`, `userdel`).
   - **Modo `STANDALONE` (Autónomo):** Sin `AUSPEX_SYNC_URL` / `AUSPEX_NODE_TOKEN`, la API escucha en `0.0.0.0:3000` (HTTP) con panel web local (`/` y `/panel/`) y `setup` abre el puerto `3000` TCP. En redes públicas o no confiables **debes anteponer un reverse proxy TLS (HTTPS) o usar túnel SSH** (`ssh -L 3000:127.0.0.1:3000 root@<IP_VPS>`).
   - **Modo `MANAGED` (Auspex Sync):** Con `AUSPEX_SYNC_URL` y `AUSPEX_NODE_TOKEN` definidos en `.env`, el backend escucha únicamente en **`127.0.0.1:3000`**, el puerto externo `3000` se cierra en el firewall, el panel web local responde `403`, las cuentas se sincronizan vía **Auspex WSS TLS** y las mutaciones locales `/api/users*` quedan bloqueadas con **`403 Forbidden`**.
2. **Política Exacta de CORS (`*`) y Seguridad de Navegador:**
   - En `server.js`, `CORS (*)` está habilitado **únicamente** en los prefijos públicos/CheckUser: `/health`, `/api/health`, `/check`, `/api/check`, `/checkUser` y `/api/checkUser`.
   - **No existe CORS abierto** en rutas administrativas (`/api/users*`, `/api/system/status`, `/api/auth/*`) ni en el panel web local.
   - **Regla estricta:** **nunca incluyas `x-api-key` en JavaScript de navegador o frontend público.** Toda integración desde un sitio web debe pasar por un backend propio (Node.js, PHP, Python, Worker) que custodie `<TU_API_KEY>`.
3. **Protocolos y Puertos del Servidor:**
   - **Puerto 22:** OpenSSH nativo.
   - **Puerto 80:** Proxy WebSocket SSH de baja latencia (`proxy.js`). En modo `MANAGED`, bloquea con `403` todas las rutas `/api/*`, `/panel*` y `/check` global, reenviando únicamente `/health`, `/api/health`, `/check/:id`, `/api/check/:id`, `/checkUser*` y `/api/checkUser*`.
   - **Puerto 443:** SSL / TLS Stunnel.
   - **Puertos 7300 / 7200:** BadVPN UDP-GW (UDP para juegos y VoIP).
   - **Puerto 3000:** API REST, telemetría y validador CheckUser (`0.0.0.0:3000` en `STANDALONE`, `127.0.0.1:3000` en `MANAGED`).

---

## 2. Autenticación

Todas las rutas administrativas (`/api/users*`, `/api/system/status`, `/api/auth/change-password`) y el listado global (`GET /check`, `GET /api/check`) exigen una de estas dos credenciales:

### Opción A: Header `x-api-key` (Server-to-Server)
```http
x-api-key: <TU_API_KEY>
Content-Type: application/json
```

* **Ubicación en la VPS:** `/root/joif-core/.env` (`chmod 600`).
* **Generación única por nodo:** El instalador (`setup`) genera automáticamente una **clave criptográfica única y aleatoria** (`API_KEY` y `NODE_API_SECRET` mediante `openssl rand -hex 24`). No existe ninguna clave predeterminada fija.
* **Rotación / cambio:** Puedes editar `API_KEY` y `NODE_API_SECRET` en `/root/joif-core/.env` y reiniciar con `systemctl restart joif`.

### Opción B: JWT Bearer Token
Obtenido vía `POST /api/auth/login` (`{ "username": "admin", "password": "..." }`). Si `needsChange` es `true`, debe completarse `POST /api/auth/change-password` antes de usar el token en rutas operativas (`403` en caso contrario).
```http
Authorization: Bearer <TOKEN_JWT>
Content-Type: application/json
```

---

## 3. Tipos de Cuentas Soportadas

### Tipo A: Cuenta Estándar (Usuario y Contraseña SSH)
* El cliente recibe: `Host/IP`, `Puerto (80/22/443)`, `Usuario` y `Contraseña`.
* Soporta contraseña en texto plano o hash Linux SHA-512 (`pass_sha512: "$6$..."`).

### Tipo B: Cuenta HWID (Para HTTP Custom / Epro / JOIF App)
* El teléfono envía el identificador de hardware (**HWID**, `1-128` caracteres `^[A-Za-z0-9_-]+$`) como credencial.
* Si el `hwid` tiene hasta 32 caracteres Linux válidos (`^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$`), el servidor crea el usuario Linux con ese nombre mediante `--badname`. Si supera 32 caracteres (hasta 128), deriva el usuario Linux determinístico `h_<24hex>` y guarda el `hwid` completo en `/root/joif-core/database.sqlite`.
* Opcionalmente se envía `"alias"` para identificar al cliente de forma legible.

---

## 4. Referencia Completa de Endpoints

### 4.1. Crear Usuario (`POST /api/users`)
Crea la cuenta en `/root/joif-core/database.sqlite` y genera el usuario Linux de forma serializada. Bloqueado con `403` en modo `MANAGED`.

* **Método:** `POST`
* **Ruta:** `http://<IP_VPS>:3000/api/users` *(usar HTTPS o túnel SSH en red no confiable)*
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`), `Content-Type: application/json`

#### Payload Modo A (Usuario Estándar con cuota):
```json
{
  "username": "usuario123",
  "password": "PasswordSegura2026*",
  "expiration_date": "2027-12-31T23:59:59Z",
  "max_connections": 2,
  "data_limit_gb": 10.5,
  "alias": "Juan Pérez"
}
```

#### Payload Modo B (Cuenta HWID con `expires_at_ms`):
```json
{
  "hwid": "7CBE2AB08B4497B7908779AE4614BFBB",
  "expires_at_ms": 1830297599000,
  "max_connections": 1,
  "data_limit_gb": 5,
  "alias": "Móvil Cliente 01"
}
```

#### Parámetros:
| Parámetro | Tipo | Obligatorio | Descripción |
| :--- | :--- | :--- | :--- |
| `username` | String | Sí (en Modo A) | 1 a 32 caracteres (`^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$`). Rechaza cuentas reservadas o interactivas del SO (`403`). |
| `password` | String | Sí (en Modo A) | Contraseña SSH (máx. 256 caracteres, sin `\r`, `\n`, `\0` ni `:`). Alternativa: `pass_sha512`. |
| `pass_sha512` | String | No | Hash `$6$...` aplicado con `chpasswd -e`. |
| `hwid` | String | Sí (en Modo B) | Identificador HWID (`1-128` chars `^[A-Za-z0-9_-]+$`). |
| `expiration_date` | String | Sí (sin `expires_at_ms`) | Fecha futura en formato ISO 8601 (`YYYY-MM-DD` o `YYYY-MM-DDTHH:mm:ssZ`). |
| `expires_at_ms` | Number | No (alternativo) | Timestamp Unix futuro en milisegundos (`> Date.now()`). Tiene precedencia si se envía como número finito. |
| `max_connections` | Integer | No (def: `1`) | Límite de conexiones simultáneas (`1` a `100`). |
| `alias` | String | No | Etiqueta descriptiva (acepta `client_name` como fallback). |
| `data_limit_gb` | Number | No (def: `0`) | Límite de datos en GB (`0` = ilimitado, hasta `100000`, soporta decimales). |
| `data_limit_bytes` | Number | No (def: `0`) | Límite en bytes (`0` a `100 TB`). Si se envía no vacío, tiene prioridad sobre `data_limit_gb`. |

#### Respuesta Exitosa (`201 Created`):
```json
{
  "message": "Usuario creado con éxito",
  "id": 1,
  "username": "usuario123",
  "alias": "Juan Pérez",
  "data_limit_bytes": 11274289152
}
```

#### Respuestas de Error:
* `400 Bad Request`: Datos inválidos, fecha pasada o cuota inválida.
* `403 Forbidden`: Cuenta OS reservada/interactiva, modo `MANAGED` o `pwdChangeRequired`.
* `409 Conflict`: `{"error": "La cuenta ya existe."}` (`username` o `hwid` duplicado, `COLLATE NOCASE`).
* `500 Server Error`: `{"error": "Error interno del servidor.", "code": "ERR-XXXXXX"}`.

---

### 4.2. Listar Todos los Usuarios (`GET /api/users`)
* **Método:** `GET`
* **Ruta:** `http://<IP_VPS>:3000/api/users`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Respuesta (`200 OK`):
```json
[
  {
    "id": 1,
    "username": "usuario123",
    "expiration_date": "2027-12-31T23:59:59.000Z",
    "hwid": null,
    "alias": "Juan Pérez",
    "max_connections": 2,
    "bytes_used": 536870912,
    "data_limit_bytes": 10737418240,
    "status": "active",
    "created_at": "2026-11-07T03:30:00.000Z",
    "gb_used": "512.00 MB",
    "limit_data": "10.00 GB",
    "active_connections": 1,
    "time_online": "0:12:45"
  }
]
```
Valores posibles de `status`: `"active"`, `"revoked"`, `"expired"`, `"quota_exhausted"`.

---

### 4.3. Actualizar / Renovar / Gestionar Cuota (`PATCH /api/users/:username`)
Actualiza parámetros, renueva vigencia o ajusta/reinicia cuota. Alias equivalente: `POST /api/users/:username/update`. Bloqueado con `403` en modo `MANAGED`.

* **Método:** `PATCH`
* **Ruta:** `http://<IP_VPS>:3000/api/users/:username` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`)
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`), `Content-Type: application/json`

#### Parámetros soportados (al menos uno):
* `add_days` (Integer `-3650..3650`, `!= 0`), `set_days` (Integer `1..3650`), `expiration_date` (ISO 8601)
* `max_connections` (`1..100`), `alias` (`1..64` chars), `password` (texto plano o `$6$...`), `hwid` (`1..128` chars; renombra Linux y valida duplicados `COLLATE NOCASE`)
* `data_limit_gb` (`0..100000`, `0` = ilimitado), `data_limit_bytes` (`0..100 TB`, prioridad sobre `data_limit_gb`)
* `reset_traffic` (`true` para reiniciar `bytes_used` a `0`)

> 🔒 **Regla de cuota en `PATCH`:** Si la cuenta está en `quota_exhausted`, renovar fechas **no** la desbloquea mientras `data_limit_bytes > 0 && bytes_used >= data_limit_bytes`. Solo desbloquea (`usermod -U` y `status = 'active'`) cuando la fecha resultante es futura y la cuota queda disponible (en `quota_exhausted` tras `reset_traffic: true` o ampliar `data_limit_gb`/`data_limit_bytes`, o en cuentas `expired` al renovar fecha; las cuentas `revoked` requieren `POST /api/users/:username/unlock`). Si falla Linux o SQLite a mitad de la actualización, ejecuta rollback compensatorio automático en Linux antes de responder `500`.

#### Respuesta (`200 OK`):
```json
{
  "message": "Cuenta actualizada con éxito.",
  "user": {
    "id": 1,
    "username": "usuario123",
    "hwid": null,
    "alias": "Juan Pérez",
    "max_connections": 2,
    "expiration_date": "2028-01-30T23:59:59.000Z",
    "expires_at_ms": 1832889599000,
    "data_limit_bytes": 21474836480,
    "status": "active"
  }
}
```

---

### 4.4. Suspender / Revocar Usuario (`POST /api/users/:username/revoke`)
Bloquea la cuenta (`usermod -L`), fuerza expiración (`chage -E 0`), termina procesos SSH activos (`pkill -KILL -u`) y cambia el estado a `revoked`. Bloqueado con `403` en modo `MANAGED`.

* **Método:** `POST`
* **Ruta:** `http://<IP_VPS>:3000/api/users/:username/revoke` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)
* **Respuesta (`200 OK`):** `{"message": "Cuenta revocada."}`

---

### 4.5. Reactivar Usuario (`POST /api/users/:username/unlock`)
Reactiva una cuenta suspendida si su fecha sigue vigente y tiene cuota disponible. Bloqueado con `403` en modo `MANAGED`.

* **Método:** `POST`
* **Ruta:** `http://<IP_VPS>:3000/api/users/:username/unlock` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)
* **Comportamiento de bloqueo por cuota (`400 Bad Request`):**
  * Si `data_limit_bytes > 0 && bytes_used >= data_limit_bytes`, **bloquea con HTTP `400`** (`{"error": "La cuenta alcanzó su límite de datos; reinicia el tráfico o amplía la cuota antes de reactivarla."}`) sin desbloquear en Linux ni pasar `status` a `active`.
  * Si la fecha está expirada, devuelve HTTP `400` (`{"error": "La cuenta está vencida; renueva su fecha antes de desbloquearla."}`).
  * En el Panel Web local (`public/index.html`), las cuentas `quota_exhausted` muestran el botón **`Ampliar / Reset`** (en lugar de `Reactivar`) para abrir el modal de edición y aplicar `PATCH` con mayor cuota o `reset_traffic: true`.
* **Respuesta (`200 OK`):** `{"message": "Cuenta reactivada con éxito."}`

---

### 4.6. Eliminar Usuario Definitivamente (`DELETE /api/users/:username`)
Expulsa sesiones activas, elimina el usuario de Linux (`userdel -f`) y lo borra de SQLite. Bloqueado con `403` en modo `MANAGED`.

* **Método:** `DELETE`
* **Ruta:** `http://<IP_VPS>:3000/api/users/:username` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)
* **Respuesta (`200 OK`):** `{"message": "Usuario eliminado con éxito."}`

---

### 4.7. CheckUser en Vivo (Público para Aplicaciones Móviles)
Valida la vigencia, conexiones y consumo en vivo. Compatible con **SSHPLUS, DTunnel, HTTP Custom, Conecta4G y GLTunnel**. Tiene `CORS (*)` y rate-limit (`180` req/min por IP; `429` + `Retry-After`).

* **Métodos y Rutas:**
  * `GET /check/:id`, `GET /api/check/:id`, `GET /checkUser/:id`, `GET /checkuser/:id`
  * `GET /checkUser?user=:id` y `POST /checkUser` / `POST /api/checkUser`
  * `:id` puede ser `username` o `hwid`.
* **Autenticación:** Ninguna (acceso público).

#### Respuesta (`200 OK`):
```json
{
  "count_connections": 1,
  "expiration_date": "31/12/2026",
  "expiration_days": 54,
  "expires_at_ms": 1798761599000,
  "limit_connections": 1,
  "time_online": "0:14:22",
  "username": "usuario123",
  "uuid": null,
  "bytes_used": 104857600,
  "gb_used": "100.00 MB",
  "data_used": "100.00 MB",
  "limit_bytes": 10737418240,
  "limit_data": "10.00 GB"
}
```
* Si la cuota está agotada (`quota_exhausted`): `403 Forbidden` con `{"error": "Cuota de datos agotada", "status": "quota_exhausted", "username": "...", "bytes_used": ..., "limit_bytes": ..., "gb_used": "...", "limit_data": "..."}`.
* Si hay bloqueo multilogin (`multilogin_locked`): `403 Forbidden` con `{"error": "Sesión bloqueada temporalmente por multilogin.", "status": "multilogin_locked", "username": "..."}`.
* Si expiró o fue revocada: `403 Forbidden` (`{"error": "Cuenta vencida o revocada."}`).
* Si no existe: `404 Not Found` (`{"error": "Usuario no encontrado"}`).

---

### 4.8. CheckUser Global (Autenticado)
Devuelve un array con los `username` activos y vigentes.

* **Método:** `GET`
* **Ruta:** `http://<IP_VPS>:3000/check` (o `/api/check`)
* **Autenticación:** **Obligatoria** (`x-api-key: <TU_API_KEY>` o `Authorization: Bearer <TOKEN_JWT>`).
* **CORS y Puerto 80:** Aunque el prefijo tiene `CORS (*)`, rechaza solicitudes sin credenciales (`401`/`403`). En modo `MANAGED`, el puerto `80` (`proxy.js`) bloquea este endpoint con `403`.
* **Respuesta (`200 OK`):**
```json
["usuario123", "7CBE2AB08B4497B7908779AE4614BFBB"]
```

---

### 4.9. Healthcheck Público (`GET /health` y `GET /api/health`)
* **Método:** `GET` | **Autenticación:** Ninguna | **CORS:** `*`
* **Respuesta (`200 OK`):** `{ "status": "ok", "service": "joif-checkuser", "port": 3000, "online_connections": 0, "max_capacity": 100, "load_percent": 0, "load_level": "low", "smartdns_ar": false }`

---

## 5. Bot de Telegram y `TELEGRAM_ADMIN_USER_ID`

El bot administrativo `telegram-bot.js` (`joif-telegram.service`) lee sus credenciales desde `/root/joif-core/.env` y opera endurecido bajo `systemd` (`Environment=NODE_ENV=production`, `Environment=NODE_OPTIONS=--max-old-space-size=96`, `MemoryHigh=96M`, `TimeoutStopSec=5` y `stop()` con `AbortController` para cortar `getUpdates` en `SIGINT`/`SIGTERM` sin provocar `409 Conflict`):

| Variable | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `TELEGRAM_BOT_TOKEN` | Token del bot emitido por `@BotFather` | `123456:ABC-DEF...` |
| `TELEGRAM_ADMIN_ID` | ID numérico del chat autorizado (positivo = chat privado, negativo = grupo/supergrupo) | `-1001234567890` o `123456789` |
| `TELEGRAM_ADMIN_USER_ID` | **Obligatorio cuando `TELEGRAM_ADMIN_ID` es negativo (grupo o supergrupo)** o el chat no es privado. Acepta un ID numérico positivo o lista separada por comas (`^[0-9]+(,[0-9]+)*$`). | `123456789` o `123456789,987654321` |

### Reglas de Seguridad y Confirmación en 2 Pasos
* **Autorización *fail-closed* (`isAuthorizedTelegramMessage` e `isAuthorizedTelegramCallback`):**
  * Rechaza mensajes o `callback_query` sin `from.id`, provenientes de bots (`is_bot: true`), mensajes publicados como canal/grupo anónimo (`sender_chat`), mensajes reenviados (`forward_origin`, `forward_date`, `forward_from`, `forward_from_chat`) y envíos vía bots inline (`via_bot`).
  * Exige coincidencia exacta con `TELEGRAM_ADMIN_ID` y, en chats grupales/no privados, **exige que `TELEGRAM_ADMIN_USER_ID` contenga al remitente** (si falta la variable, ningún miembro del grupo puede ejecutar comandos ni confirmar botones).
* **Privacidad, rate-limit y auditoría:** `redactSecrets()` enmascara `TELEGRAM_BOT_TOKEN`, patrones `bot<ID>:<TOKEN>` y `API_KEY` en cualquier `console.error`; aplica rate-limit por `from.id` (`15` comandos/60s), cooldown de `30s` en acciones sensibles (`/backup`, `/crear`, `/purgar`), registra `[TG-BOT][AUDIT] admin=<id> cmd=<cmd>` sin exponer secretos y responde en el hilo correspondiente (`message_thread_id`) en grupos tipo forum.
* **Confirmación en 2 pasos (`InlineKeyboard` + `callback_query`):**
  * `/purgar`, `/bloquear <usuario>` y los botones rápidos sobre cuentas desde `/usuario` solicitan confirmación con botones `✅ Confirmar` / `❌ Cancelar`.
  * Cada acción pendiente usa un token aleatorio de un solo uso con TTL de `60s`, ligado estrictamente a `{ adminUserId, chatId, action, target }`. Si otro usuario pulsa el botón o el token ya fue consumido/expiró, se rechaza de forma *fail-closed*.

### Catálogo de Comandos y Comportamiento `STANDALONE` vs `MANAGED`
* **Consultas de solo lectura (disponibles en `STANDALONE` y `MANAGED`):**
  * `/start`, `/help`: Ayuda de comandos y estado del modo operativo.
  * `/status`: RAM, carga CPU, conteo de usuarios, sesiones online, tráfico acumulado y estado de servicios `systemd`/kernel.
  * `/online`: Filtra `active_connections > 0` desde `GET /api/users` y lista hasta 30 sesiones activas (`alias || username`, `active_connections/max_connections`, `gb_used`).
  * `/usuario <user|hwid>` (alias `/info`): Busca por `username`, `hwid` o `alias` (case-insensitive); muestra estado (`ACTIVO`, `BLOQUEADO`, `CUOTA AGOTADA`, `VENCIDO`), expiración/días restantes, conexiones y tráfico (`gb_used` / `limit_data`). En `STANDALONE` añade botones rápidos inline (`+30d`, `Reset tráfico`, `Bloquear`/`Reactivar` vía confirmación en 2 pasos).
  * `/por_vencer [horas]`: Lista cuentas activas que expiran dentro de las próximas `N` horas (`1..720`, por defecto `48`).
* **Comandos de mutación y respaldo (habilitados en `STANDALONE`; bloqueados en `MANAGED`):**
  * `/demo [alias]`: Crea demo de `6` horas (`2` conexiones).
  * `/crear <usuario> <dias> [conex=1] [gb=0]`: Valida parámetros, genera contraseña aleatoria segura y la envía oculta con `<tg-spoiler>...</tg-spoiler>`.
  * `/renovar <usuario> <dias>`: Suma días a una cuenta vía `PATCH`.
  * `/bloquear <usuario>`: Revoca y desconecta tras confirmación en 2 pasos.
  * `/desbloquear <usuario>`: Reactiva cuenta vigente dentro de cuota.
  * `/reset_trafico <usuario>`: Reinicia consumo (`reset_traffic: true`) vía `PATCH`.
  * `/purgar`: Purga cuentas demo vencidas tras confirmación en 2 pasos.
  * `/backup`: Ejecuta `sqlite3 .backup` de forma segura (sin shell) en directorio temporal privado, envía el snapshot vía `sendDocument` al chat/hilo autorizado y limpia el temporal (cooldown `30s`).
* **Modo `MANAGED`:** Todos los comandos mutadores (`/demo`, `/crear`, `/renovar`, `/bloquear`, `/desbloquear`, `/reset_trafico`, `/purgar`, `/backup`) y los callbacks mutadores responden bloqueo informativo redirigiendo a `@joif_auspex_ops_bot` o `panel.joif.net`.
* **Alertas automáticas (activas en `STANDALONE` y `MANAGED`):** RAM `>= 90%`, transiciones SmartDNS (`FAILOVER` / `ACTIVE`), caída y recuperación de la API local (`joif.service` vía `GET /health` tras 3 ciclos fallidos) y disco raíz `/` `>= 90%`.

---

## 6. Módulo de Integración Backend para Portal / Shop (`sv-free.joif.net`)

> ⚠️ **Solo para servidor (Node.js / Express / Next.js API Routes / Workers privados):**  
> **NUNCA** instancies ni envíes `x-api-key` desde código JavaScript del navegador (frontend público). En modo `STANDALONE` sobre redes externas, apunta `baseUrl` a tu endpoint HTTPS con reverse proxy TLS o túnel SSH.

```javascript
/**
 * Cliente Backend de Integración JOIF Cloud (exclusivo servidor Node.js)
 * Compatible con múltiples nodos STANDALONE
 */
class JoifNodeClient {
  constructor(baseUrl, apiKey) {
    if (!baseUrl || !apiKey) {
      throw new Error('baseUrl y apiKey son obligatorios (no usar claves fijas).');
    }
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
  }

  async _request(path, method = 'GET', data = null) {
    const headers = {
      'x-api-key': this.apiKey,
      'Content-Type': 'application/json'
    };

    const options = { method, headers };
    if (data && method !== 'GET') {
      options.body = JSON.stringify(data);
    }

    const res = await fetch(`${this.baseUrl}${path}`, options);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(json.error || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return json;
  }

  /**
   * Crear cuenta de usuario SSH clásica (con cuota opcional en GB)
   */
  async crearUsuarioSSH(username, password, diasValidez = 3, dataLimitGb = 0, alias = '') {
    return await this._request('/api/users', 'POST', {
      username,
      password,
      expires_at_ms: Date.now() + diasValidez * 86400 * 1000,
      max_connections: 1,
      data_limit_gb: dataLimitGb,
      alias: alias || username
    });
  }

  /**
   * Crear cuenta por HWID (Para HTTP Custom / JOIF App)
   */
  async crearUsuarioHWID(hwid, diasValidez = 3, dataLimitGb = 0, alias = '') {
    return await this._request('/api/users', 'POST', {
      hwid,
      expires_at_ms: Date.now() + diasValidez * 86400 * 1000,
      max_connections: 1,
      data_limit_gb: dataLimitGb,
      alias: alias || hwid
    });
  }

  /**
   * Listar todos los usuarios en el servidor
   */
  async listarUsuarios() {
    return await this._request('/api/users', 'GET');
  }

  /**
   * Renovar o ampliar cuota / reiniciar tráfico (PATCH)
   */
  async actualizarUsuario(target, patch) {
    return await this._request(`/api/users/${encodeURIComponent(target)}`, 'PATCH', patch);
  }

  /**
   * Suspender usuario
   */
  async suspenderUsuario(target) {
    return await this._request(`/api/users/${encodeURIComponent(target)}/revoke`, 'POST');
  }

  /**
   * Reactivar usuario (falla con 400 si sigue sobre cuota)
   */
  async desbloquearUsuario(target) {
    return await this._request(`/api/users/${encodeURIComponent(target)}/unlock`, 'POST');
  }

  /**
   * Eliminar usuario definitivamente
   */
  async eliminarUsuario(target) {
    return await this._request(`/api/users/${encodeURIComponent(target)}`, 'DELETE');
  }

  /**
   * Consultar estado en vivo de un usuario (endpoint público CheckUser)
   */
  async consultarCheckUser(id) {
    const res = await fetch(`${this.baseUrl}/check/${encodeURIComponent(id)}`);
    return await res.json();
  }
}

// ============================================
// Ejemplo de uso en backend Node.js (con variable de entorno):
// ============================================
// const nodo1 = new JoifNodeClient('https://nodo1.tudominio.com', process.env.JOIF_API_KEY || '<TU_API_KEY>');
// nodo1.crearUsuarioSSH('free_demo', 'ClaveSegura123', 3, 2.5, 'Demo Gratuita Web')
//   .then(r => console.log('Cuenta creada:', r))
//   .catch(err => console.error('Error:', err.message));
```

---

## 7. Ejemplo en PHP (Para backends WooCommerce / WHMCS / Scripts PHP)

```php
<?php
class JoifNodeAPI {
    private $baseUrl;
    private $apiKey;

    public function __construct($baseUrl, $apiKey) {
        if (!$baseUrl || !$apiKey) {
            throw new InvalidArgumentException('baseUrl y apiKey son obligatorios.');
        }
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->apiKey = $apiKey;
    }

    private function call($endpoint, $method = 'GET', $data = []) {
        $url = "{$this->baseUrl}{$endpoint}";
        $ch = curl_init($url);

        $headers = [
            "x-api-key: {$this->apiKey}",
            "Content-Type: application/json"
        ];

        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_TIMEOUT, 8);

        if (!empty($data) && $method !== 'GET') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
        }

        $response = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        return [
            'status' => $status,
            'data' => json_decode($response, true)
        ];
    }

    public function crearCuentaSSH($user, $pass, $dias = 3, $dataLimitGb = 0, $alias = '') {
        $exp = date('Y-m-d\TH:i:s\Z', strtotime("+{$dias} days"));
        return $this->call('/api/users', 'POST', [
            'username' => $user,
            'password' => $pass,
            'expiration_date' => $exp,
            'max_connections' => 1,
            'data_limit_gb' => (float)$dataLimitGb,
            'alias' => $alias ?: $user
        ]);
    }

    public function crearCuentaHWID($hwid, $dias = 3, $dataLimitGb = 0, $alias = '') {
        $exp = date('Y-m-d\TH:i:s\Z', strtotime("+{$dias} days"));
        return $this->call('/api/users', 'POST', [
            'hwid' => $hwid,
            'expiration_date' => $exp,
            'max_connections' => 1,
            'data_limit_gb' => (float)$dataLimitGb,
            'alias' => $alias ?: $hwid
        ]);
    }
}

// Uso en backend PHP:
// $api = new JoifNodeAPI('https://nodo1.tudominio.com', getenv('JOIF_API_KEY') ?: '<TU_API_KEY>');
?>
```
