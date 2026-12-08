# 🐲 JOIF Cloud - Documentación Oficial de la API REST

Esta documentación detalla cómo conectar cualquier **backend propio, panel administrativo, bot de Telegram, plataforma de facturación (WHMCS/WordPress) o aplicación móvil** con una VPS que ejecute **JOIF Cloud**, permitiendo la creación, edición, control de cuota, revocación, validación y administración automatizada de usuarios SSH y cuentas HWID.

---

## 📌 Tabla de Contenidos
1. [Arquitectura y Requisitos](#-arquitectura-y-requisitos)
2. [Instalación y Puesta en Marcha en la VPS](#-instalación-y-puesta-en-marcha-en-la-vps)
3. [Seguridad, CORS y Modos de Operación](#-seguridad-cors-y-modos-de-operación)
4. [Autenticación (API Key y JWT)](#-autenticación-api-key-y-jwt)
5. [Referencia de Endpoints](#-referencia-de-endpoints)
   - [1. Autenticación del Panel (`POST /api/auth/login` y `/change-password`)](#1-autenticación-del-panel-post-apiauthlogin-y-change-password)
   - [2. Crear Usuario (`POST /api/users`)](#2-crear-usuario-post-apiusers)
   - [3. Listar Todos los Usuarios (`GET /api/users`)](#3-listar-todos-los-usuarios-get-apiusers)
   - [4. Actualizar / Renovar / Cuota (`PATCH /api/users/:username`)](#4-actualizar--renovar--cuota-patch-apiusersusername)
   - [5. Suspender / Revocar Usuario (`POST /api/users/:username/revoke`)](#5-suspender--revocar-usuario-post-apiusersusernamerevoke)
   - [6. Reactivar Usuario (`POST /api/users/:username/unlock`)](#6-reactivar-usuario-post-apiusersusernameunlock)
   - [7. Eliminar Usuario Definitivamente (`DELETE /api/users/:username`)](#7-eliminar-usuario-definitivamente-delete-apiusersusername)
   - [8. Eliminar Todos los Usuarios (`DELETE /api/users`)](#8-eliminar-todos-los-usuarios-delete-apiusers)
   - [9. Purgar Cuentas Demo Vencidas (`POST /api/users/purge-demos`)](#9-purgar-cuentas-demo-vencidas-post-apiuserspurge-demos)
   - [10. Generar Perfil Cifrado JOIF (`POST /api/users/:username/config`)](#10-generar-perfil-cifrado-joif-post-apiusersusernameconfig)
   - [11. Estado y Telemetría del Nodo (`GET /api/system/status`)](#11-estado-y-telemetría-del-nodo-get-apisystemstatus)
   - [12. CheckUser API Individual (`GET /api/check/:id` y `/checkUser`)](#12-checkuser-api-individual-get-apicheckid-y-checkuser)
   - [13. CheckUser Global (`GET /check` y `GET /api/check`)](#13-checkuser-global-get-check-y-get-apicheck)
   - [14. Healthcheck Público (`GET /health` y `GET /api/health`)](#14-healthcheck-público-get-health-y-get-apihealth)
6. [Ejemplos de Integración (Solo Backend)](#-ejemplos-de-integración-solo-backend)
   - [Ejemplo en PHP (cURL)](#-ejemplo-en-php-curl)
   - [Ejemplo en JavaScript (Node.js Backend / Bot)](#-ejemplo-en-javascript-nodejs-backend--bot)
   - [Ejemplo en Python (Requests)](#-ejemplo-en-python-requests)
   - [Ejemplo en cURL (Bash)](#-ejemplo-en-curl-bash)
7. [Códigos de Respuesta HTTP](#-códigos-de-respuesta-http)
8. [Bot de Administración de Telegram (`joif-telegram`)](#-bot-de-administración-de-telegram-joif-telegram)

---

## 🌐 Arquitectura y Requisitos

* **Puerto por defecto de la API:** `3000` (TCP).
* **Base de datos:** SQLite local transaccional en modo WAL con permisos `0600` ubicada en **`/root/joif-core/database.sqlite`**.
* **Sincronización Linux:** Cada usuario activo se aprovisiona en Linux con shell `/bin/false` (y grupo `joif_tunnels` si existe), contraseña en `/etc/shadow` (`chpasswd` / `chpasswd -e`), expiración con `chage -E` y reconciliación en tiempo real cada 15 segundos por `account-reconciler.js` usando `expires_at_ms` y `data_limit_bytes`.
* **Control de tráfico y cuota:** El colector de tráfico (`trafficCollector`) contabiliza consumo real por sesión (`bytes_used`) y bloquea la cuenta como `quota_exhausted` cuando `data_limit_bytes > 0 && bytes_used >= data_limit_bytes`.

---

## 🚀 Instalación y Puesta en Marcha en la VPS

### 1. Instalación en nueva VPS (Ubuntu 22.04/24.04/26.04 LTS o Debian compatible con Node.js ≥ 20 LTS):
```bash
curl -fsSL https://raw.githubusercontent.com/manuel3200/joif-script/main/setup -o setup && chmod +x setup && ./setup
```

### 2. Generación automática de API Key y `.env`:
El archivo de variables de entorno vive en:
```bash
/root/joif-core/.env
```

Durante la instalación, el script **`setup` genera automáticamente una clave criptográfica única y aleatoria** (`API_KEY` y `NODE_API_SECRET` mediante `openssl rand -hex 24`) con permisos `chmod 600`. **No existe ninguna clave estática predeterminada.**

Ejemplo de `/root/joif-core/.env` (usando el marcador `<TU_API_KEY>`):
```env
PORT=3000
API_KEY=<TU_API_KEY>
NODE_API_SECRET=<TU_API_KEY>

# Opcional: si SESSION_SECRET no se define (mín. 32 chars), el backend genera /root/joif-core/.session-secret
# SESSION_SECRET=<SECRETO_ALEATORIO_32_CHARS_MIN>

# Opcional: clave AES-256 para sobres .joif (32 bytes UTF-8 o 64 caracteres hex)
# JOIF_CONFIG_KEY=

# HighWaterMark de sockets TCP en joif-proxy (4096..1048576, default 32768)
PROXY_HIGH_WATER_MARK=32768

# Bot de Telegram (TELEGRAM_ADMIN_USER_ID obligatorio si TELEGRAM_ADMIN_ID es grupo negativo)
# TELEGRAM_BOT_TOKEN=
# TELEGRAM_ADMIN_ID=
# TELEGRAM_ADMIN_USER_ID=
```

> 💡 **Consultar o rotar tu clave:** Puedes leer la clave generada de tu VPS con `grep '^API_KEY=' /root/joif-core/.env`. Si modificas `.env`, reinicia el servicio:
> ```bash
> systemctl restart joif
> ```

---

## 🔐 Seguridad, CORS y Modos de Operación

### Política Exacta de CORS (`*`)
En `server.js`, el middleware `cors()` (`Access-Control-Allow-Origin: *`) está habilitado **únicamente** en los prefijos de rutas públicas/CheckUser:
* `/health`, `/api/health`
* `/check`, `/api/check`
* `/checkUser`, `/api/checkUser`

**No está habilitado CORS** en rutas administrativas (`/api/users*`, `/api/system/status`, `/api/auth/*`) ni en el panel web local. Además, aunque `/check` y `/api/check` (listado global) están montados bajo ese prefijo, siguen exigiendo autenticación obligatoria (`x-api-key` o `Authorization: Bearer <jwt>`).

### Advertencia Crítica sobre Frontend / Navegador
* **Nunca incluyas `x-api-key` en JavaScript de navegador o frontend público** (`Vue`, `React`, `HTML/JS` cliente). Cualquier visitante podría extraer la clave y administrar el nodo.
* Toda integración web que use `x-api-key` debe ejecutarse **exclusivamente del lado del servidor** (backend PHP, Node.js, Python, Worker privado). Los clientes móviles y navegadores públicos solo deben consumir sin secreto los endpoints CheckUser individuales (`/check/:id`, `/checkUser`) o `/health`.

### Modo `STANDALONE` vs Modo `MANAGED` (Auspex Sync)
1. **Modo `STANDALONE`** (sin `AUSPEX_SYNC_URL` / `AUSPEX_NODE_TOKEN` en `.env`):
   * El backend escucha en `0.0.0.0:3000` (HTTP) y sirve el Panel Web local en `/` y `/panel/`.
   * **Seguridad en red no confiable:** dado que el servicio nativo en `:3000` habla HTTP sin cifrado, en redes públicas o no confiables **debes anteponer un reverse proxy TLS (HTTPS con Nginx/Caddy/Cloudflare) o conectarte mediante túnel SSH** (`ssh -L 3000:127.0.0.1:3000 root@<IP_VPS>`) antes de transmitir `x-api-key` o tokens JWT.
2. **Modo `MANAGED`** (con `AUSPEX_SYNC_URL` y `AUSPEX_NODE_TOKEN` configurados):
   * El backend escucha únicamente en **`127.0.0.1:3000`** (salvo `BIND_HOST`), y el firewall cierra el puerto externo `3000`.
   * Las cuentas se sincronizan desde la central vía **Auspex WSS TLS** (`auspex-client.js`).
   * El panel web local (`/`, `/panel`, `/login.html`, `/index.html`, `/change-password.html`) devuelve **`403 Forbidden`**.
   * El proxy de puerto `80` (`proxy.js`) bloquea con `403` todas las rutas `/api/*`, `/panel*` y `/check` global, reenviando únicamente `/health`, `/api/health`, `/check/:id`, `/api/check/:id`, `/checkUser*` y `/api/checkUser*`.
   * Todas las rutas de mutación local de usuarios (`/api/users*` con `POST`, `PATCH`, `DELETE /api/users/:username`, `/revoke`, `/unlock`, `/purge-demos`, `/config`) responden **`403 Forbidden`** (`GET /api/users`, `GET /api/system/status` y `GET /check` permanecen operativos en `127.0.0.1:3000` para telemetría local).

---

## 🔑 Autenticación (API Key y JWT)

Todas las rutas administrativas (`/api/users*`, `/api/system/status`, `/api/auth/change-password`) y el listado global (`GET /check`, `GET /api/check`) exigen autenticación mediante `authMiddleware`:

### Método 1: Header `x-api-key` (Recomendado para Backends, Bots y CLI)
```http
x-api-key: <TU_API_KEY>
Content-Type: application/json
```

### Método 2: JWT Bearer Token (Panel Web y Sesiones Administrativas)
1. Solicita un token en `POST /api/auth/login` con `{ "username": "admin", "password": "..." }`.
2. Si es el primer arranque (`needsChange: true`), cambia la contraseña temporal mediante `POST /api/auth/change-password` antes de operar.
3. Envía el token en cada petición:
```http
Authorization: Bearer <TOKEN_JWT>
Content-Type: application/json
```

---

## 📡 Referencia de Endpoints

### 1. Autenticación del Panel (`POST /api/auth/login` y `/change-password`)
* **`POST /api/auth/login`**:
  * **Acceso:** Público con rate-limit (`12` intentos cada `15` minutos por IP; responde `429` con cabecera `Retry-After`).
  * **Body:** `{ "username": "admin", "password": "<PASSWORD>" }`
  * **Respuesta (`200 OK`):** `{ "token": "<JWT_12H>", "needsChange": false }`
    * En la primera ejecución, `db.js` crea un usuario `admin` con contraseña temporal aleatoria impresa en los logs de `joif.service` y devuelve `needsChange: true`. Mientras `pwdChangeRequired: true` esté activo, cualquier ruta operativa devuelve `403`.
* **`POST /api/auth/change-password`** (requiere `Bearer <JWT>` o `x-api-key`):
  * **Body:** `{ "newPassword": "<MIN_12_MAX_256_CHARS>" }`
  * **Respuesta (`200 OK`):** `{ "success": true, "token": "<NUEVO_JWT_12H>" }` (invalida el token temporal previo).

---

### 2. Crear Usuario (`POST /api/users`)
Crea una cuenta en SQLite (`/root/joif-core/database.sqlite`) y la registra de forma atómica y serializada en Linux (`useradd`, `chpasswd`/`chpasswd -e`, `chage`). Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users` *(en `STANDALONE`; usar HTTPS o túnel SSH en red no confiable)*
* **Método:** `POST`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`), `Content-Type: application/json`

#### Modo A: Cuenta Estándar (Usuario y Contraseña SSH)
```json
{
  "username": "usuario_prueba",
  "password": "Password123*",
  "expiration_date": "2027-12-31T23:59:59Z",
  "max_connections": 2,
  "data_limit_gb": 10.5,
  "alias": "Juan Pérez"
}
```

#### Modo B: Cuenta por HWID (Para HTTP Custom / Epro / JOIF App)
> 📱 *El HWID se usa como identificador del dispositivo. Si tiene 1 a 32 caracteres válidos (`^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$`), se crea el usuario Linux con ese HWID usando `--badname`; si supera 32 caracteres (hasta 128), el servidor deriva un nombre Linux determinístico `h_<24hex>` y conserva el `hwid` completo en la base de datos.*
```json
{
  "hwid": "7CBE2AB08B4497B7908779AE4614BFBB",
  "expires_at_ms": 1830297599000,
  "max_connections": 1,
  "data_limit_gb": 5,
  "alias": "Cliente Móvil 01"
}
```

#### Parámetros del Body:
| Campo | Tipo | Obligatorio | Descripción |
| :--- | :--- | :--- | :--- |
| `username` | String | Sí (en Modo A) | Nombre Linux (`^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$`). Rechaza usuarios reservados o con shell interactivo del SO (`403`). |
| `password` | String | Sí (en Modo A) | Contraseña SSH (1-256 caracteres, sin `\r`, `\n`, `\0` ni `:`). Alternativa: `pass_sha512` con hash `$6$...`. |
| `pass_sha512` | String | No | Hash Linux SHA-512 (`$6$...`) aplicado con `chpasswd -e` en lugar de `password` en texto plano. |
| `hwid` | String | Sí (en Modo B) | Identificador de hardware (`1-128` chars `^[A-Za-z0-9_-]+$`). Actúa como usuario y clave en clientes HWID. |
| `expiration_date` | String | Sí (si no hay `expires_at_ms`) | Fecha futura en formato ISO 8601 (`YYYY-MM-DD` o `YYYY-MM-DDTHH:mm:ssZ`). |
| `expires_at_ms` | Number | No (alternativo a `expiration_date`) | Timestamp Unix futuro en milisegundos (`> Date.now()`). Si se envía como número finito, tiene precedencia sobre `expiration_date`. |
| `max_connections` | Integer | No (default: `1`) | Límite de sesiones simultáneas (`1` a `100`). |
| `alias` | String | No | Etiqueta descriptiva del cliente (acepta `client_name` como fallback). |
| `data_limit_gb` | Number | No (default: `0`) | Cuota de datos en GB (`0` = ilimitado, hasta `100000`, admite decimales como `10.5`). |
| `data_limit_bytes` | Number | No (default: `0`) | Cuota de datos en bytes (`0` a `100 TB`). Si se envía no vacío, tiene prioridad sobre `data_limit_gb`. |

#### Respuesta Exitosa (`201 Created`):
```json
{
  "message": "Usuario creado con éxito",
  "id": 1,
  "username": "usuario_prueba",
  "alias": "Juan Pérez",
  "data_limit_bytes": 11274289152
}
```

#### Errores Posibles:
* `400 Bad Request`: Parámetros inválidos, fecha pasada/inválida o cuota fuera de rango.
* `403 Forbidden`: Usuario reservado por el sistema operativo, modo `MANAGED` activo o `pwdChangeRequired`.
* `409 Conflict`: `{"error": "La cuenta ya existe."}` (comprobación case-insensitive por `username` o `hwid`).
* `500 Internal Server Error`: `{"error": "Error interno del servidor.", "code": "ERR-XXXXXX"}`.

---

### 3. Listar Todos los Usuarios (`GET /api/users`)
Vuelca los deltas recientes de tráfico a SQLite y devuelve todas las cuentas registradas enriquecidas con consumo y conexiones activas en vivo.

* **URL:** `http://<IP_VPS>:3000/api/users`
* **Método:** `GET`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Respuesta Exitosa (`200 OK`):
```json
[
  {
    "id": 1,
    "username": "usuario_prueba",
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
    "time_online": "0:24:10"
  },
  {
    "id": 2,
    "username": "7CBE2AB08B4497B7908779AE4614BFBB",
    "expiration_date": "2027-12-31T23:59:59.000Z",
    "hwid": "7CBE2AB08B4497B7908779AE4614BFBB",
    "alias": "Cliente Móvil 01",
    "max_connections": 1,
    "bytes_used": 5368709120,
    "data_limit_bytes": 5368709120,
    "status": "quota_exhausted",
    "created_at": "2026-11-07T03:35:00.000Z",
    "gb_used": "5.00 GB",
    "limit_data": "5.00 GB",
    "active_connections": 0,
    "time_online": "0:00:00"
  }
]
```

#### Campos de cada elemento:
| Campo | Tipo | Descripción |
| :--- | :--- | :--- |
| `id` | Integer | ID interno de la fila en SQLite. |
| `username` | String | Nombre de usuario Linux de la cuenta. |
| `expiration_date` | String | Fecha de vencimiento en formato ISO 8601 UTC. |
| `hwid` | String \| null | HWID asociado (si aplica). |
| `alias` | String \| null | Nombre descriptivo del cliente. |
| `max_connections` | Integer | Límite de conexiones simultáneas. |
| `bytes_used` | Number | Bytes consumidos acumulados. |
| `data_limit_bytes` | Number | Cuota máxima en bytes (`0` = ilimitado). |
| `status` | String | Estado actual: `"active"`, `"revoked"`, `"expired"` o `"quota_exhausted"`. |
| `created_at` | String | Fecha de creación en SQLite. |
| `gb_used` | String | Consumo formateado legible (ej. `"512.00 MB"`, `"5.00 GB"`). |
| `limit_data` | String | Límite formateado (`"Ilimitado"` o `"10.00 GB"`). |
| `active_connections` | Integer | Sesiones SSH/Dropbear activas en este instante. |
| `time_online` | String | Tiempo de la sesión más larga (`"H:MM:SS"` o `"0:00:00"`). |

---

### 4. Actualizar / Renovar / Cuota (`PATCH /api/users/:username`)
Actualiza propiedades de una cuenta existente, renueva su vigencia, modifica su cuota o reinicia el tráfico consumido. También disponible mediante `POST /api/users/:username/update`. Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users/:username`
  * `:username` busca coincidencia exacta insensible a mayúsculas (`COLLATE NOCASE`) por `username` o `hwid` (no por `alias`).
* **Método:** `PATCH` (o `POST /api/users/:username/update`)
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`), `Content-Type: application/json`

#### Parámetros del Body (enviar al menos uno):
| Campo | Tipo | Descripción |
| :--- | :--- | :--- |
| `add_days` | Integer | Suma o resta días (`-3650..3650`, distinto de `0`) tomando como base `max(expiration_date, ahora)`. |
| `set_days` | Integer | Fija una nueva expiración a `ahora + set_days` días (`1..3650`). |
| `expiration_date` | String | Fecha explícita ISO 8601 (`YYYY-MM-DD` o `YYYY-MM-DDTHH:mm:ssZ`). |
| `max_connections` | Integer | Nuevo límite de conexiones simultáneas (`1..100`). |
| `alias` | String | Nueva etiqueta descriptiva (`1..64` caracteres). |
| `password` | String | Nueva contraseña SSH (`1..256` caracteres) o hash SHA-512 `$6$...`. |
| `hwid` | String | Nuevo HWID (`1..128` chars `^[A-Za-z0-9_-]+$`). Renombra el usuario Linux (`usermod -l`), actualiza clave y valida unicidad `COLLATE NOCASE` (`409` si existe). |
| `data_limit_gb` | Number | Nueva cuota de datos en GB (`0..100000`; `0` = ilimitado). |
| `data_limit_bytes` | Number | Nueva cuota en bytes (`0..100 TB`; prioridad sobre `data_limit_gb`). |
| `reset_traffic` | Boolean | Si es `true`, reinicia `bytes_used` a `0`. |

> 🔒 **Comportamiento con cuentas `quota_exhausted`, `expired` y `revoked` + rollback Linux:**
> * Renovar únicamente la fecha (`add_days`, `set_days`, `expiration_date`) **no** reactiva una cuenta cuya cuota siga agotada (`data_limit_bytes > 0 && bytes_used >= data_limit_bytes`); conservará `status: "quota_exhausted"` y el bloqueo en Linux.
> * Si la fecha resultante es futura y la cuota queda disponible (`data_limit_bytes === 0 || bytes_used < data_limit_bytes`), se desbloquea automáticamente en Linux (`usermod -U`) y pasa a `status: "active"` cuando la cuenta estaba en `quota_exhausted` (por ejemplo tras `reset_traffic: true` o ampliar `data_limit_gb`/`data_limit_bytes`) o cuando estaba `expired` y se renueva su fecha. Las cuentas `revoked` permanecen revocadas hasta llamar explícitamente a `POST /api/users/:username/unlock`.
> * Si ocurre un fallo en Linux o en la escritura SQLite tras renombrar o cambiar contraseña, el backend ejecuta un **rollback compensatorio** en Linux antes de responder `500`.

#### Respuesta Exitosa (`200 OK`):
```json
{
  "message": "Cuenta actualizada con éxito.",
  "user": {
    "id": 1,
    "username": "usuario_prueba",
    "hwid": null,
    "alias": "Juan Pérez",
    "max_connections": 2,
    "expiration_date": "2027-01-30T23:59:59.000Z",
    "expires_at_ms": 1801353599000,
    "data_limit_bytes": 21474836480,
    "status": "active"
  }
}
```

---

### 5. Suspender / Revocar Usuario (`POST /api/users/:username/revoke`)
Bloquea la contraseña en Linux (`usermod -L`), expira la cuenta (`chage -E 0`), termina sus sesiones SSH activas (`pkill -KILL -u <user>`) y cambia su estado a `revoked`. Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users/:username/revoke` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Método:** `POST`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Respuesta Exitosa (`200 OK`):
```json
{
  "message": "Cuenta revocada."
}
```

---

### 6. Reactivar Usuario (`POST /api/users/:username/unlock`)
Reactiva una cuenta suspendida (`usermod -U`, `chage -E`, limpia bloqueos multilogin y pasa `status` a `active`). Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users/:username/unlock` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Método:** `POST`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Validaciones y Comportamiento de Cuota Agotada:
* **Cuenta vencida:** si `expires_at_ms` (o `expiration_date`) ya expiró, responde **`400 Bad Request`**:
  ```json
  { "error": "La cuenta está vencida; renueva su fecha antes de desbloquearla." }
  ```
* **Cuota agotada (`quota_exhausted`):** si `data_limit_bytes > 0 && bytes_used >= data_limit_bytes`, el endpoint **bloquea la reactivación con HTTP `400 Bad Request`** sin desbloquear Linux ni cambiar `status` a `active`:
  ```json
  { "error": "La cuenta alcanzó su límite de datos; reinicia el tráfico o amplía la cuota antes de reactivarla." }
  ```
  Para reactivar una cuenta sobre cuota, primero debes enviar `PATCH /api/users/:username` con `reset_traffic: true` y/o un `data_limit_gb` / `data_limit_bytes` superior al consumo actual (o `0` para ilimitado).
* **Comportamiento en el Panel Web (`public/index.html`):** para cuentas con `status === "quota_exhausted"`, la tabla de usuarios reemplaza el botón `Reactivar` por **`Ampliar / Reset`**, abriendo directamente el modal de edición (`PATCH`).

#### Respuesta Exitosa (`200 OK`):
```json
{
  "message": "Cuenta reactivada con éxito."
}
```

---

### 7. Eliminar Usuario Definitivamente (`DELETE /api/users/:username`)
Expulsa los procesos activos del usuario (`pkill -KILL -u`), elimina el usuario de Linux (`userdel -f`) y borra su registro de SQLite. Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users/:username` (`:username` busca por `username` o `hwid` `COLLATE NOCASE`).
* **Método:** `DELETE`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Respuesta Exitosa (`200 OK`):
```json
{
  "message": "Usuario eliminado con éxito."
}
```

---

### 8. Eliminar Todos los Usuarios (`DELETE /api/users`)
Elimina todas las cuentas del sistema Linux y vacía la tabla `users` en SQLite.

* **URL:** `http://<IP_VPS>:3000/api/users`
* **Método:** `DELETE`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)
  * **En modo `MANAGED`:** exige además cabeceras HMAC firmadas con `AUSPEX_NODE_TOKEN` (`x-auspex-timestamp` y `x-auspex-signature` sobre `${ts}.DELETE /api/users`); sin firma válida responde `403`.

#### Respuesta Exitosa (`200 OK`):
```json
{
  "message": "Todos los usuarios han sido eliminados por completo."
}
```

---

### 9. Purgar Cuentas Demo Vencidas (`POST /api/users/purge-demos`)
Elimina cuentas `demo*` vencidas que superaron el periodo de gracia. Bloqueado con `403` en modo `MANAGED`.

* **URL:** `http://<IP_VPS>:3000/api/users/purge-demos`
* **Método:** `POST`
* **Body opcional:** `{ "grace_hours": 0 }` (default `24` horas; `0` purga todas las cuentas demo ya vencidas).
* **Respuesta (`200 OK`):** `{ "message": "Purga completada: N cuentas Demo eliminadas.", "purged": N, "errors": 0, "users": [...] }`

---

### 10. Generar Perfil Cifrado JOIF (`POST /api/users/:username/config`)
Genera el sobre cifrado AES-256-GCM (`JOIF_VPN_V1:...`) con cabecera `Cache-Control: no-store`. Bloqueado con `403` en modo `MANAGED`, y rechaza con `400` cuentas sincronizadas con contraseña hash `$6$`.

* **URL:** `http://<IP_VPS>:3000/api/users/:username/config`
* **Método:** `POST`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)
* **Body:** `{ "host": "vpn.ejemplo.com" }` (hostname o IP válido `^[A-Za-z0-9.-]+$`, máx. 253 chars)
* **Respuesta (`200 OK`):** `{ "data": "JOIF_VPN_V1:..." }`

---

### 11. Estado y Telemetría del Nodo (`GET /api/system/status`)
Devuelve telemetría real del host, conteo de usuarios por estado y estado de los servicios `systemd` / kernel (sondeos OS cacheados por 5 segundos).

* **URL:** `http://<IP_VPS>:3000/api/system/status`
* **Método:** `GET`
* **Headers:** `x-api-key: <TU_API_KEY>` (o `Authorization: Bearer <TOKEN_JWT>`)

#### Respuesta Exitosa (`200 OK`):
```json
{
  "hostname": "vps-br-01",
  "os": "Ubuntu 24.04.1 LTS",
  "arch": "x64",
  "uptime_sec": 86400,
  "cpu_cores": 2,
  "load_avg": [0.15, 0.12, 0.08],
  "ram_total_mb": 2048,
  "ram_used_mb": 420,
  "ram_free_mb": 1628,
  "ram_percent": 20.5,
  "port": 3000,
  "total_users": 25,
  "active_users": 20,
  "expired_users": 2,
  "revoked_users": 1,
  "quota_exhausted_users": 2,
  "online_connections": 7,
  "total_bytes_used": 10737418240,
  "total_gb_used": "10.00 GB",
  "services": {
    "ssh": true,
    "joif_api": true,
    "ws_proxy": true,
    "stunnel": true,
    "badvpn_7300": true,
    "badvpn_7200": false,
    "limitador": true,
    "bbr": true,
    "smartdns": false,
    "firewall": true
  }
}
```

---

### 12. CheckUser API Individual (`GET /api/check/:id` y `/checkUser`)
Endpoint público con **`CORS (*)`** y rate-limit (`180` req/min por IP; `429` + `Retry-After`) compatible con **SSHPLUS, MiVPNApp, DTunnel, HTTP Custom, Conecta4G y GLTunnel**. En modo `MANAGED`, también es accesible a través del puerto `80` (`proxy.js`).

* **Rutas equivalentes:**
  * `GET /check/:id`, `GET /api/check/:id`, `GET /checkUser/:id`, `GET /checkuser/:id`
  * `GET /checkUser?user=<id>` (también `?username=` o `?id=`)
  * `POST /checkUser`, `POST /api/checkUser`, `POST /checkuser`, `POST /api/checkuser` (enviando `user`, `username` o `id` en JSON/query)
  * `:id` puede ser el `username` o el `hwid` (en multi-asiento por HWID selecciona prioritariamente la cuenta activa con mayor vigencia).
* **Autenticación:** No requerida (acceso público para la app cliente).

#### Respuesta Exitosa (`200 OK`):
```json
{
  "count_connections": 1,
  "expiration_date": "31/12/2026",
  "expiration_days": 54,
  "expires_at_ms": 1798761599000,
  "limit_connections": 1,
  "time_online": "0:14:22",
  "username": "usuario_prueba",
  "uuid": null,
  "bytes_used": 104857600,
  "gb_used": "100.00 MB",
  "data_used": "100.00 MB",
  "limit_bytes": 10737418240,
  "limit_data": "10.00 GB"
}
```

#### Respuestas de Estado y Error:
* `200 OK`: Cuenta activa, vigente y con cuota disponible.
* `400 Bad Request`: `{"error": "Usuario requerido"}`.
* `403 Forbidden`:
  * **Cuota agotada (`quota_exhausted`):**
    ```json
    {
      "error": "Cuota de datos agotada",
      "status": "quota_exhausted",
      "username": "usuario_prueba",
      "bytes_used": 10737418240,
      "limit_bytes": 10737418240,
      "gb_used": "10.00 GB",
      "limit_data": "10.00 GB"
    }
    ```
  * **Bloqueo temporal por multilogin (`multilogin_locked`):**
    ```json
    {
      "error": "Sesión bloqueada temporalmente por multilogin.",
      "status": "multilogin_locked",
      "username": "usuario_prueba"
    }
    ```
  * **Cuenta vencida o revocada:** `{"error": "Cuenta vencida o revocada."}`
* `404 Not Found`: `{"error": "Usuario no encontrado"}`
* `429 Too Many Requests`: `{"error": "Demasiadas consultas. Intenta en unos segundos."}`

---

### 13. CheckUser Global (`GET /check` y `GET /api/check`)
Devuelve un array simple con los `username` de las cuentas activas y vigentes (`expires_at_ms > Date.now()`, o fallback con `expiration_date`).

* **URL:** `http://<IP_VPS>:3000/check` (o `/api/check`)
* **Método:** `GET`
* **Autenticación:** **Obligatoria** (`x-api-key: <TU_API_KEY>` o `Authorization: Bearer <TOKEN_JWT>`) para evitar enumeración pública de usuarios.
* **CORS / Red:** Aunque el prefijo incluye `CORS (*)`, rechaza con `401`/`403` si no se envía credencial válida. En modo `MANAGED`, `proxy.js` además bloquea `/check` y `/api/check` en el puerto `80` con `403`.

#### Respuesta Exitosa (`200 OK`):
```json
["usuario_prueba", "7CBE2AB08B4497B7908779AE4614BFBB"]
```

---

### 14. Healthcheck Público (`GET /health` y `GET /api/health`)
Endpoint público con **`CORS (*)`**, caché de 5 segundos y deduplicación *single-flight* para monitoreo de carga y conectividad.

* **URL:** `http://<IP_VPS>:3000/health` (o `http://<IP_VPS>/health` vía puerto `80`)
* **Método:** `GET`
* **Autenticación:** No requerida.

#### Respuesta Exitosa (`200 OK`):
```json
{
  "status": "ok",
  "service": "joif-checkuser",
  "port": 3000,
  "online_connections": 12,
  "max_capacity": 100,
  "load_percent": 12,
  "load_level": "low",
  "smartdns_ar": false
}
```

---

## 💻 Ejemplos de Integración (Solo Backend)

> ⚠️ **Regla de Seguridad:** Todos los ejemplos que utilizan `x-api-key` deben ejecutarse **únicamente en servidores/backends privados o scripts CLI**, jamás en código JavaScript enviado al navegador. En modo `STANDALONE` sobre Internet, utiliza HTTPS mediante reverse proxy TLS o un túnel SSH.

### 🐘 Ejemplo en PHP (cURL)
Ideal para WordPress, WHMCS, Laravel o backends PHP propios:

```php
<?php
function crearUsuarioJOIF($baseUrl, $apiKey, $username, $password, $diasValidez, $limiteConexiones = 1, $dataLimitGb = 0, $alias = '') {
    $url = rtrim($baseUrl, '/') . '/api/users';
    $fechaExpiracion = date('Y-m-d\TH:i:s\Z', strtotime("+{$diasValidez} days"));

    $payload = json_encode([
        'username' => $username,
        'password' => $password,
        'expiration_date' => $fechaExpiracion,
        'max_connections' => (int)$limiteConexiones,
        'data_limit_gb' => (float)$dataLimitGb,
        'alias' => $alias ?: $username
    ]);

    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        "x-api-key: {$apiKey}",
        "Content-Type: application/json"
    ]);
    curl_setopt($ch, CURLOPT_TIMEOUT, 10);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    return [
        'status' => $httpCode,
        'data' => json_decode($response, true)
    ];
}

// Ejemplo de uso en backend (leer $apiKey desde variable de entorno o secreto seguro):
$apiKey = getenv('JOIF_API_KEY') ?: '<TU_API_KEY>';
$resultado = crearUsuarioJOIF('https://nodo1.tudominio.com', $apiKey, 'cliente_vip', 'ClaveSegura2026', 30, 1, 10.5, 'Carlos M.');
if ($resultado['status'] === 201) {
    echo "Usuario creado con éxito en la VPS!";
} else {
    echo "Error: " . json_encode($resultado['data']);
}
?>
```

---

### 🟨 Ejemplo en JavaScript (Node.js Backend / Bot)
Exclusivo para **Node.js del lado del servidor** (Bots de Telegram/Discord, API BFF, Workers privados). **Nunca incluyas `x-api-key` en JavaScript de navegador/frontend público.**

```javascript
// Ejecutar únicamente en backend Node.js (nunca en navegador/frontend público)
async function crearUsuario(baseUrl, apiKey, { username, password, hwid, dias = 30, maxConnections = 1, dataLimitGb = 0, alias }) {
  const url = `${baseUrl.replace(/\/$/, '')}/api/users`;
  const expiresAtMs = Date.now() + dias * 86400 * 1000;

  const body = {
    expires_at_ms: expiresAtMs,
    max_connections: maxConnections,
    data_limit_gb: dataLimitGb,
    alias: alias || username || hwid
  };

  if (hwid) {
    body.hwid = hwid;
  } else {
    body.username = username;
    body.password = password;
  }

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'x-api-key': apiKey,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(body)
  });

  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Error al conectar con la VPS');
  return data;
}

// Ejemplo de uso en servidor Node.js:
// crearUsuario('http://127.0.0.1:3000', process.env.JOIF_API_KEY || '<TU_API_KEY>', {
//   username: 'juan2026',
//   password: 'secretpassword',
//   dias: 30,
//   dataLimitGb: 10
// }).then(console.log).catch(console.error);
```

---

### 🐍 Ejemplo en Python (Requests)
Ideal para scripts de automatización o backends en Python:

```python
import os
import requests
from datetime import datetime, timedelta, timezone

def crear_usuario(base_url, api_key, username, password, dias=30, data_limit_gb=0, alias=None):
    url = f"{base_url.rstrip('/')}/api/users"
    exp_date = (datetime.now(timezone.utc) + timedelta(days=dias)).strftime('%Y-%m-%dT%H:%M:%SZ')

    headers = {
        "x-api-key": api_key,
        "Content-Type": "application/json"
    }

    payload = {
        "username": username,
        "password": password,
        "expiration_date": exp_date,
        "max_connections": 1,
        "data_limit_gb": data_limit_gb,
        "alias": alias or username
    }

    res = requests.post(url, json=payload, headers=headers, timeout=10)
    return res.status_code, res.json()

# Ejemplo de uso:
# code, resp = crear_usuario('http://127.0.0.1:3000', os.getenv('JOIF_API_KEY', '<TU_API_KEY>'), 'pedro1', 'Pass456', 30, 10.5)
# print(code, resp)
```

---

### 💻 Ejemplo en cURL (Bash)
Pruébalo localmente en el nodo (`127.0.0.1:3000`), vía túnel SSH o mediante tu reverse proxy TLS:

```bash
# Crear usuario estándar con límite de 10.5 GB
curl -X POST http://127.0.0.1:3000/api/users \
  -H "x-api-key: <TU_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "usuario_terminal",
    "password": "MiPassword999",
    "expiration_date": "2027-12-31T23:59:59Z",
    "max_connections": 1,
    "data_limit_gb": 10.5,
    "alias": "Prueba cURL"
  }'

# Consultar usuarios con consumo y sesiones en vivo
curl -X GET http://127.0.0.1:3000/api/users \
  -H "x-api-key: <TU_API_KEY>"

# Ampliar cuota o reiniciar tráfico vía PATCH (reactiva si estaba quota_exhausted y vigente)
curl -X PATCH http://127.0.0.1:3000/api/users/usuario_terminal \
  -H "x-api-key: <TU_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"data_limit_gb": 20, "reset_traffic": true}'

# Intentar reactivar directamente (devolverá 400 si la cuota sigue agotada)
curl -X POST http://127.0.0.1:3000/api/users/usuario_terminal/unlock \
  -H "x-api-key: <TU_API_KEY>"

# CheckUser Global (requiere x-api-key o Bearer JWT)
curl -X GET http://127.0.0.1:3000/check \
  -H "x-api-key: <TU_API_KEY>"

# CheckUser individual público (sin autenticación)
curl http://<IP_VPS>:3000/check/usuario_terminal
```

---

## 🚦 Códigos de Respuesta HTTP

| Código | Significado | Descripción |
| :---: | :--- | :--- |
| **`200 OK`** | Petición exitosa | Consulta, actualización, revocación, reactivación o borrado completado. |
| **`201 Created`** | Creado | Usuario creado en SQLite (`/root/joif-core/database.sqlite`) y en Linux. |
| **`400 Bad Request`** | Datos inválidos / Cuota agotada | Faltan campos, JSON inválido, fecha pasada/inválida o `/unlock` sobre cuenta vencida / con cuota agotada. |
| **`401 Unauthorized`** | No autorizado | Falta la cabecera `x-api-key` o el token JWT en ruta protegida (incluyendo `GET /check`). |
| **`403 Forbidden`** | Prohibido / Vencido / MANAGED | Token inválido, `x-api-key` inválida, operación bloqueada en modo `MANAGED`, cuenta vencida/revocada/`quota_exhausted`/`multilogin_locked` o usuario OS reservado. |
| **`404 Not Found`** | No encontrado | El usuario o HWID solicitado no existe en la base de datos. |
| **`409 Conflict`** | Conflicto | El `username` o `hwid` ya está registrado (`COLLATE NOCASE`). |
| **`413 Payload Too Large`** | Cuerpo excedido | El body excede el límite de `100kb`. |
| **`429 Too Many Requests`** | Rate Limit excedido | Demasiados intentos en `/api/auth/login` o `/check*` (incluye cabecera `Retry-After`). |
| **`500 Server Error`** | Error interno | Error interno controlado (`{ "error": "Error interno del servidor.", "code": "ERR-XXXXXX" }`, sin filtrar *stack traces*). |

---

## 🤖 Bot de Administración de Telegram (`joif-telegram`)

Además de los clientes externos que consumen la API REST, **JOIF Cloud** incluye el servicio systemd `joif-telegram.service` (`telegram-bot.js`), que consume internamente la API local (`http://127.0.0.1:<PORT>` con `x-api-key`).

### Configuración en `/root/joif-core/.env` y Hardening `systemd`
* `TELEGRAM_BOT_TOKEN`: Token del bot emitido por `@BotFather`.
* `TELEGRAM_ADMIN_ID`: ID numérico del chat autorizado (positivo para chat privado; negativo para grupo/supergrupo).
* `TELEGRAM_ADMIN_USER_ID`: **Obligatorio en grupos/supergrupos (`TELEGRAM_ADMIN_ID < 0`) o chats no privados**. Acepta un ID numérico positivo o una lista separada por comas (`123456789,987654321`).
* **Unit `joif-telegram.service`:** Configurada con `Environment=NODE_ENV=production`, `Environment=NODE_OPTIONS=--max-old-space-size=96`, `MemoryHigh=96M` y `TimeoutStopSec=5` (en combinación con `AbortController` en `stop()` para abortar `getUpdates` al reiniciar y evitar `409 Conflict`).

### Seguridad *Fail-Closed* y Confirmación en 2 Pasos
* **Bloqueo anti-suplantación y reenvíos:** Tanto los mensajes como los `callback_query` de botones inline rechazan explícitamente mensajes enviados como canal/grupo anónimo (`sender_chat`), mensajes reenviados (`forward_origin`, `forward_date`, `forward_from`, `forward_from_chat`), envíos mediante bots inline (`via_bot`) y cuentas `is_bot: true`.
* **Protección de secretos y rate-limit:** Sanitiza `TELEGRAM_BOT_TOKEN`, patrones `bot<ID>:<TOKEN>` y `API_KEY` en todos los logs de error; aplica límite de `15` comandos/60s por usuario (y cooldown de `30s` en acciones sensibles), auditoría `[TG-BOT][AUDIT]` y soporte de hilos (`message_thread_id`) en grupos forum.
* **Confirmación en 2 pasos (`InlineKeyboard`):** Acciones críticas (`/purgar`, `/bloquear` y acciones rápidas sobre cuentas en `/usuario`) exigen pulsar `✅ Confirmar` / `❌ Cancelar`. El token inline tiene TTL de `60s`, es de un solo uso y solo acepta la pulsación del `from.id` que originó el comando.

### Comandos del Bot y Modo `STANDALONE` vs `MANAGED`
| Comando | Alcance | `STANDALONE` | `MANAGED` | Descripción |
| :--- | :--- | :---: | :---: | :--- |
| `/start`, `/help` | Lectura | ✅ | ✅ | Lista comandos y muestra el modo actual del nodo. |
| `/status` | Lectura | ✅ | ✅ | RAM, CPU/Load, usuarios, sesiones online, tráfico y servicios. |
| `/online` | Lectura | ✅ | ✅ | Lista hasta 30 cuentas conectadas (`active_connections > 0`). |
| `/usuario <user\|hwid>` (`/info`) | Lectura | ✅ | ✅ *(sin botones)* | Consulta estado, vigencia, conexiones y cuota por `username`, `hwid` o `alias`; en `STANDALONE` incluye botones rápidos (`+30d`, `Reset tráfico`, `Bloquear`/`Reactivar`). |
| `/por_vencer [horas]` | Lectura | ✅ | ✅ | Lista cuentas activas que expiran en las próximas `N` horas (`1..720`, default `48`). |
| `/demo [alias]` | Mutación | ✅ | 🔒 `Bloqueado` | Crea demo rápida de `6` horas (`2` conexiones). |
| `/crear <user> <dias> [conex] [gb]` | Mutación | ✅ | 🔒 `Bloqueado` | Crea cuenta SSH con clave aleatoria protegida con `<tg-spoiler>`. |
| `/renovar <user> <dias>` | Mutación | ✅ | 🔒 `Bloqueado` | Suma días de vigencia a una cuenta. |
| `/bloquear <user>` | Mutación (2 pasos) | ✅ | 🔒 `Bloqueado` | Revoca y desconecta al usuario previa confirmación inline. |
| `/desbloquear <user>` | Mutación | ✅ | 🔒 `Bloqueado` | Reactiva cuenta vigente dentro de cuota. |
| `/reset_trafico <user>` | Mutación | ✅ | 🔒 `Bloqueado` | Reinicia `bytes_used` a `0` (`PATCH` con `reset_traffic: true`). |
| `/purgar` | Mutación (2 pasos) | ✅ | 🔒 `Bloqueado` | Elimina cuentas demo vencidas previa confirmación inline. |
| `/backup` | Respaldo (cooldown 30s) | ✅ | 🔒 `Bloqueado` | Snapshot atómico `sqlite3 .backup` enviado como documento al chat/hilo autorizado. |

> 🔒 **En modo `MANAGED`:** tanto los comandos mutadores como los callbacks inline mutadores responden bloqueo redirigiendo a `@joif_auspex_ops_bot` o `panel.joif.net`, mientras los comandos de lectura y las alertas automáticas (**RAM ≥ 90%**, **SmartDNS failover/recuperación**, **caída/recuperación de `joif.service` vía `/health` tras 3 ciclos** y **disco `/` ≥ 90%**) siguen activos.

---
**JOIF Cloud © 2026 - Documentación de Integración Central**
