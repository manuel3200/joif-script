# 🐲 JOIF Cloud (v2.0) 💥

**JOIF Cloud** es un gestor de servidores y clústeres VPN/SSH de alto rendimiento, diseñado para arquitecturas distribuidas, automatización de protocolos (WebSocket SSH, BadVPN UDP-GW, Stunnel SSL), control de cuotas/tráfico y aprovisionamiento de usuarios mediante API REST, Panel Web integrado o sincronización centralizada con **Auspex Sync**.

---

## ⚡ Instalación en 1 Línea

En tu servidor VPS limpio (Ubuntu 22.04/24.04/26.04 LTS o Debian compatible con Node.js ≥ 20 LTS):

```bash
curl -fsSL https://raw.githubusercontent.com/manuel3200/joif-script/main/setup -o setup && chmod +x setup && ./setup
```

Una vez instalado, abre el panel TUI interactivo con:
```bash
menu
```

### Credenciales y Almacenamiento Generados por `setup`
* **Directorio base:** `/root/joif-core`
* **Base de datos SQLite:** `/root/joif-core/database.sqlite` (modo WAL, permisos `0600`).
* **Variables de entorno y API Key:** `/root/joif-core/.env` (`chmod 600`). El instalador (`setup`) genera automáticamente una **clave criptográfica única y aleatoria** (`API_KEY` y `NODE_API_SECRET`) para cada nodo — nunca utiliza claves estáticas predeterminadas. En los ejemplos de esta documentación se usa el marcador `<TU_API_KEY>`.

---

## 🚀 Características Principales

* ⚡ **WebSocket Proxy Optimizado (Puerto 80 → 22):**
  * Construido con Node.js `libuv`, TCP NoDelay, Keep-Alive cada 15s y soporte para `X-Real-Host` y `X-HWID`. En modo `MANAGED`, aísla el puerto 80 para permitir únicamente `/health*`, `/check/:id` y `/checkUser*`, bloqueando `/api/*` y `/panel`.
* 🎮 **BadVPN UDP-GW Nativo (Puertos 7300 y 7200):**
  * Servicios systemd independientes para juegos en línea y llamadas VoIP.
* 🔒 **Stunnel SSL / TLS (Puerto 443 → WS 80 / SSH 22):**
  * Certificados autofirmados automáticos y reenvío transparente de alta velocidad.
* 🌐 **API REST, Cuotas de Datos & CheckUser (Puerto 3000):**
  * Soporte de cuotas (`data_limit_gb`, `data_limit_bytes`, `bytes_used`, `gb_used`, estado `quota_exhausted`) y expiración exacta en milisegundos (`expires_at_ms`).
  * Compatible con clientes CheckUser (`HTTP Custom`, `SSHPLUS`, `DTunnel`, `Conecta4G`, `GLTunnel`).
* 🛡️ **Seguridad PAM & Linux Real:**
  * Cuentas registradas en Linux con shell `/bin/false`, `/etc/shadow` y `chage`.

---

## 🔐 Modos de Operación y Modelo de Seguridad

| Característica | Modo `STANDALONE` (Autónomo) | Modo `MANAGED` (Auspex Sync) |
| :--- | :--- | :--- |
| **Activación** | Sin `AUSPEX_SYNC_URL` / `AUSPEX_NODE_TOKEN` | Con `AUSPEX_SYNC_URL` y `AUSPEX_NODE_TOKEN` en `.env` |
| **Bind de la API** | `0.0.0.0:3000` (HTTP) | `127.0.0.1:3000` (puerto `3000` cerrado en firewall) |
| **Sincronización** | Gestión local vía API REST / Panel Web / Bot | Sincronización centralizada vía **Auspex WSS TLS** |
| **Panel Web Local** | Activo en `/` y `/panel/` | Deshabilitado (`403 Forbidden`) |
| **Mutaciones `/api/users*`** | Habilitadas con `x-api-key` o JWT | Bloqueadas localmente (`403 Forbidden`) |

> ⚠️ **Buenas Prácticas de Seguridad:**
> * **Nunca incluyas `x-api-key` en JavaScript de navegador o frontend público.** Toda petición administrativa debe originarse en un backend privado o mediante sesión JWT en entorno seguro.
> * En modo `STANDALONE` sobre redes no confiables, protege la API administrativa (`:3000`) mediante **reverse proxy TLS (HTTPS)** o **túnel SSH** (`ssh -L 3000:127.0.0.1:3000 root@<IP_VPS>`).

---

## 📚 Documentación de la API REST

Consulta las guías detalladas de endpoints, payloads, cuotas y ejemplos backend:
* 👉 **[Documentación Oficial de la API REST (API_DOCUMENTATION.md)](API_DOCUMENTATION.md)**
* 👉 **[Especificación de Integración para Desarrolladores y Agentes (JOIF_AGENT_INTEGRATION_SPEC.md)](JOIF_AGENT_INTEGRATION_SPEC.md)**

### Resumen de Endpoints Principales

> **Política CORS (`*`):** Habilitada **únicamente** en rutas públicas (`/health`, `/api/health`, `/check`, `/api/check`, `/checkUser`, `/api/checkUser`). Las rutas administrativas (`/api/users*`, `/api/system/status`, `/api/auth/*`) y el panel web **no** exponen CORS abierto.

| Método | Endpoint | Descripción | Acceso / CORS |
| :---: | :--- | :--- | :---: |
| `POST` | `/api/auth/login` | Autenticación del panel web (devuelve JWT 12h) | Público (rate-limit) / Sin CORS |
| `POST` | `/api/users` | Crear cuenta SSH o HWID (`data_limit_gb`, `expires_at_ms`) | `x-api-key` o `Bearer JWT` (`403` en `MANAGED`) / Sin CORS |
| `GET` | `/api/users` | Listar usuarios con consumo (`bytes_used`, `gb_used`) y sesiones | `x-api-key` o `Bearer JWT` / Sin CORS |
| `PATCH` | `/api/users/:username` | Renovar días, cambiar límites, HWID/clave o `reset_traffic` | `x-api-key` o `Bearer JWT` (`403` en `MANAGED`) / Sin CORS |
| `POST` | `/api/users/:username/revoke` | Suspender usuario y cerrar sesiones activas | `x-api-key` o `Bearer JWT` (`403` en `MANAGED`) / Sin CORS |
| `POST` | `/api/users/:username/unlock` | Reactivar cuenta vigente (bloquea `400` si sigue sobre cuota) | `x-api-key` o `Bearer JWT` (`403` en `MANAGED`) / Sin CORS |
| `DELETE` | `/api/users/:username` | Eliminar usuario permanentemente (Linux + SQLite) | `x-api-key` o `Bearer JWT` (`403` en `MANAGED`) / Sin CORS |
| `GET` | `/check/:id` | CheckUser individual (vigencia, conexiones y cuota/consumo) | Público (rate-limit) / `CORS *` |
| `GET` | `/check` | Array simple de `username` activos (protegido contra enumeración) | **`x-api-key` o `Bearer JWT`** / `CORS *` |
| `GET` | `/health` | Estado de salud, carga y SmartDNS del nodo | Público / `CORS *` |

> 💡 **Cuentas `quota_exhausted` y `/unlock`:** Si una cuenta agotó su cuota (`data_limit_bytes > 0 && bytes_used >= data_limit_bytes`), `POST /api/users/:username/unlock` devuelve **HTTP `400`** y conserva el bloqueo. En el Panel Web local, estas cuentas muestran el botón **`Ampliar / Reset`** (abre el modal de edición para ampliar `data_limit_gb` o marcar `reset_traffic: true` vía `PATCH`).

---

## 🤖 Bot de Administración de Telegram (`joif-telegram`)

El servicio `joif-telegram` (`telegram-bot.js`, configurable desde `menu` → Herramientas → Bot de Telegram) se configura en `/root/joif-core/.env`:

* `TELEGRAM_BOT_TOKEN`: Token del bot obtenido en `@BotFather`.
* `TELEGRAM_ADMIN_ID`: ID numérico del chat autorizado:
  * **Positivo** para chat privado directo con el administrador (ej. `123456789`).
  * **Negativo** para grupo o supergrupo (ej. `-1001234567890`).
* `TELEGRAM_ADMIN_USER_ID`: **Obligatorio cuando `TELEGRAM_ADMIN_ID` es un ID negativo de grupo/supergrupo** (o en cualquier chat no privado). Acepta un ID numérico positivo de usuario de Telegram o varios separados por comas (`123456789` o `123456789,987654321`).
  * El bot aplica validación *fail-closed*: rechaza mensajes de otros bots (`is_bot: true`) y, en grupos, bloquea cualquier comando si falta `TELEGRAM_ADMIN_USER_ID` o si el `msg.from.id` del remitente no está en la lista autorizada.
* En modo `MANAGED`, los comandos locales de gestión de cuentas (`/demo`, `/renovar`, `/bloquear`, `/desbloquear`, `/purgar`) se deshabilitan localmente y deben ejecutarse desde `@joif_auspex_ops_bot` o `panel.joif.net`, manteniendo activos `/status`, `/help` y las alertas automáticas (RAM ≥ 90% y failover de SmartDNS).

---

## 🛠️ Comandos de Administración en la VPS

* `menu`: Abre el panel CLI interactivo en la terminal.
* `joif-update`: Sincroniza y actualiza scripts y servicios desde el repositorio oficial (respaldando cambios locales previos).
* `joif-bbr`, `joif-smartdns`, `joif-firewall`: Accesos directos a tuning TCP BBR, cliente SmartDNS y firewall.

---
© 2026 TheJOIF. Todos los derechos reservados.
