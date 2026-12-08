#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Vinculación Segura con Portal Web (Auto-Link)
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

normalize_autolink_portal_url() {
    local url="${1:-}"
    url="${url#"${url%%[![:space:]]*}"}"
    url="${url%"${url##*[![:space:]]}"}"
    printf '%s' "${url%/}"
}

is_safe_autolink_portal_url() {
    local url="${1:-}"
    [[ -z "$url" || "$url" =~ [[:space:]] ]] && return 1
    local lower="${url,,}"
    local https_re='^https://(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9._-]*[a-z0-9])?)(:[0-9]+)?(/.*)?$'
    local local_http_re='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$'
    if [[ "$lower" =~ $https_re ]]; then
        return 0
    fi
    if [[ "$lower" =~ $local_http_re ]]; then
        return 0
    fi
    return 1
}

ejecutar_autolink() {
    local portal_arg="${1:-}"
    local token_arg="${2:-}"
    local name_arg="${3:-}"
    local force_cli="${4:-}"
    local is_cli=0
    if [ "$force_cli" = "cli" ] || [ -n "$token_arg" ]; then
        is_cli=1
    fi

    if [ -n "$portal_arg" ]; then
        local precheck_url
        precheck_url=$(normalize_autolink_portal_url "$portal_arg")
        if ! is_safe_autolink_portal_url "$precheck_url"; then
            echo -e "  ${red}✖ URL del portal rechazada: se exige https:// para hosts remotos (http:// solo permitido en 127.0.0.1, localhost o [::1]).${plain}"
            return 1
        fi
    fi

    if [ "$is_cli" -eq 0 ]; then
        ui_title "AUTOCONFIGURACIÓN Y VINCULACIÓN (AUTO-LINK)"
        echo -e "  ${white}Prepara este VPS para recibir cuentas desde tu Portal Web.${plain}"
        echo -e "  ${gray}1. Configura OpenSSH (/bin/false + PasswordAuth + sshd -t)${plain}"
        echo -e "  ${gray}2. Asegura puertos en firewall (22, 80, 443 y API en STANDALONE)${plain}"
        echo -e "  ${gray}3. Garantiza API_KEY única y servicio joif.service activo${plain}"
        echo -e "  ${gray}4. Registra el nodo en tu portal vía JSON seguro (jq)${plain}"
        ui_subline
        read -r -p "$(echo -e "${yellow}¿Iniciar autoconfiguración ahora? [S/n]: ${plain}")" start_ans
        [[ "$start_ans" =~ ^[Nn]$ ]] && return 0
    fi

    echo -e "\n${blue}[1/5] Detectando IP pública y geolocalización (HTTPS)...${plain}"
    local ip_detectada dominio_default
    ip_detectada=$(get_cached_public_ip)
    dominio_default=$(cat /root/.JOIF_domain 2>/dev/null | tr -d '\r\n ')
    [ -z "$dominio_default" ] && dominio_default="$ip_detectada"

    local geo_json auto_code auto_country auto_flag="🌐"
    geo_json=$(curl -fsS --connect-timeout 4 --max-time 6 "https://ipwho.is/${ip_detectada}" 2>/dev/null || echo "{}")
    auto_code=$(echo "$geo_json" | jq -r '.country_code // "US"' 2>/dev/null || echo "US")
    auto_country=$(echo "$geo_json" | jq -r '.country // "Estados Unidos"' 2>/dev/null || echo "Estados Unidos")
    if command -v node >/dev/null 2>&1; then
        auto_flag=$(node -e "const c=process.argv[1].toUpperCase(); console.log(c.length===2 ? String.fromCodePoint(...[...c].map(x=>0x1F1E6+x.charCodeAt(0)-65)) : '🌐');" "$auto_code" 2>/dev/null || echo "🌐")
    fi

    echo -e "  • IP Pública : ${green}${ip_detectada}${plain}"
    echo -e "  • Ubicación  : ${green}${auto_flag} ${auto_country} (${auto_code})${plain}"

    local dominio_final="$dominio_default"
    if [ "$is_cli" -eq 0 ]; then
        read -r -p "$(echo -e "${white}  Dominio o Host [${dominio_default}]: ${plain}")" dom_in
        [ -n "$dom_in" ] && dominio_final="$dom_in"
    fi
    echo "$dominio_final" > /root/.JOIF_domain 2>/dev/null || true

    echo -e "\n${blue}[2/5] Verificando OpenSSH de forma segura (sshd -t)...${plain}"
    [ -f /etc/shells ] && { grep -qxF '/bin/false' /etc/shells 2>/dev/null || echo '/bin/false' >> /etc/shells; }
    if [ -d /etc/ssh ]; then
        mkdir -p /etc/ssh/sshd_config.d /run/sshd
        chmod 0755 /run/sshd 2>/dev/null || true
        local auth_conf="/etc/ssh/sshd_config.d/01-password-auth.conf"
        local auth_bak=""
        if [ -f "$auth_conf" ]; then
            auth_bak="${auth_conf}.bak.$(date +%s).$$"
            cp -a "$auth_conf" "$auth_bak"
        fi
        cat << 'EOF' > "$auth_conf"
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PermitEmptyPasswords no
ClientAliveInterval 20
ClientAliveCountMax 3
EOF
        if sshd -t 2>/dev/null; then
            [ -n "$auth_bak" ] && rm -f "$auth_bak"
            safe_reload_ssh && echo -e "  ${green}✔ OpenSSH validado y recargado.${plain}"
        else
            if [ -n "$auth_bak" ] && [ -f "$auth_bak" ]; then
                mv -f "$auth_bak" "$auth_conf"
            else
                rm -f "$auth_conf"
            fi
            echo -e "  ${red}✖ Error: sshd -t falló. Se restauró la configuración OpenSSH anterior.${plain}"
        fi
    fi

    local api_port
    api_port=$(get_api_port)
    echo -e "\n${blue}[3/5] Asegurando reglas de Firewall (idempotentes)...${plain}"
    for p in 22 80 443; do
        ensure_firewall_port "$p" "tcp"
    done
    if is_managed_mode; then
        close_external_api_port "$api_port"
        echo -e "  ${green}✔ Puertos 22, 80 y 443 habilitados (API ${api_port} cerrada externamente en modo MANAGED).${plain}"
    else
        ensure_firewall_port "$api_port" "tcp"
        persist_firewall
        echo -e "  ${green}✔ Puertos 22, 80, 443 y ${api_port} habilitados.${plain}"
    fi

    echo -e "\n${blue}[4/5] Verificando API_KEY y salud de joif.service...${plain}"
    mkdir -p "$JOIF_DIR"
    if [ ! -f "$JOIF_ENV" ]; then
        local gen_key
        gen_key=$(generate_random_api_key)
        cat << EOF > "$JOIF_ENV"
PORT=${api_port}
API_KEY=${gen_key}
NODE_API_SECRET=${gen_key}
EOF
    fi
    chmod 600 "$JOIF_ENV"
    local api_key_local
    api_key_local=$(get_api_key)
    if [ -z "$api_key_local" ]; then
        api_key_local=$(generate_random_api_key)
        { echo "API_KEY=${api_key_local}"; echo "NODE_API_SECRET=${api_key_local}"; } >> "$JOIF_ENV"
    fi

    systemctl restart joif 2>/dev/null || true
    sleep 1
    if curl -fsS --max-time 3 "http://127.0.0.1:${api_port}/health" >/dev/null 2>&1; then
        echo -e "  ${green}✔ API local saludable en puerto ${api_port} (/health OK).${plain}"
    else
        echo -e "  ${yellow}⚠ API local no respondió en /health; revisa journalctl -u joif.${plain}"
    fi

    echo -e "\n${blue}[5/5] Registro contra el Portal Web...${plain}"
    local portal_url="${portal_arg:-https://shop.joif.net}"
    local portal_key="$token_arg"
    local vps_id="vps-$(echo "$ip_detectada" | tr '.' '-')"
    local vps_name="${name_arg:-Nodo ${auto_country} (${ip_detectada})}"
    local vps_code="$auto_code" vps_country="$auto_country" vps_flag="$auto_flag" vps_limit=100

    if [ "$is_cli" -eq 0 ]; then
        read -r -p "$(echo -e "${white}  URL del Portal [${portal_url}]: ${plain}")" in_url
        [ -n "$in_url" ] && portal_url="$in_url"
        read -r -p "$(echo -e "${white}  Token de Vinculación (joif_live_...): ${plain}")" portal_key
        read -r -p "$(echo -e "${white}  ID único del VPS [${vps_id}]: ${plain}")" in_id
        [ -n "$in_id" ] && vps_id="$in_id"
        read -r -p "$(echo -e "${white}  Nombre a mostrar [${vps_name}]: ${plain}")" in_name
        [ -n "$in_name" ] && vps_name="$in_name"
        read -r -p "$(echo -e "${white}  Capacidad máxima de usuarios [100]: ${plain}")" in_lim
        [[ "$in_lim" =~ ^[0-9]+$ ]] && vps_limit="$in_lim"
    fi

    portal_url=$(normalize_autolink_portal_url "$portal_url")
    if ! is_safe_autolink_portal_url "$portal_url"; then
        echo -e "  ${red}✖ URL del portal rechazada: se exige https:// para hosts remotos (http:// solo permitido en 127.0.0.1, localhost o [::1]).${plain}"
        [ "$is_cli" -eq 0 ] && pause
        return 1
    fi
    if [ -z "$portal_key" ]; then
        echo -e "  ${red}✖ Token de vinculación requerido (sin valor por defecto inseguro).${plain}"
        [ "$is_cli" -eq 0 ] && pause
        return 1
    fi
    echo -e "  ${gray}Destino de vinculación:${plain} ${white}${portal_url}${plain}"

    local payload
    payload=$(jq -n \
        --arg id "$vps_id" \
        --arg name "$vps_name" \
        --arg country_code "$vps_code" \
        --arg country_name "$vps_country" \
        --arg flag "$vps_flag" \
        --arg domain "$dominio_final" \
        --arg ip "$ip_detectada" \
        --arg api_url "http://${ip_detectada}:${api_port}" \
        --arg api_secret "$api_key_local" \
        --argjson lim "$vps_limit" \
        '{
          id:$id, name:$name, country_code:$country_code, country_name:$country_name,
          flag:$flag, domain:$domain, ip:$ip, ssh_port:22, proxy_port:80, ssl_port:443,
          udpgw_port:7300, api_url:$api_url, api_secret:$api_secret,
          daily_limit:$lim, capacidadMaxima:$lim, capacidad_maxima:$lim, max_users:$lim, is_active:1
        }')

    local reg_resp
    reg_resp=$(curl -sS --connect-timeout 8 --max-time 15 -X POST "${portal_url}/api/admin/servers" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer ${portal_key}" \
        -H "x-api-key: ${portal_key}" \
        -d "$payload" 2>/dev/null || echo '{"error":"Error de conexión con el portal"}')

    echo ""
    if echo "$reg_resp" | grep -qE '"success":\s*true|"ok":\s*true'; then
        echo -e "  ${green}✔ VPS vinculado exitosamente en ${portal_url}/admin${plain}"
        [ "$is_cli" -eq 0 ] && pause
        return 0
    else
        echo -e "  ${red}✖ Error al vincular:${plain} ${yellow}${reg_resp}${plain}"
        [ "$is_cli" -eq 0 ] && pause
        return 1
    fi
}

configurar_auspex_sync() {
    local env_file="${JOIF_ENV:-/root/joif-core/.env}"
    local db_file="${JOIF_DB:-/root/joif-core/database.sqlite}"
    touch "$env_file"
    chmod 600 "$env_file" 2>/dev/null || true

    local cur_url cur_stb cur_id cur_tok
    cur_url=$(grep -m1 '^AUSPEX_SYNC_URL=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    cur_stb=$(grep -m1 '^AUSPEX_STANDBY_URL=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    cur_id=$(grep -m1 '^AUSPEX_SERVER_ID=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    cur_tok=$(grep -m1 '^AUSPEX_NODE_TOKEN=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')

    ui_title "CONECTAR NODO A AUSPEX SYNC (MODO MANAGED)"
    if [ -n "$cur_url" ] && [ -n "$cur_tok" ]; then
        echo -e "  ${white}Modo actual :${plain} ${green}MANAGED (Auspex Sync)${plain}"
        echo -e "  ${white}Servidor ID :${plain} ${cyan}${cur_id:-$(hostname)}${plain}"
        echo -e "  ${white}Hub WSS     :${plain} ${cyan}${cur_url}${plain}"
        [ -n "$cur_stb" ] && echo -e "  ${white}Standby WSS :${plain} ${cyan}${cur_stb}${plain}"
    else
        echo -e "  ${white}Modo actual :${plain} ${yellow}STANDALONE (Autónomo)${plain}"
    fi
    ui_subline
    echo -e "  ${green}[1]${plain} Configurar / Activar conexión a Auspex Sync (MANAGED)"
    echo -e "  ${yellow}[2]${plain} Desvincular y volver a modo STANDALONE"
    echo -e "  ${white}[0]${plain} Volver"
    ui_line
    read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_ax

    case "$opt_ax" in
        1)
            local def_url="${cur_url:-wss://sync.joif.net/ws/node}"
            local def_stb="${cur_stb:-wss://sync-stb.joif.net/ws/node}"
            local def_id="${cur_id:-$(hostname)}"
            echo ""
            read -r -p "$(echo -e "  ${green}► AUSPEX_SYNC_URL [${def_url}]: ${plain}")" in_url
            in_url="${in_url:-$def_url}"
            read -r -p "$(echo -e "  ${green}► AUSPEX_STANDBY_URL [${def_stb}]: ${plain}")" in_stb
            in_stb="${in_stb:-$def_stb}"
            read -r -p "$(echo -e "  ${green}► AUSPEX_SERVER_ID [${def_id}]: ${plain}")" in_id
            in_id="${in_id:-$def_id}"
            read -r -p "$(echo -e "  ${green}► AUSPEX_NODE_TOKEN [${cur_tok:+configurado}]: ${plain}")" in_tok
            in_tok="${in_tok:-$cur_tok}"

            in_url=$(echo "$in_url" | tr -d '[:space:]')
            in_stb=$(echo "$in_stb" | tr -d '[:space:]')
            in_id=$(echo "$in_id" | tr -d '[:space:]')
            in_tok=$(echo "$in_tok" | tr -d '[:space:]')

            if [ -z "$in_url" ] || [ -z "$in_tok" ] || [ -z "$in_id" ]; then
                echo -e "\n  ${red}✖ URL, SERVER_ID y NODE_TOKEN son obligatorios.${plain}"
                pause; return 1
            fi

            sed -i '/^AUSPEX_SYNC_URL=/d;/^AUSPEX_STANDBY_URL=/d;/^AUSPEX_SERVER_ID=/d;/^AUSPEX_NODE_TOKEN=/d;/^OPERATING_MODE=/d' "$env_file"
            {
                echo "AUSPEX_SYNC_URL=${in_url}"
                [ -n "$in_stb" ] && echo "AUSPEX_STANDBY_URL=${in_stb}"
                echo "AUSPEX_SERVER_ID=${in_id}"
                echo "AUSPEX_NODE_TOKEN=${in_tok}"
            } >> "$env_file"
            chmod 600 "$env_file"

            # En MANAGED el control multilogin lo gestiona Auspex Sync y el backend escucha en 127.0.0.1:3000
            systemctl stop joif-limitador 2>/dev/null || true
            systemctl disable joif-limitador 2>/dev/null || true
            local managed_api_port
            managed_api_port=$(get_api_port)
            close_external_api_port "3000"
            if [ -n "$managed_api_port" ] && [ "$managed_api_port" != "3000" ]; then
                close_external_api_port "$managed_api_port"
            fi

            # Aplicar firewall Anti-SSRF + SPAM + Torrent y reiniciar joif + joif-proxy (+ joif-telegram si activo)
            bash /root/joif-core/modules/network/firewall_manager.sh --enable-default >/dev/null 2>&1 || true
            systemctl restart joif joif-proxy 2>/dev/null || true
            systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram 2>/dev/null || true
            echo -e "\n  ${green}✔ Nodo pasado a modo MANAGED (${in_id} -> ${in_url}).${plain}"
            echo -e "  ${gray}joif-limitador deshabilitado, puerto externo 3000/tcp cerrado y puerto 80 aislado a /check* y /health.${plain}"
            pause
            ;;
        2)
            # Detener joif antes de modificar SQLite para evitar carreras con auspex-client.js
            systemctl stop joif 2>/dev/null || true
            sed -i '/^AUSPEX_SYNC_URL=/d;/^AUSPEX_STANDBY_URL=/d;/^AUSPEX_SERVER_ID=/d;/^AUSPEX_NODE_TOKEN=/d;/^OPERATING_MODE=/d' "$env_file"
            # Limpiar claves de lease Auspex y desbloquear cuentas activas (UID 1000..65533) al volver a STANDALONE
            if [ -f "$db_file" ] && command -v sqlite3 >/dev/null 2>&1; then
                sqlite3 -cmd ".timeout 5000" "$db_file" \
                    "DELETE FROM admin_config WHERE key IN ('auspex_lease_expired', 'auspex_auth_lease_expires_at');" 2>/dev/null || true
                local active_u active_uid
                while IFS= read -r active_u; do
                    active_u="${active_u%$'\r'}"
                    [ -z "$active_u" ] && continue
                    case "${active_u,,}" in
                        root|ubuntu|opc|debian|admin|nobody|sshd|systemd-network|www-data|postgres|mysql|daemon|bin|sys) continue ;;
                    esac
                    active_uid=$(getent passwd "$active_u" 2>/dev/null | cut -d: -f3)
                    if [[ "$active_uid" =~ ^[0-9]+$ ]] && (( 10#$active_uid >= 1000 && 10#$active_uid <= 65533 )); then
                        usermod -U -- "$active_u" 2>/dev/null || true
                    fi
                done < <(sqlite3 -cmd ".timeout 5000" "$db_file" "SELECT username FROM users WHERE status = 'active';" 2>/dev/null)
            fi
            local standalone_api_port
            standalone_api_port=$(get_api_port)
            reopen_external_api_port "${standalone_api_port:-3000}"
            if [ -f /etc/systemd/system/joif-limitador.service ] || systemctl list-unit-files joif-limitador.service 2>/dev/null | grep -q '^joif-limitador\.service'; then
                systemctl enable joif-limitador >/dev/null 2>&1 || true
                systemctl start joif-limitador >/dev/null 2>&1 || true
            fi
            systemctl restart joif 2>/dev/null || systemctl start joif 2>/dev/null || true
            systemctl restart joif-proxy 2>/dev/null || true
            systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram 2>/dev/null || true
            echo -e "\n  ${yellow}● Nodo restaurado a modo STANDALONE autónomo.${plain}"
            pause
            ;;
        *) return 0 ;;
    esac
}

menu_vinculacion() {
    if [ -n "${1:-}" ] || [ -n "${2:-}" ]; then
        ejecutar_autolink "$@"
        return $?
    fi
    while true; do
        draw_header
        local mode_lbl="${yellow}[STANDALONE]${plain}"
        if is_managed_mode; then
            mode_lbl="${green}[MANAGED: AUSPEX]${plain}"
        fi
        echo -e "  ${yellow}VINCULACIÓN CENTRALIZADA ${mode_lbl}${plain}"
        ui_subline
        echo -e "  ${green}[1]${plain} Conectar a Auspex Sync (WSS Oracle NoSQL / Modo MANAGED)"
        echo -e "  ${green}[2]${plain} Auto-Link clásico con Portal Web REST"
        echo -e "  ${red}[0]${plain} Volver al menú principal"
        ui_line
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_v
        case "$opt_v" in
            1) configurar_auspex_sync ;;
            2) ejecutar_autolink ;;
            0|00|"") break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    menu_vinculacion "$@"
fi
