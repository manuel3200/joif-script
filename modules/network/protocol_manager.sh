#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Gestor Modular de Protocolos (WS-Proxy, BadVPN, SSL)
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

liberar_puerto_80() {
    echo -e " ${yellow}[*] Analizando y liberando puerto 80...${plain}"
    systemctl stop joif-proxy 2>/dev/null || true

    local known_svcs=("nginx" "apache2" "httpd" "lighttpd" "caddy" "haproxy" "openresty" "python-proxy" "epro" "eproxy" "wsproxy" "chumo-proxy" "socks")
    for svc in "${known_svcs[@]}"; do
        systemctl stop "$svc" 2>/dev/null || true
        systemctl disable "$svc" 2>/dev/null || true
    done

    local pids=""
    if command -v lsof >/dev/null 2>&1; then
        pids=$(lsof -t -nP -iTCP:80 -sTCP:LISTEN 2>/dev/null || true)
    elif command -v ss >/dev/null 2>&1; then
        pids=$(ss -tlpn 'sport = :80' 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true)
    elif command -v fuser >/dev/null 2>&1; then
        pids=$(fuser 80/tcp 2>/dev/null || true)
    fi

    local p
    for p in $pids; do
        [[ "$p" =~ ^[0-9]+$ ]] || continue
        local comm="" exe_path="" exe_base="" unit=""
        comm=$(ps -p "$p" -o comm= 2>/dev/null | tr -d '[:space:]' || true)
        exe_path=$(readlink -f "/proc/${p}/exe" 2>/dev/null || true)
        exe_base="${exe_path##*/}"
        case "$comm" in
            sshd|sshd-session) continue ;;
        esac
        case "$exe_base" in
            sshd|sshd-session) continue ;;
        esac

        unit=$(systemctl status "$p" 2>/dev/null | grep -oE '[a-zA-Z0-9_.-]+\.service' | head -n1 || true)
        case "$unit" in
            ssh.service|sshd.service|joif.service)
                continue
                ;;
        esac

        if [ -n "$unit" ] && [ "$unit" != "joif-proxy.service" ]; then
            systemctl stop "$unit" 2>/dev/null || true
            systemctl disable "$unit" 2>/dev/null || true
        fi
        kill -9 "$p" 2>/dev/null || true
    done

    pkill -9 -f "PDirect|P3Direct|PPub|PPriv|wsproxy|epro|proxy\.js" 2>/dev/null || true

    for _ in 1 2 3 4 5; do
        if ! ss -tlpn 2>/dev/null | grep -qE '(:80[[:space:]]|:80$)'; then
            echo -e " ${green}✔ Puerto 80 liberado correctamente.${plain}"
            return 0
        fi
        sleep 1
    done
    echo -e " ${red}✖ No se pudo liberar por completo el puerto 80.${plain}"
    return 1
}

get_env_val() {
    local key="$1" def="$2"
    local env_file="${JOIF_ENV:-/root/joif-core/.env}"
    local val
    val=$(grep -m1 "^${key}=" "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    echo "${val:-$def}"
}

set_env_val() {
    local key="$1" val="$2"
    local env_file="${JOIF_ENV:-/root/joif-core/.env}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
    val="${val//$'\r'/}"
    val="${val//$'\n'/}"
    touch "$env_file"
    sed -i "/^${key}=/d" "$env_file"
    printf '%s=%s\n' "$key" "$val" >> "$env_file"
    chmod 600 "$env_file" 2>/dev/null || true
}

sanitize_proxy_ports() {
    local raw_in="$1"
    local raw_ports clean_ports="" p_tok
    raw_ports=$(echo "$raw_in" | tr ' ' ',' | tr -cd '0-9,')
    IFS=',' read -ra port_arr <<< "$raw_ports"
    for p_tok in "${port_arr[@]}"; do
        [ -z "$p_tok" ] && continue
        if [[ ! "$p_tok" =~ ^[0-9]+$ ]] || (( 10#$p_tok < 1 || 10#$p_tok > 65535 || 10#$p_tok == 22 )); then
            return 1
        fi
        local p_num=$((10#$p_tok))
        case ",${clean_ports}," in
            *",${p_num},"*) ;;
            *) clean_ports="${clean_ports:+${clean_ports},}${p_num}" ;;
        esac
    done
    [ -n "$clean_ports" ] || return 1
    echo "$clean_ports"
}

aplicar_ws_proxy() {
    local ports_csv="$1"
    ports_csv=$(sanitize_proxy_ports "$ports_csv") || {
        echo -e " ${red}✖ Lista de puertos inválida (rango 1-65535, distinto de 22).${plain}"
        return 1
    }
    local node_bin
    node_bin=$(command -v node 2>/dev/null || echo "/usr/bin/node")

    local exec_cmd="${node_bin} /root/joif-core/proxy.js --ports ${ports_csv} --target 22"

    liberar_puerto_80

    cat << EOF > /etc/systemd/system/joif-proxy.service
[Unit]
Description=JOIF High-Performance WebSocket SSH Proxy (Ports ${ports_csv})
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/joif-core
ExecStart=${exec_cmd}
Restart=always
RestartSec=2
TimeoutStopSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable joif-proxy >/dev/null 2>&1
    systemctl restart joif-proxy

    local -a _ports_arr=()
    IFS=',' read -ra _ports_arr <<< "$ports_csv"
    local p
    for p in "${_ports_arr[@]}"; do
        [[ "$p" =~ ^[0-9]+$ ]] && ensure_firewall_port "$p" "tcp"
    done
    persist_firewall
}

gestionar_ws_proxy() {
    while true; do
        local cur_ports cur_hwm cur_hwm_kb st_badge
        cur_ports=$(get_env_val "PROXY_PORTS" "80")
        cur_hwm=$(get_env_val "PROXY_HIGH_WATER_MARK" "32768")
        if [[ ! "$cur_hwm" =~ ^[0-9]+$ ]] || (( 10#$cur_hwm < 4096 || 10#$cur_hwm > 1048576 )); then
            cur_hwm="32768"
        fi
        cur_hwm=$((10#$cur_hwm))
        cur_hwm_kb=$(( 10#$cur_hwm / 1024 ))
        st_badge="${red}INACTIVO${plain}"
        systemctl is-active --quiet joif-proxy 2>/dev/null && st_badge="${green}ACTIVO${plain}"

        ui_title "PROXY WEBSOCKET MULTI-PUERTO + PANEL /panel"
        echo -e "  ${white}Estado        :${plain} ${st_badge}"
        echo -e "  ${white}Puertos TCP   :${plain} ${cyan}${cur_ports}${plain} ${gray}(por defecto: 80)${plain}"
        echo -e "  ${white}Buffer HWM    :${plain} ${cyan}${cur_hwm} bytes (${cur_hwm_kb} KiB)${plain}"
        echo -e "  ${white}Panel en :80  :${plain} ${cyan}http://$(get_cached_public_ip)/panel/${plain}"
        ui_subline
        echo -e "  ${green}[1]${plain} Instalar / Reiniciar WS-Proxy (puertos actuales)"
        echo -e "  ${green}[2]${plain} Configurar puertos extra (ej. 80,8080,8880,2052)"
        echo -e "  ${green}[3]${plain} Ajustar Buffer Proxy (PROXY_HIGH_WATER_MARK: 16K / 32K / 64K)"
        echo -e "  ${red}[4]${plain} Detener servicio y liberar puertos"
        echo -e "  ${white}[0]${plain} Volver"
        ui_line
        read -r -p "$(echo -e "${white}Opción: ${plain}")" ws_act

        case "$ws_act" in
            1)
                local valid_cur_ports=""
                if ! valid_cur_ports=$(sanitize_proxy_ports "$cur_ports"); then
                    echo -e "\n  ${red}✖ PROXY_PORTS inválido en .env ('${cur_ports}'; rango 1-65535, distinto de 22). Usa [2] para corregirlo.${plain}"
                    pause; continue
                fi
                cur_ports="$valid_cur_ports"
                aplicar_ws_proxy "$cur_ports"
                sleep 1
                if systemctl is-active --quiet joif-proxy 2>/dev/null; then
                    echo -e "\n  ${green}✔ WS-Proxy activo en puertos: ${cur_ports}${plain}"
                else
                    echo -e "\n  ${red}✖ Error al iniciar joif-proxy:${plain}"
                    journalctl -u joif-proxy -n 10 --no-pager 2>/dev/null
                fi
                pause
                ;;
            2)
                echo -e "\n  ${gray}Puertos recomendados Cloudflare/CDN: 80, 8080, 8880, 2052, 2082${plain}"
                echo -e "  ${gray}Escribe los puertos separados por coma (ej: 80,8080) o '80' para dejar solo el 80.${plain}"
                read -r -p "$(echo -e "  ${green}► Puertos [${cur_ports}]: ${plain}")" new_ports
                local clean_ports=""
                if ! clean_ports=$(sanitize_proxy_ports "${new_ports:-$cur_ports}"); then
                    echo -e "  ${red}✖ Lista de puertos inválida (rango 1-65535, distinto de 22).${plain}"; pause; continue
                fi
                new_ports="$clean_ports"
                set_env_val "PROXY_PORTS" "$new_ports"
                aplicar_ws_proxy "$new_ports"
                sleep 1
                echo -e "\n  ${green}✔ Puertos actualizados y activos: ${new_ports}${plain}"
                pause
                ;;
            3)
                echo -e "\n  ${white}Ajustar PROXY_HIGH_WATER_MARK (actual: ${cur_hwm} bytes / ${cur_hwm_kb} KiB)${plain}"
                echo -e "  ${green}[1]${plain} 16 KiB (16384) — mínimo consumo RAM (ideal >150 usuarios)"
                echo -e "  ${green}[2]${plain} 32 KiB (32768) — equilibrado (recomendado)"
                echo -e "  ${green}[3]${plain} 64 KiB (65536) — máximo throughput (ideal <100 usuarios)"
                echo -e "  ${green}[4]${plain} Personalizado (en bytes, entre 4096 y 1048576)"
                read -r -p "$(echo -e "  ${green}► Elige opción [2]: ${plain}")" hwm_opt
                local new_hwm=""
                case "${hwm_opt:-2}" in
                    1) new_hwm="16384" ;;
                    2) new_hwm="32768" ;;
                    3) new_hwm="65536" ;;
                    4)
                        read -r -p "$(echo -e "  ${green}► Valor en bytes (4096-1048576): ${plain}")" new_hwm
                        ;;
                    *)
                        echo -e "  ${red}✖ Opción inválida.${plain}"; pause; continue
                        ;;
                esac
                if [[ ! "$new_hwm" =~ ^[0-9]+$ ]] || (( 10#$new_hwm < 4096 || 10#$new_hwm > 1048576 )); then
                    echo -e "  ${red}✖ Valor inválido (debe ser entre 4096 y 1048576 bytes).${plain}"; pause; continue
                fi
                new_hwm=$((10#$new_hwm))
                set_env_val "PROXY_HIGH_WATER_MARK" "$new_hwm"
                systemctl restart joif-proxy 2>/dev/null || true
                sleep 1
                if systemctl is-active --quiet joif-proxy 2>/dev/null; then
                    echo -e "\n  ${green}✔ PROXY_HIGH_WATER_MARK actualizado a ${new_hwm} bytes ($((10#$new_hwm / 1024)) KiB) y joif-proxy reiniciado.${plain}"
                else
                    echo -e "\n  ${red}✖ Error al reiniciar joif-proxy.${plain}"
                fi
                pause
                ;;
            4)
                systemctl stop joif-proxy 2>/dev/null || true
                systemctl disable joif-proxy 2>/dev/null || true
                echo -e "  ${green}✔ Proxy WebSocket detenido.${plain}"
                pause
                ;;
            0|"") break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

find_badvpn_bin() {
    local cand
    for cand in "${JOIF_BADVPN_DEST:-/usr/local/bin/badvpn-udpgw}" /usr/local/bin/badvpn-udpgw /usr/bin/badvpn-udpgw "$(command -v badvpn-udpgw 2>/dev/null || true)"; do
        [ -n "$cand" ] && [ -x "$cand" ] && { echo "$cand"; return 0; }
    done
    return 1
}

download_prebuilt_badvpn() {
    local arch=""
    case "$(uname -m 2>/dev/null || true)" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) return 1 ;;
    esac

    local base_url="${JOIF_BADVPN_RELEASE_URL:-https://github.com/manuel3200/joif-script/releases/download/badvpn-v1}"
    local dest_bin="${JOIF_BADVPN_DEST:-/usr/local/bin/badvpn-udpgw}"
    local bin_name="badvpn-udpgw-linux-${arch}"
    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/joif-badvpn-XXXXXX) || return 1

    local bin_tmp="${tmp_dir}/${bin_name}"
    local sums_tmp="${tmp_dir}/SHA256SUMS.txt"

    _fetch_url() {
        local url="$1" out="$2"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --connect-timeout 10 --max-time 60 -o "$out" "$url" >/dev/null 2>&1
        elif command -v wget >/dev/null 2>&1; then
            wget -qO "$out" --timeout=60 "$url" >/dev/null 2>&1
        else
            return 1
        fi
    }

    if ! _fetch_url "${base_url}/${bin_name}" "$bin_tmp" \
        || ! _fetch_url "${base_url}/SHA256SUMS.txt" "$sums_tmp"; then
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi

    if ! command -v sha256sum >/dev/null 2>&1; then
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi

    local expected actual
    expected=$(awk -v target="$bin_name" '$2 == target || $2 == ("*" target) {print $1; exit}' "$sums_tmp" 2>/dev/null | tr -d '\r\n ')
    actual=$(sha256sum "$bin_tmp" 2>/dev/null | awk '{print $1}' | tr -d '\r\n ')
    if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || [ "${expected,,}" != "${actual,,}" ]; then
        echo -e "  ${yellow}⚠ Falló la verificación SHA-256 de ${bin_name} (esperado: ${expected:-ninguno}).${plain}"
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi

    chmod 0755 "$bin_tmp" 2>/dev/null || true
    local rc=0
    "$bin_tmp" --help >/dev/null 2>&1 || rc=$?
    if [ "$rc" -gt 1 ]; then
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi

    mkdir -p "$(dirname "$dest_bin")" 2>/dev/null || true
    if ! install -m 0755 "$bin_tmp" "$dest_bin" 2>/dev/null; then
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi
    rm -rf "$tmp_dir" 2>/dev/null || true
    return 0
}

compile_badvpn_from_source() {
    local build_log="${JOIF_BADVPN_BUILD_LOG:-/tmp/joif-badvpn-build.log}"
    local dest_bin="${JOIF_BADVPN_DEST:-/usr/local/bin/badvpn-udpgw}"
    local commit_sha="07268f02706e78e282e19641b5d1d41e8e89bf31"
    local tarball_url="https://github.com/ambrop72/badvpn/archive/${commit_sha}.tar.gz"
    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/joif-badvpn-XXXXXX) || return 1

    : > "$build_log" 2>/dev/null || true
    DEBIAN_FRONTEND=noninteractive apt-get update -qq -o DPkg::Lock::Timeout=60 >>"$build_log" 2>&1 \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=60 cmake make gcc g++ build-essential >>"$build_log" 2>&1 || {
            rm -rf "$tmp_dir" 2>/dev/null || true
            return 1
        }

    local archive_path="${tmp_dir}/badvpn.tar.gz"
    local src_dir="${tmp_dir}/src"
    mkdir -p "$src_dir"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 10 --max-time 90 -o "$archive_path" "$tarball_url" >>"$build_log" 2>&1 || { rm -rf "$tmp_dir" 2>/dev/null || true; return 1; }
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$archive_path" --timeout=90 "$tarball_url" >>"$build_log" 2>&1 || { rm -rf "$tmp_dir" 2>/dev/null || true; return 1; }
    else
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    fi

    tar -xzf "$archive_path" --strip-components=1 -C "$src_dir" >>"$build_log" 2>&1 || {
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 1
    }

    local jobs
    jobs=$(nproc 2>/dev/null || echo 1)
    [[ ! "$jobs" =~ ^[0-9]+$ ]] && jobs=1
    if cmake -S "$src_dir" -B "${tmp_dir}/build" \
            -DBUILD_NOTHING_BY_DEFAULT=1 \
            -DBUILD_UDPGW=1 \
            -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
            -DCMAKE_C_FLAGS="-Wno-error=incompatible-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion" \
            >>"$build_log" 2>&1 \
        && cmake --build "${tmp_dir}/build" --target badvpn-udpgw -j"$jobs" >>"$build_log" 2>&1 \
        && [ -x "${tmp_dir}/build/udpgw/badvpn-udpgw" ] \
        && mkdir -p "$(dirname "$dest_bin")" 2>/dev/null \
        && install -m 0755 "${tmp_dir}/build/udpgw/badvpn-udpgw" "$dest_bin" >>"$build_log" 2>&1; then
        rm -rf "$tmp_dir" 2>/dev/null || true
        return 0
    fi

    rm -rf "$tmp_dir" 2>/dev/null || true
    return 1
}

install_badvpn_units() {
    local badvpn_bin="$1"
    [ -x "$badvpn_bin" ] || return 1

    getent group joif_tunnels >/dev/null 2>&1 || groupadd -r joif_tunnels 2>/dev/null || true
    systemctl stop badvpn-dual badvpn-7300 badvpn-7200 2>/dev/null || true
    systemctl disable badvpn-dual 2>/dev/null || true
    rm -f /etc/systemd/system/badvpn-dual.service /bin/JOIF-badvpn 2>/dev/null || true
    pkill -9 -x badvpn-udpgw 2>/dev/null || true

    local port
    for port in 7300 7200; do
        cat << EOF > "/etc/systemd/system/badvpn-${port}.service"
[Unit]
Description=BadVPN UDP Gateway (Port ${port})
After=network.target

[Service]
Type=simple
User=nobody
Group=joif_tunnels
NoNewPrivileges=true
PrivateTmp=true
ExecStart=${badvpn_bin} --listen-addr 127.0.0.1:${port} --max-clients 1000 --max-connections-for-client 500 --client-socket-sndbuf 65536
Restart=always
RestartSec=2
TimeoutStopSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    done

    systemctl daemon-reload
    systemctl enable badvpn-7300 badvpn-7200 >/dev/null 2>&1
    systemctl restart badvpn-7300 badvpn-7200
}

gestionar_badvpn() {
    ui_title "BADVPN UDP-GW (PUERTOS 7300 Y 7200)"
    if systemctl is-active --quiet badvpn-7300 || systemctl is-active --quiet badvpn-7200; then
        echo -e "  ${green}● BadVPN UDP-GW se encuentra ACTIVO (7300 / 7200).${plain}\n"
        echo -e "  ${green}[1]${plain} Reiniciar / Reaplicar optimización (500 conn/cliente)"
        echo -e "  ${red}[2]${plain} Detener BadVPN y liberar puertos"
        echo -e "  ${white}[0]${plain} Volver"
        ui_subline
        read -r -p "$(echo -e "${white}Opción: ${plain}")" bad_act
        case "$bad_act" in
            2)
                systemctl stop badvpn-7300 badvpn-7200 badvpn-dual 2>/dev/null || true
                systemctl disable badvpn-7300 badvpn-7200 badvpn-dual 2>/dev/null || true
                pkill -9 -x badvpn-udpgw 2>/dev/null || true
                echo -e "  ${green}✔ BadVPN detenido.${plain}"
                pause; return
                ;;
            0|"") return ;;
        esac
    fi

    local badvpn_bin=""
    badvpn_bin=$(find_badvpn_bin || true)

    if [ -z "$badvpn_bin" ]; then
        echo -e " ${yellow}[*] Descargando binario estático precompilado badvpn-udpgw...${plain}"
        if download_prebuilt_badvpn; then
            echo -e "  ${green}✔ Binario precompilado verificado (SHA-256 OK).${plain}"
            badvpn_bin=$(find_badvpn_bin || true)
        else
            echo -e " ${yellow}[*] Precompilado no disponible; compilando badvpn-udpgw desde fuente...${plain}"
            compile_badvpn_from_source || true
            badvpn_bin=$(find_badvpn_bin || true)
        fi
    fi

    if [ ! -x "${badvpn_bin:-}" ]; then
        echo -e "  ${red}✖ No se pudo compilar o localizar badvpn-udpgw.${plain}"
        if [ -s /tmp/joif-badvpn-build.log ]; then
            echo -e "  ${yellow}Últimas líneas de /tmp/joif-badvpn-build.log:${plain}"
            tail -n 12 /tmp/joif-badvpn-build.log 2>/dev/null | sed 's/^/    /'
        fi
        pause; return
    fi

    install_badvpn_units "$badvpn_bin"

    sleep 1
    if systemctl is-active --quiet badvpn-7300 && systemctl is-active --quiet badvpn-7200; then
        echo -e "\n  ${green}✔ BadVPN activo en 127.0.0.1:7300 y 127.0.0.1:7200 (500 conn/cliente, sndbuf 64KB, aislado en grupo joif_tunnels).${plain}"
    else
        echo -e "\n  ${red}✖ Error al iniciar BadVPN.${plain}"
        journalctl -u badvpn-7300 -n 8 --no-pager 2>/dev/null || true
    fi
    pause
}

gestionar_stunnel() {
    ui_title "SSL / TLS STUNNEL4 (PUERTO 443 -> WS 80)"
    if systemctl is-active --quiet stunnel4 2>/dev/null; then
        echo -e "  ${green}● Stunnel SSL se encuentra ACTIVO en puerto 443.${plain}\n"
        echo -e "  ${green}[1]${plain} Reiniciar / Reconfigurar Stunnel"
        echo -e "  ${red}[2]${plain} Detener Stunnel y liberar puerto 443"
        echo -e "  ${white}[0]${plain} Volver"
        ui_subline
        read -r -p "$(echo -e "${white}Opción: ${plain}")" st_act
        case "$st_act" in
            2)
                systemctl stop stunnel4 2>/dev/null || true
                systemctl disable stunnel4 2>/dev/null || true
                echo -e "  ${green}✔ Stunnel detenido.${plain}"
                pause; return
                ;;
            0|"") return ;;
        esac
    fi

    DEBIAN_FRONTEND=noninteractive apt-get update -qq -o DPkg::Lock::Timeout=60 >/dev/null 2>&1 \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=60 stunnel4 openssl >/dev/null 2>&1
    if ! command -v stunnel4 >/dev/null 2>&1 && [ ! -x /usr/bin/stunnel4 ]; then
        echo -e "\n  ${red}✖ No se pudo instalar stunnel4 (revisa apt o el bloqueo de dpkg).${plain}"
        pause; return 1
    fi
    mkdir -p /etc/stunnel
    if [ ! -f /etc/stunnel/stunnel.pem ]; then
        openssl req -new -newkey rsa:2048 -days 3650 -nodes -x509 \
            -subj "/CN=joif-cloud/O=JOIF/C=AR" \
            -keyout /etc/stunnel/stunnel.pem -out /etc/stunnel/stunnel.pem >/dev/null 2>&1
        chmod 600 /etc/stunnel/stunnel.pem
    fi

    cat << 'EOF' > /etc/stunnel/stunnel.conf
pid = /var/run/stunnel4.pid
cert = /etc/stunnel/stunnel.pem
client = no
socket = a:SO_REUSEADDR=1
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1

[ssl-proxy]
accept = 0.0.0.0:443
connect = 127.0.0.1:80
EOF

    sed -i 's/ENABLED=0/ENABLED=1/g' /etc/default/stunnel4 2>/dev/null || true
    systemctl enable stunnel4 >/dev/null 2>&1
    systemctl restart stunnel4 2>/dev/null || true
    sleep 1
    if systemctl is-active --quiet stunnel4 2>/dev/null; then
        ensure_firewall_port 443 "tcp"
        persist_firewall
        echo -e "\n  ${green}✔ Stunnel SSL 443 activo -> WebSocket 80.${plain}"
    else
        echo -e "\n  ${red}✖ Error al iniciar Stunnel SSL (puerto 443):${plain}"
        journalctl -u stunnel4 -n 10 --no-pager 2>/dev/null || true
    fi
    pause
}

is_joif_firewall_active() {
    (iptables -C OUTPUT -j JOIF_FW_TORRENT \
        || iptables -C OUTPUT -j JOIF_FW_SPAM \
        || iptables -C OUTPUT -j JOIF_FW_SSRF \
        || iptables -C OUTPUT -j JOIF_FW_CUSTOM) >/dev/null 2>&1
}

mostrar_estado_protocolos() {
    ui_title "ESTADO DE PROTOCOLOS Y SERVICIOS EN VIVO"
    print_row() {
        local label="$1" ok="$2" extra="${3:-}"
        if [ "$ok" -eq 1 ]; then
            printf "  ${white}%-30s${plain} ${green}● ACTIVO${plain} %s\n" "$label" "$extra"
        else
            printf "  ${white}%-30s${plain} ${red}○ INACTIVO${plain}\n" "$label"
        fi
    }

    local s_ssh=0 s_api=0 s_ws=0 s_ssl=0 s_bad=0 s_lim=0 s_fw=0 s_bbr=0 s_sdns=0
    local ws_ports
    ws_ports=$(get_env_val "PROXY_PORTS" "80")
    (systemctl is-active --quiet ssh || systemctl is-active --quiet sshd) 2>/dev/null && s_ssh=1
    systemctl is-active --quiet joif 2>/dev/null && s_api=1
    systemctl is-active --quiet joif-proxy 2>/dev/null && s_ws=1
    systemctl is-active --quiet stunnel4 2>/dev/null && s_ssl=1
    (systemctl is-active --quiet badvpn-7300 || pgrep -x badvpn-udpgw >/dev/null) 2>/dev/null && s_bad=1
    systemctl is-active --quiet joif-limitador 2>/dev/null && s_lim=1
    is_joif_firewall_active && s_fw=1
    sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null | grep -qx 'bbr' && s_bbr=1
    iptables -t nat -C OUTPUT -j JOIF_SMARTDNS_OUT >/dev/null 2>&1 && s_sdns=1

    print_row "OpenSSH (Puerto 22)" "$s_ssh"
    print_row "JOIF CheckUser API" "$s_api" "(:$(get_api_port))"
    print_row "WebSocket Proxy" "$s_ws" "(:${ws_ports})"
    print_row "SSL Stunnel (Puerto 443)" "$s_ssl"
    print_row "BadVPN UDP-GW (7300/7200)" "$s_bad"
    print_row "Limitador Inteligente" "$s_lim"
    print_row "Escudo Anti-Torrent/SPAM" "$s_fw"
    print_row "TCP BBR (Kernel)" "$s_bbr"
    print_row "Smart DNS Cliente (AR)" "$s_sdns"
    ui_line
    pause
}

menu_protocolos() {
    while true; do
        draw_header
        fw_badge="${red}[OFF]${plain}"
        if is_joif_firewall_active; then
            fw_badge="${green}[ON]${plain}"
        fi
        ws_ports_lbl=$(get_env_val "PROXY_PORTS" "80")

        echo -e "  ${yellow}PROTOCOLOS VPN Y TÚNELES${plain}"
        ui_subline
        echo -e "  ${green}[1]${plain} Proxy WebSocket Multi-Puerto + /panel ${cyan}[:${ws_ports_lbl}]${plain}"
        echo -e "  ${green}[2]${plain} BadVPN UDP-GW (Puertos 7300 y 7200)"
        echo -e "  ${green}[3]${plain} SSL / TLS Stunnel (Puerto 443 -> WS 80)"
        echo -e "  ${green}[4]${plain} Firewall Anti-Torrent & Anti-SPAM   ${fw_badge}"
        echo -e "  ${green}[5]${plain} Estado de protocolos en vivo"
        echo -e "  ${red}[0]${plain} Volver al menú principal"
        ui_line
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_prot

        case "$opt_prot" in
            1) gestionar_ws_proxy ;;
            2) gestionar_badvpn ;;
            3) gestionar_stunnel ;;
            4) bash "${SCRIPT_DIR}/firewall_manager.sh" ;;
            5) mostrar_estado_protocolos ;;
            0|00) break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "${1:-}" == "--apply-badvpn" ]]; then
        _bad_bin=$(find_badvpn_bin || true)
        [ -n "$_bad_bin" ] && install_badvpn_units "$_bad_bin"
        exit $?
    fi
    menu_protocolos "$@"
fi
