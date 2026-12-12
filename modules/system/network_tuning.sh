#!/bin/bash
# ==============================================================================
#  🚀 SCRIPT DE OPTIMIZACIÓN DE RED Y SSH PARA VPS VPN (JOIF CLOUD)
#  Ajustes de TCP BBR, Búferes del Kernel, OpenSSH y BadVPN para baja latencia
# ==============================================================================

# Colores
red='\033[1;31m'
green='\033[1;32m'
yellow='\033[1;33m'
blue='\033[1;34m'
cyan='\033[1;36m'
white='\033[1;37m'
plain='\033[0m'

clear
echo -e "${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"
echo -e " ⚡ ${yellow}OPTIMIZACIÓN DE RED Y TCP BBR EN VPS${plain} ⚡"
echo -e "    ${green}Aceleración Gaming, Anti-Bufferbloat y Baja Latencia${plain}"
echo -e "${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"

echo -e "\n ${yellow}[*] Paso 1: Habilitando módulo de congestión TCP BBR...${plain}"
mkdir -p /etc/modules-load.d /etc/sysctl.d
printf 'tcp_bbr\n' > /etc/modules-load.d/joif-bbr.conf
chmod 644 /etc/modules-load.d/joif-bbr.conf
modprobe tcp_bbr 2>/dev/null || true

TOTAL_RAM_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 1024)
[[ ! "$TOTAL_RAM_MB" =~ ^[0-9]+$ ]] && TOTAL_RAM_MB=1024
if [ "$TOTAL_RAM_MB" -le 1536 ]; then
    TCP_MEM_MAX=1048576
    TCP_RMEM_LINE="4096 131072 1048576"
    TCP_WMEM_LINE="4096 65536 1048576"
    SYN_BACKLOG_VAL=2048
else
    TCP_MEM_MAX=16777216
    TCP_RMEM_LINE="4096 131072 16777216"
    TCP_WMEM_LINE="4096 65536 16777216"
    SYN_BACKLOG_VAL=8192
fi

echo -e " ${yellow}[*] Paso 2: Aplicando configuración de kernel sysctl (RAM detectada: ${TOTAL_RAM_MB} MB)...${plain}"
cat << EOF > /etc/sysctl.d/99-vpn-tuning.conf
# Cola de paquetes FQ y Algoritmo de Congestión BBR (Google)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# TCP Fast Open para clientes y servidores (0-RTT TCP)
net.ipv4.tcp_fastopen = 3

# Evitar slow-start tras reposo (crucial para no sufrir lag en 4G/LTE)
net.ipv4.tcp_slow_start_after_idle = 0

# Límite de búfer de cola no enviada para minimizar latencia (anti-bufferbloat)
net.ipv4.tcp_notsent_lowat = 32768

# Descubrimiento dinámico de MTU para evitar agujeros negros de paquetes en 4G
net.ipv4.tcp_mtu_probing = 1

# Reutilización rápida de sockets en TIME_WAIT para alta concurrencia
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15

# Escalado de ventana TCP para aprovechar todo el ancho de banda
net.ipv4.tcp_adv_win_scale = 1
net.ipv4.tcp_moderate_rcvbuf = 1

# Optimización de búferes de recepción y envío TCP adaptados a RAM (${TOTAL_RAM_MB} MB)
net.core.rmem_max = ${TCP_MEM_MAX}
net.core.wmem_max = ${TCP_MEM_MAX}
net.ipv4.tcp_rmem = ${TCP_RMEM_LINE}
net.ipv4.tcp_wmem = ${TCP_WMEM_LINE}

# Búferes UDP para gaming (Free Fire, COD, VoIP) y BadVPN
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 10000
net.ipv4.tcp_max_syn_backlog = ${SYN_BACKLOG_VAL}
vm.overcommit_memory = 0

# Reenvío de paquetes IP (IPv4 y IPv6)
net.ipv4.ip_forward = 1
EOF

sysctl_out=$(sysctl --system 2>&1)
sysctl_rc=$?
if [ "$sysctl_rc" -ne 0 ]; then
    echo -e " ${yellow}⚠ sysctl --system finalizó con advertencias/errores (código ${sysctl_rc}); algunos parámetros del kernel pueden no haberse aplicado:${plain}"
    sysctl_errs=$(printf '%s\n' "$sysctl_out" | grep -iE 'error|invalid|denied|cannot|unknown|no such|failed|permission|read-only|sysctl:' | tail -n 10 || true)
    if [ -n "$sysctl_errs" ]; then
        printf '%s\n' "$sysctl_errs" | sed 's/^/   /'
    elif [ -n "$sysctl_out" ]; then
        printf '%s\n' "$sysctl_out" | tail -n 10 | sed 's/^/   /'
    fi
else
    echo -e " ${green}✔ Módulo TCP BBR, búferes y colas FQ aplicados con éxito.${plain}"
fi

echo -e "\n ${yellow}[*] Paso 3: Optimizando servidor OpenSSH para baja latencia...${plain}"
mkdir -p /etc/ssh/sshd_config.d
SSH_CONF="/etc/ssh/sshd_config.d/99-vpn-speed.conf"
SSH_BACKUP=""
SSH_AUTH_CONF="/etc/ssh/sshd_config.d/01-password-auth.conf"
SSH_AUTH_BACKUP=""

if [ -f "$SSH_CONF" ]; then
    SSH_BACKUP="${SSH_CONF}.bak.$(date +%s).$$"
    cp -a "$SSH_CONF" "$SSH_BACKUP"
fi

if [ -f "$SSH_AUTH_CONF" ]; then
    SSH_AUTH_BACKUP="${SSH_AUTH_CONF}.bak.$(date +%s).$$"
    if ! cp -a "$SSH_AUTH_CONF" "$SSH_AUTH_BACKUP"; then
        SSH_AUTH_BACKUP=""
    fi
fi

# Filtra una lista separada por comas dejando solo los algoritmos soportados por el OpenSSH instalado
filter_ssh_algos() {
    local query_type="$1"
    local desired="$2"
    local supported
    supported=$(ssh -Q "$query_type" 2>/dev/null || true)
    if [ -z "$supported" ]; then
        echo ""
        return
    fi
    local result=""
    local algo
    IFS=',' read -ra list <<< "$desired"
    for algo in "${list[@]}"; do
        if grep -qxF "$algo" <<< "$supported"; then
            result="${result:+${result},}${algo}"
        fi
    done
    echo "$result"
}

CIPHERS_LIST=$(filter_ssh_algos cipher "aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr")
KEX_LIST=$(filter_ssh_algos kex "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256")
MACS_LIST=$(filter_ssh_algos mac "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256,hmac-sha2-512")
KEYS_LIST=$(filter_ssh_algos key "ssh-ed25519,ecdsa-sha2-nistp256")

{
    cat << 'EOF'
# Keepalive para evitar cortes de antena 4G / NAT de la operadora
ClientAliveInterval 20
ClientAliveCountMax 3
TCPKeepAlive yes
LoginGraceTime 20

# Desactivar compresión SSH (ahorra CPU del servidor y reduce 5-10ms de latencia)
Compression no

# Desactivar resolución inversa de DNS (conexión instantánea sin esperas)
UseDNS no

# Permitir ráfagas de conexiones concurrentes para pools y múltiples usuarios
MaxStartups 100:30:200

# Hardening anti-SSRF / anti-abuso (joif-security-gate)
GatewayPorts no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserRC no
EOF
    [ -n "$CIPHERS_LIST" ] && echo "Ciphers ${CIPHERS_LIST}"
    [ -n "$KEX_LIST" ] && echo "KexAlgorithms ${KEX_LIST}"
    [ -n "$MACS_LIST" ] && echo "MACs ${MACS_LIST}"
    if [ -n "$KEYS_LIST" ]; then
        echo "HostKeyAlgorithms +${KEYS_LIST}"
        echo "PubkeyAcceptedAlgorithms +${KEYS_LIST}"
    fi
} > "$SSH_CONF"

# Sincronizar 01-password-auth.conf (OpenSSH aplica precedencia first-match-wins)
if [ -f "$SSH_AUTH_CONF" ] && [ -n "$SSH_AUTH_BACKUP" ] && [ -f "$SSH_AUTH_BACKUP" ]; then
    [ -s "$SSH_AUTH_CONF" ] && [ -n "$(tail -c 1 "$SSH_AUTH_CONF" 2>/dev/null)" ] && printf '\n' >> "$SSH_AUTH_CONF"
    if grep -qE '^[[:space:]]*ClientAliveInterval[[:space:]]+' "$SSH_AUTH_CONF"; then
        sed -i -E 's/^[[:space:]]*ClientAliveInterval[[:space:]]+.*/ClientAliveInterval 20/' "$SSH_AUTH_CONF"
    else
        echo "ClientAliveInterval 20" >> "$SSH_AUTH_CONF"
    fi
    if grep -qE '^[[:space:]]*ClientAliveCountMax[[:space:]]+' "$SSH_AUTH_CONF"; then
        sed -i -E 's/^[[:space:]]*ClientAliveCountMax[[:space:]]+.*/ClientAliveCountMax 3/' "$SSH_AUTH_CONF"
    else
        echo "ClientAliveCountMax 3" >> "$SSH_AUTH_CONF"
    fi
fi

# Asegurar directorio de separación de privilegios antes de validar con sshd -t
mkdir -p /run/sshd
chmod 0755 /run/sshd

if sshd -t 2>/dev/null; then
    [ -n "$SSH_BACKUP" ] && rm -f "$SSH_BACKUP"
    [ -n "$SSH_AUTH_BACKUP" ] && rm -f "$SSH_AUTH_BACKUP"
    if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; then
        echo -e " ${green}✔ OpenSSH validado (sshd -t) y recargado con éxito.${plain}"
    elif systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null; then
        echo -e " ${green}✔ OpenSSH validado (sshd -t) y reiniciado con éxito.${plain}"
    else
        echo -e " ${yellow}⚠ OpenSSH validado (sshd -t), pero no se pudo recargar/reiniciar el servicio automáticamente.${plain}"
    fi
else
    echo -e " ${red}✖ Error: sshd -t falló. Revirtiendo cambios para proteger el acceso SSH...${plain}"
    if [ -n "$SSH_BACKUP" ] && [ -f "$SSH_BACKUP" ]; then
        mv -f "$SSH_BACKUP" "$SSH_CONF"
    else
        rm -f "$SSH_CONF"
    fi
    if [ -n "$SSH_AUTH_BACKUP" ] && [ -f "$SSH_AUTH_BACKUP" ]; then
        mv -f "$SSH_AUTH_BACKUP" "$SSH_AUTH_CONF"
    fi
    echo -e " ${yellow}⚠ Se realizó rollback de la configuración SSH. El servicio SSH no fue reiniciado.${plain}"
fi

# Límites PAM anti-forkbomb por usuario VPN
mkdir -p /etc/security/limits.d
cat << 'EOF' > /etc/security/limits.d/99-joif-vpn.conf
* soft nproc 32
* hard nproc 64
root soft nproc unlimited
root hard nproc unlimited
EOF

echo -e "\n ${yellow}[*] Paso 4: Optimizando BadVPN UDP-GW (Puertos 7300 y 7200)...${plain}"
BADVPN_BIN="/usr/local/bin/badvpn-udpgw"
[ ! -f "$BADVPN_BIN" ] && BADVPN_BIN=$(command -v badvpn-udpgw 2>/dev/null || echo "/usr/bin/badvpn-udpgw")

if [ -x "$BADVPN_BIN" ]; then
    getent group joif_tunnels >/dev/null 2>&1 || groupadd -r joif_tunnels 2>/dev/null || true
    if [ -x /root/joif-core/modules/network/protocol_manager.sh ]; then
        bash /root/joif-core/modules/network/protocol_manager.sh --apply-badvpn >/dev/null 2>&1 || true
    else
        cat << EOF > /etc/systemd/system/badvpn-7300.service
[Unit]
Description=BadVPN UDP Gateway (Port 7300)
After=network.target

[Service]
Type=simple
User=nobody
Group=joif_tunnels
NoNewPrivileges=true
PrivateTmp=true
ExecStart=$BADVPN_BIN --listen-addr 127.0.0.1:7300 --max-clients 1000 --max-connections-for-client 500 --client-socket-sndbuf 65536
Restart=always
RestartSec=2
TimeoutStopSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

        cat << EOF > /etc/systemd/system/badvpn-7200.service
[Unit]
Description=BadVPN UDP Gateway (Port 7200)
After=network.target

[Service]
Type=simple
User=nobody
Group=joif_tunnels
NoNewPrivileges=true
PrivateTmp=true
ExecStart=$BADVPN_BIN --listen-addr 127.0.0.1:7200 --max-clients 1000 --max-connections-for-client 500 --client-socket-sndbuf 65536
Restart=always
RestartSec=2
TimeoutStopSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

        systemctl daemon-reload >/dev/null 2>&1
        systemctl enable badvpn-7300 badvpn-7200 >/dev/null 2>&1
        systemctl restart badvpn-7300 badvpn-7200 >/dev/null 2>&1
    fi
    echo -e " ${green}✔ BadVPN optimizado para 500 conexiones UDP por cliente y aislado en grupo joif_tunnels.${plain}"
else
    echo -e " ${yellow}[*] BadVPN aún no instalado (actívalo desde: menu -> 2 -> 2).${plain}"
fi

systemctl is-active --quiet badvpn-7300.service && echo -e " ${green}✔ badvpn-7300: ACTIVO${plain}" || echo -e " ${red}⚠ badvpn-7300: INACTIVO${plain}"
systemctl is-active --quiet badvpn-7200.service && echo -e " ${green}✔ badvpn-7200: ACTIVO${plain}" || echo -e " ${red}⚠ badvpn-7200: INACTIVO${plain}"

echo -e "\n${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"
echo -e " ${green}🎉 ¡OPTIMIZACIÓN DEL SERVIDOR VPS COMPLETADA!${plain}"
echo -e "${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"
echo ""
read -p "Presiona [Enter] para continuar..."
