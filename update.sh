#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Actualizador Rápido (Git Pull Oficial)
# =========================================================================

main() {
    clear
    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
    echo -e "  \033[1;32mJOIF CLOUD v2.0\033[0m \033[0;90m│\033[0m \033[1;33mActualizando desde GitHub...\033[0m"
    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"

    local SUCCESS=0
    if [ -d "/root/joif-core/.git" ]; then
        cd /root/joif-core || exit 1
        local BACKUP_DIR="${JOIF_BACKUP_DIR:-/root/joif-backups}"
        local local_status="" local_diff="" patch_file=""
        local_status=$(git status --porcelain 2>/dev/null || true)
        if [ -n "$local_status" ]; then
            local_diff=$(git diff HEAD 2>/dev/null || true)
            [ -z "$local_diff" ] && local_diff=$(git diff 2>/dev/null || true)
            if [ -n "$local_diff" ]; then
                if ! mkdir -p "$BACKUP_DIR"; then
                    echo -e " \033[1;31m✖ Error: No se pudo crear ${BACKUP_DIR} para respaldar cambios locales.\033[0m"
                    exit 1
                fi
                patch_file="${BACKUP_DIR}/pre-update-$(date +%Y%m%d_%H%M%S).patch"
                if ! printf '%s\n' "$local_diff" > "$patch_file"; then
                    echo -e " \033[1;31m✖ Error: No se pudo guardar el respaldo en ${patch_file}.\033[0m"
                    exit 1
                fi
                chmod 600 "$patch_file" 2>/dev/null || true
                echo -e " \033[1;33m[*] Cambios locales rastreados respaldados en: ${patch_file}\033[0m"
            fi
        fi
        local attempt
        for attempt in 1 2 3; do
            if git fetch origin main >/dev/null 2>&1 && git reset --hard origin/main >/dev/null 2>&1; then
                SUCCESS=1
                break
            fi
            if [ "$attempt" -lt 3 ]; then
                echo -e " \033[1;33m[*] Reintentando actualización Git (${attempt}/3)...\033[0m"
                sleep 2
            fi
        done
    else
        echo -e " \033[1;31m✖ No se encontró un repositorio Git válido en /root/joif-core.\033[0m"
        exit 1
    fi

    if [ "$SUCCESS" != "1" ]; then
        echo -e " \033[1;31m✖ Error al actualizar el repositorio desde origin/main tras 3 intentos.\033[0m"
        exit 1
    fi

    chmod +x /root/joif-core/menu.sh /root/joif-core/update.sh /root/joif-core/limitador.sh 2>/dev/null || true
    chmod -R +x /root/joif-core/core /root/joif-core/modules 2>/dev/null || true

    unalias menu 2>/dev/null || true
    sed -i '/alias menu=/d' /root/.bashrc 2>/dev/null || true
    rm -f /usr/local/bin/menu /bin/menu
    ln -sf /root/joif-core/menu.sh /usr/bin/menu
    ln -sf /root/joif-core/update.sh /usr/bin/joif-update
    ln -sf /root/joif-core/update.sh /usr/local/bin/joif-update
    ln -sf /root/joif-core/modules/system/network_tuning.sh /usr/bin/joif-bbr
    ln -sf /root/joif-core/modules/system/network_tuning.sh /usr/bin/bbr
    ln -sf /root/joif-core/modules/network/smartdns_client.sh /usr/local/bin/joif-smartdns
    ln -sf /root/joif-core/modules/network/firewall_manager.sh /usr/local/bin/joif-firewall
    hash -r

    # Instalar o sincronizar dependencias Node si falta ws o cambió package-lock.json
    local LOCK_FILE="/root/joif-core/package-lock.json"
    local LOCK_MARK="/root/joif-core/node_modules/.joif-lock.sha256"
    local NEED_NPM_INSTALL=0
    if [ ! -d /root/joif-core/node_modules/ws ]; then
        NEED_NPM_INSTALL=1
    elif [ -f "$LOCK_FILE" ] && command -v sha256sum >/dev/null 2>&1; then
        local CUR_LOCK_HASH OLD_LOCK_HASH
        CUR_LOCK_HASH=$(sha256sum "$LOCK_FILE" 2>/dev/null | awk '{print $1}')
        OLD_LOCK_HASH=$(cat "$LOCK_MARK" 2>/dev/null || true)
        [ -n "$CUR_LOCK_HASH" ] && [ "$CUR_LOCK_HASH" != "$OLD_LOCK_HASH" ] && NEED_NPM_INSTALL=1
    fi
    if [ "$NEED_NPM_INSTALL" = "1" ] && command -v npm >/dev/null 2>&1; then
        local total_ram_mb
        total_ram_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 1024)
        [[ ! "$total_ram_mb" =~ ^[0-9]+$ ]] && total_ram_mb=1024
        if [ "$total_ram_mb" -le 1536 ] && [ -z "$(swapon --show --noheadings 2>/dev/null)" ]; then
            echo -e " \033[1;33m[*] RAM <= 1536 MB (${total_ram_mb} MB) sin SWAP activo: habilitando SWAP automático...\033[0m"
            bash /root/joif-core/modules/system/swap_manager.sh --auto >/dev/null 2>&1 || true
        fi
        echo -e " \033[1;33m[*] Instalando dependencias Node actualizadas...\033[0m"
        local npm_output=""
        if npm_output=$(npm --prefix /root/joif-core install --omit=dev --no-audit --no-fund 2>&1); then
            if [ -f "$LOCK_FILE" ] && [ -d /root/joif-core/node_modules ] && command -v sha256sum >/dev/null 2>&1; then
                sha256sum "$LOCK_FILE" | awk '{print $1}' > "$LOCK_MARK" 2>/dev/null || true
            fi
        else
            echo -e " \033[1;31m✖ Advertencia: 'npm install' falló (continuando migración SSH y servicios).\033[0m"
            if [ -n "$npm_output" ]; then
                echo -e " \033[1;33m$(printf '%s\n' "$npm_output" | tail -n 5)\033[0m"
            fi
        fi
    fi

    # Asegurar hardening SSH (validado con sshd -t + rollback) y límites PAM nproc
    mkdir -p /etc/ssh/sshd_config.d /run/sshd /etc/security/limits.d
    chmod 0755 /run/sshd
    local HARDEN_CONF="/etc/ssh/sshd_config.d/90-joif-hardening.conf"
    if [ ! -f "$HARDEN_CONF" ]; then
        cat << 'EOF' > "$HARDEN_CONF"
GatewayPorts no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserRC no
EOF
        if sshd -t 2>/dev/null; then
            systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
        else
            rm -f "$HARDEN_CONF"
        fi
    fi

    # Migrar keepalive OpenSSH legado (30s/15s -> 20s x 3) con backup, validación sshd -t y rollback
    local SSH_KEEPALIVE_CHANGED=0
    ensure_trailing_newline() {
        local f="$1"
        if [ -s "$f" ] && [ -n "$(tail -c 1 "$f" 2>/dev/null)" ]; then
            printf '\n' >> "$f"
        fi
    }
    migrate_ssh_keepalive() {
        local conf="$1"
        local old_interval="$2"
        if [ -f "$conf" ] && grep -qE "^[[:space:]]*ClientAliveInterval[[:space:]]+${old_interval}([[:space:]]|$)" "$conf"; then
            local bak="${conf}.bak.$(date +%s).$$"
            if cp -a "$conf" "$bak"; then
                sed -i -E "s/^[[:space:]]*ClientAliveInterval[[:space:]]+${old_interval}([[:space:]]+.*|$)/ClientAliveInterval 20/" "$conf"
                if grep -qE '^[[:space:]]*ClientAliveCountMax[[:space:]]+' "$conf"; then
                    sed -i -E 's/^[[:space:]]*ClientAliveCountMax[[:space:]]+.*/ClientAliveCountMax 3/' "$conf"
                else
                    ensure_trailing_newline "$conf"
                    echo "ClientAliveCountMax 3" >> "$conf"
                fi
                if sshd -t 2>/dev/null; then
                    rm -f "$bak"
                    SSH_KEEPALIVE_CHANGED=1
                else
                    mv -f "$bak" "$conf"
                fi
            fi
        fi
    }
    migrate_ssh_keepalive "/etc/ssh/sshd_config.d/01-password-auth.conf" "30"
    migrate_ssh_keepalive "/etc/ssh/sshd_config.d/99-vpn-speed.conf" "15"

    local VPN_SPEED_CONF="/etc/ssh/sshd_config.d/99-vpn-speed.conf"
    if [ -f "$VPN_SPEED_CONF" ]; then
        local SPEED_CHANGED=0
        local SPEED_BAK="${VPN_SPEED_CONF}.bak.$(date +%s).$$"
        if cp -a "$VPN_SPEED_CONF" "$SPEED_BAK"; then
            if grep -qE '^[[:space:]]*Ciphers[[:space:]]+chacha20-poly1305@openssh\.com,aes128-gcm@openssh\.com,aes256-gcm@openssh\.com' "$VPN_SPEED_CONF"; then
                sed -i -E 's/^[[:space:]]*Ciphers[[:space:]]+chacha20-poly1305@openssh\.com,aes128-gcm@openssh\.com,aes256-gcm@openssh\.com/Ciphers aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com/' "$VPN_SPEED_CONF"
                SPEED_CHANGED=1
            fi
            if ! grep -qE '^[[:space:]]*LoginGraceTime[[:space:]]+' "$VPN_SPEED_CONF"; then
                ensure_trailing_newline "$VPN_SPEED_CONF"
                echo "LoginGraceTime 20" >> "$VPN_SPEED_CONF"
                SPEED_CHANGED=1
            fi
            if [ "$SPEED_CHANGED" = "1" ]; then
                if sshd -t 2>/dev/null; then
                    rm -f "$SPEED_BAK"
                    SSH_KEEPALIVE_CHANGED=1
                else
                    mv -f "$SPEED_BAK" "$VPN_SPEED_CONF"
                fi
            else
                rm -f "$SPEED_BAK"
            fi
        fi
    fi

    if [ "$SSH_KEEPALIVE_CHANGED" = "1" ] && sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi

    local SYSCTL_TUNING="/etc/sysctl.d/99-vpn-tuning.conf"
    local LOWAT_RE='^([[:space:]]*)net\.ipv4\.tcp_notsent_lowat[[:space:]]*=[[:space:]]*16384([[:space:]]*(#.*)?)$'
    if [ -f "$SYSCTL_TUNING" ] && grep -qE "$LOWAT_RE" "$SYSCTL_TUNING"; then
        sed -i -E "s/${LOWAT_RE}/\\1net.ipv4.tcp_notsent_lowat = 32768\\2/" "$SYSCTL_TUNING"
        sysctl -w net.ipv4.tcp_notsent_lowat=32768 >/dev/null 2>&1 || true
    fi
    if [ ! -f /etc/security/limits.d/99-joif-vpn.conf ]; then
        cat << 'EOF' > /etc/security/limits.d/99-joif-vpn.conf
* soft nproc 32
* hard nproc 64
root soft nproc unlimited
root hard nproc unlimited
EOF
    fi

    # Limpiar servicio duplicado heredado si existía
    if systemctl list-unit-files 2>/dev/null | grep -q '^joif-api\.service'; then
        systemctl stop joif-api 2>/dev/null || true
        systemctl disable joif-api 2>/dev/null || true
        rm -f /etc/systemd/system/joif-api.service
        systemctl daemon-reload
    fi

    # Asegurar Environment=NODE_ENV=production y TimeoutStopSec=5 en joif.service
    local JOIF_SVC="/etc/systemd/system/joif.service"
    if [ -f "$JOIF_SVC" ] && grep -qE '^[[:space:]]*\[Service\][[:space:]]*$' "$JOIF_SVC"; then
        local JOIF_SVC_CHANGED=0
        if ! grep -qE '^[[:space:]]*Environment=.*NODE_ENV=production([[:space:]]|$)' "$JOIF_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a Environment=NODE_ENV=production' "$JOIF_SVC"
            JOIF_SVC_CHANGED=1
        fi
        if ! grep -qE '^[[:space:]]*TimeoutStopSec=' "$JOIF_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a TimeoutStopSec=5' "$JOIF_SVC"
            JOIF_SVC_CHANGED=1
        fi
        if [ "$JOIF_SVC_CHANGED" = "1" ]; then
            systemctl daemon-reload 2>/dev/null || true
        fi
    fi

    # Asegurar TimeoutStopSec=5 en joif-proxy.service para evitar demoras de 90s al reiniciar
    local JOIF_PROXY_SVC="/etc/systemd/system/joif-proxy.service"
    if [ -f "$JOIF_PROXY_SVC" ] && grep -qE '^[[:space:]]*\[Service\][[:space:]]*$' "$JOIF_PROXY_SVC" && ! grep -qE '^[[:space:]]*TimeoutStopSec=' "$JOIF_PROXY_SVC"; then
        sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a TimeoutStopSec=5' "$JOIF_PROXY_SVC"
        systemctl daemon-reload 2>/dev/null || true
    fi

    # Migrar joif-telegram.service existente (NODE_ENV=production, NODE_OPTIONS, TimeoutStopSec=5, MemoryHigh=96M)
    local JOIF_TG_SVC="/etc/systemd/system/joif-telegram.service"
    if [ -f "$JOIF_TG_SVC" ] && grep -qE '^[[:space:]]*\[Service\][[:space:]]*$' "$JOIF_TG_SVC"; then
        local TG_SVC_CHANGED=0
        if ! grep -qE '^[[:space:]]*MemoryHigh=' "$JOIF_TG_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a MemoryHigh=96M' "$JOIF_TG_SVC"
            TG_SVC_CHANGED=1
        fi
        if ! grep -qE '^[[:space:]]*TimeoutStopSec=' "$JOIF_TG_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a TimeoutStopSec=5' "$JOIF_TG_SVC"
            TG_SVC_CHANGED=1
        fi
        if ! grep -qE '^[[:space:]]*Environment=.*NODE_OPTIONS=' "$JOIF_TG_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a Environment=NODE_OPTIONS=--max-old-space-size=96' "$JOIF_TG_SVC"
            TG_SVC_CHANGED=1
        fi
        if ! grep -qE '^[[:space:]]*Environment=.*NODE_ENV=production([[:space:]"'\'']|$)' "$JOIF_TG_SVC"; then
            sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a Environment=NODE_ENV=production' "$JOIF_TG_SVC"
            TG_SVC_CHANGED=1
        fi
        if [ "$TG_SVC_CHANGED" = "1" ]; then
            systemctl daemon-reload 2>/dev/null || true
        fi
    fi

    getent group joif_tunnels >/dev/null 2>&1 || groupadd -r joif_tunnels 2>/dev/null || true

    # Migrar badvpn-7300 / badvpn-7200 existentes a User=nobody + Group=joif_tunnels + TimeoutStopSec=5
    local BADVPN_MIGRATED=0
    local badvpn_port badvpn_svc
    for badvpn_port in 7300 7200; do
        badvpn_svc="/etc/systemd/system/badvpn-${badvpn_port}.service"
        if [ -f "$badvpn_svc" ] && grep -qE '^[[:space:]]*\[Service\][[:space:]]*$' "$badvpn_svc"; then
            if grep -qE '^[[:space:]]*User=root([[:space:]]|$)' "$badvpn_svc"; then
                sed -i -E 's/^[[:space:]]*User=root([[:space:]]|$)/User=nobody\1/' "$badvpn_svc"
                BADVPN_MIGRATED=1
            fi
            if ! grep -qE '^[[:space:]]*Group=joif_tunnels([[:space:]]|$)' "$badvpn_svc"; then
                sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a Group=joif_tunnels' "$badvpn_svc"
                BADVPN_MIGRATED=1
            fi
            if ! grep -qE '^[[:space:]]*TimeoutStopSec=' "$badvpn_svc"; then
                sed -i '/^[[:space:]]*\[Service\][[:space:]]*$/a TimeoutStopSec=5' "$badvpn_svc"
                BADVPN_MIGRATED=1
            fi
        fi
    done
    if [ "$BADVPN_MIGRATED" = "1" ]; then
        systemctl daemon-reload 2>/dev/null || true
    fi

    echo -e " \033[1;33m[*] Reiniciando servicios activos...\033[0m"
    systemctl is-active --quiet joif-proxy && systemctl restart joif-proxy 2>/dev/null || true
    systemctl is-active --quiet joif-limitador && systemctl restart joif-limitador 2>/dev/null || true
    systemctl is-active --quiet badvpn-7300 && systemctl restart badvpn-7300 2>/dev/null || true
    systemctl is-active --quiet badvpn-7200 && systemctl restart badvpn-7200 2>/dev/null || true
    systemctl is-active --quiet joif-smartdns-watchdog && systemctl restart joif-smartdns-watchdog 2>/dev/null || true
    systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram 2>/dev/null || true
    bash /root/joif-core/modules/network/firewall_manager.sh --apply >/dev/null 2>&1 || true

    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
    echo -e " \033[1;32m✔ Actualización aplicada correctamente.\033[0m"
    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"

    # Reiniciar joif.service como ÚLTIMA acción (--no-block) para no morir a mitad
    # cuando se invoca vía TRIGGER_UPDATE desde el cgroup de joif.service.
    systemctl restart --no-block joif 2>/dev/null || true
}

main "$@"
