#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Actualizador Rápido (Git Pull Oficial)
# =========================================================================

clear
echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
echo -e "  \033[1;32mJOIF CLOUD v2.0\033[0m \033[0;90m│\033[0m \033[1;33mActualizando desde GitHub...\033[0m"
echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"

SUCCESS=0
if [ -d "/root/joif-core/.git" ]; then
    cd /root/joif-core || exit 1
    if git fetch origin main >/dev/null 2>&1 && git reset --hard origin/main >/dev/null 2>&1; then
        SUCCESS=1
    fi
fi

if [ "$SUCCESS" != "1" ]; then
    echo -e " \033[1;33m[*] Descargando paquete de respaldo...\033[0m"
    tmp_zip=$(mktemp /tmp/joif-core-XXXXXX.zip)
    if [ -n "$tmp_zip" ]; then
        if wget -qO "$tmp_zip" "https://repo.juanconnect.online/joif-repo.zip?t=$(date +%s)" \
            && [ -s "$tmp_zip" ] \
            && unzip -tq "$tmp_zip" >/dev/null 2>&1 \
            && unzip -qo "$tmp_zip" -d /root/joif-core >/dev/null 2>&1; then
            SUCCESS=1
        fi
        rm -f "$tmp_zip"
    fi
fi

if [ "$SUCCESS" = "1" ]; then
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

    # Instalar dependencias nuevas de Node (ej. ws para Auspex Sync) si faltan
    if [ ! -d /root/joif-core/node_modules/ws ] && command -v npm >/dev/null 2>&1; then
        echo -e " \033[1;33m[*] Instalando dependencias Node actualizadas...\033[0m"
        npm --prefix /root/joif-core install --omit=dev --no-audit --no-fund >/dev/null 2>&1 || true
    fi

    # Asegurar hardening SSH (validado con sshd -t + rollback) y límites PAM nproc
    mkdir -p /etc/ssh/sshd_config.d /run/sshd /etc/security/limits.d
    chmod 0755 /run/sshd
    HARDEN_CONF="/etc/ssh/sshd_config.d/90-joif-hardening.conf"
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
    SSH_KEEPALIVE_CHANGED=0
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
    if [ "$SSH_KEEPALIVE_CHANGED" = "1" ] && sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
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

    # Asegurar Environment=NODE_ENV=production en joif.service
    JOIF_SVC="/etc/systemd/system/joif.service"
    if [ -f "$JOIF_SVC" ] && grep -q '^\[Service\]' "$JOIF_SVC" && ! grep -qE '^[[:space:]]*Environment=.*NODE_ENV=production([[:space:]]|$)' "$JOIF_SVC"; then
        sed -i '/^\[Service\][[:space:]]*$/a Environment=NODE_ENV=production' "$JOIF_SVC"
        systemctl daemon-reload 2>/dev/null || true
    fi

    echo -e " \033[1;33m[*] Reiniciando servicios activos...\033[0m"
    systemctl is-active --quiet joif-proxy && systemctl restart joif-proxy 2>/dev/null || true
    systemctl is-active --quiet joif-limitador && systemctl restart joif-limitador 2>/dev/null || true
    systemctl is-active --quiet badvpn-7300 && systemctl restart badvpn-7300 2>/dev/null || true
    systemctl is-active --quiet badvpn-7200 && systemctl restart badvpn-7200 2>/dev/null || true
    systemctl is-active --quiet joif-smartdns-watchdog && systemctl restart joif-smartdns-watchdog 2>/dev/null || true
    systemctl is-active --quiet joif-telegram && systemctl restart joif-telegram 2>/dev/null || true
    if [ -f /etc/joif-firewall.conf ]; then
        bash /root/joif-core/modules/network/firewall_manager.sh --apply >/dev/null 2>&1 || true
    else
        getent group joif_tunnels >/dev/null 2>&1 || groupadd -r joif_tunnels 2>/dev/null || true
    fi

    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"
    echo -e " \033[1;32m✔ Actualización aplicada correctamente.\033[0m"
    echo -e "\033[1;36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"

    # Reiniciar joif.service como ÚLTIMA acción (--no-block) para no morir a mitad
    # cuando se invoca vía TRIGGER_UPDATE desde el cgroup de joif.service.
    systemctl restart --no-block joif 2>/dev/null || true
else
    echo -e " \033[1;31m✖ Error al actualizar el repositorio.\033[0m"
    exit 1
fi
