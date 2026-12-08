#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Desinstalador Completo y Seguro (Sin cortar SSH)
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

ui_title "DESINSTALADOR DE JOIF CLOUD"
echo -e "  ${white}Se detendrán y eliminarán todos los componentes de JOIF:${plain}"
echo -e "   • Servicios: joif, joif-proxy, joif-limitador, badvpn, smartdns-client"
echo -e "   • Reglas DNAT SmartDNS (JOIF_SMARTDNS_OUT), sysctl BBR y tuning SSH"
echo -e "   • Comandos globales: menu, joif-update, joif-bbr, bbr, joif-smartdns"
echo -e ""
echo -e "  ${green}✔ Tu servidor SSH y acceso root seguirán intactos.${plain}"
ui_line
read -r -p "$(echo -e "${yellow}¿Seguro que deseas desinstalar JOIF Cloud? [s/N]: ${plain}")" confirm_un
[[ ! "$confirm_un" =~ ^[SsYy]$ ]] && { echo -e "\n  ${green}Cancelado.${plain}"; sleep 1; exit 0; }

read -r -p "$(echo -e "${yellow}¿Respaldar la base de datos antes de borrar? [S/n]: ${plain}")" backup_db
read -r -p "$(echo -e "${yellow}¿Eliminar también las cuentas VPN de Linux? [s/N]: ${plain}")" purge_users

echo -e "\n${blue}[1/4] Deteniendo servicios activos antes de respaldar/purgar...${plain}"
JOIF_SERVICES=(joif joif-proxy joif-limitador joif-api joif-smartdns-client joif-smartdns-watchdog joif-firewall joif-telegram badvpn-dual badvpn badvpn-7300 badvpn-7200)
for svc in "${JOIF_SERVICES[@]}"; do
    systemctl stop "$svc" 2>/dev/null || true
done
if [ -f /etc/stunnel/stunnel.conf ] && grep -qE '^\[ssl-proxy\]' /etc/stunnel/stunnel.conf 2>/dev/null; then
    systemctl stop stunnel4 2>/dev/null || true
fi

if [[ ! "$backup_db" =~ ^[Nn]$ ]] && [ -f /root/joif-core/database.sqlite ]; then
    BACKUP_DEST="/root/joif-users-backup-$(date +%Y%m%d-%H%M).sqlite"
    BACKUP_OK=0
    if command -v sqlite3 >/dev/null 2>&1; then
        if sqlite3 /root/joif-core/database.sqlite ".backup '${BACKUP_DEST}'" 2>/dev/null && [ -s "$BACKUP_DEST" ]; then
            BACKUP_CHK=$(sqlite3 "$BACKUP_DEST" "PRAGMA integrity_check;" 2>/dev/null | tr -d '\r' || true)
            if [ "${BACKUP_CHK,,}" = "ok" ]; then
                BACKUP_OK=1
            fi
        fi
    elif [ ! -s /root/joif-core/database.sqlite-wal ] && cp -f /root/joif-core/database.sqlite "$BACKUP_DEST" 2>/dev/null && [ -s "$BACKUP_DEST" ]; then
        BACKUP_OK=1
    fi
    if [ "$BACKUP_OK" -ne 1 ]; then
        rm -f "$BACKUP_DEST" 2>/dev/null || true
        echo -e "  ${red}✖ Error: Falló la creación o verificación de integridad (PRAGMA integrity_check) del respaldo en ${BACKUP_DEST}.${plain}"
        echo -e "  ${red}✖ Desinstalación abortada antes de purgar usuarios o borrar /root/joif-core.${plain}"
        exit 1
    fi
    chmod 600 "$BACKUP_DEST" 2>/dev/null || true
    echo -e "  ${green}✔ Respaldo guardado en: ${BACKUP_DEST}${plain}"
fi

for svc in "${JOIF_SERVICES[@]}"; do
    systemctl disable "$svc" 2>/dev/null || true
    rm -f "/etc/systemd/system/${svc}.service"
done
if [ -f /etc/stunnel/stunnel.conf ] && grep -qE '^\[ssl-proxy\]' /etc/stunnel/stunnel.conf 2>/dev/null; then
    systemctl disable stunnel4 2>/dev/null || true
fi
systemctl daemon-reload

if [[ "$purge_users" =~ ^[SsYy]$ ]] && [ -f /root/joif-core/database.sqlite ]; then
    while IFS='|' read -r uname _uhwid; do
        target="${uname%$'\r'}"
        [ -z "$target" ] && continue
        case "${target,,}" in
            root|ubuntu|opc|debian|admin|nobody|sshd|systemd-network|www-data|postgres|mysql|daemon|bin|sys)
                continue
                ;;
        esac
        target_uid=$(getent passwd "$target" 2>/dev/null | cut -d: -f3)
        if [[ "$target_uid" =~ ^[0-9]+$ ]] && (( 10#$target_uid >= 1000 && 10#$target_uid < 65534 )); then
            pkill -KILL -u "$target" 2>/dev/null || true
            userdel -f -- "$target" 2>/dev/null || true
        fi
    done < <(sqlite3 -separator '|' /root/joif-core/database.sqlite "SELECT username, hwid FROM users;" 2>/dev/null)
    echo -e "  ${green}✔ Cuentas VPN de Linux eliminadas.${plain}"
fi

echo -e "${blue}[2/4] Limpiando reglas SmartDNS, Firewall, sysctl y configs drop-in SSH...${plain}"
bash /root/joif-core/modules/network/firewall_manager.sh --disable-all >/dev/null 2>&1 || true
while iptables -t nat -C OUTPUT -j JOIF_SMARTDNS_OUT >/dev/null 2>&1; do
    iptables -t nat -D OUTPUT -j JOIF_SMARTDNS_OUT 2>/dev/null || break
done
iptables -t nat -F JOIF_SMARTDNS_OUT 2>/dev/null || true
iptables -t nat -X JOIF_SMARTDNS_OUT 2>/dev/null || true
persist_firewall

rm -f /etc/joif-smartdns-client.conf /etc/joif-firewall.conf /var/log/joif-smartdns-failover.log /var/log/joif-limitador.log /var/log/joif-limitador.log.tmp /run/joif-smartdns-state
rm -f /etc/sysctl.d/99-vpn-tuning.conf /etc/sysctl.d/98-joif-swap.conf /etc/modules-load.d/joif-bbr.conf /etc/security/limits.d/99-joif-vpn.conf
rm -f /etc/ssh/sshd_config.d/99-vpn-speed.conf /etc/ssh/sshd_config.d/95-joif-banner.conf /etc/ssh/sshd_config.d/90-joif-hardening.conf
safe_reload_ssh 2>/dev/null || true
groupdel joif_tunnels 2>/dev/null || true

echo -e "${blue}[3/4] Eliminando comandos de terminal y autoinicio...${plain}"
rm -f /usr/bin/menu /usr/local/bin/menu /bin/menu /usr/bin/joif-update /usr/local/bin/joif-update /usr/bin/joif-bbr /usr/bin/bbr /usr/local/bin/joif-smartdns /usr/local/bin/joif-firewall /bin/JOIF-badvpn
sed -i '/alias menu=/d;\|/usr/bin/menu|d' /root/.bashrc 2>/dev/null || true

echo -e "${blue}[4/4] Removiendo directorio /root/joif-core...${plain}"
rm -rf /root/joif-core /tmp/core.zip /run/joif_public_ip /root/.JOIF_welcome_done /root/.JOIF_domain

echo -e "\n${green}✅ JOIF CLOUD desinstalado limpiamente. Tu acceso SSH sigue intacto.${plain}\n"
exit 0
