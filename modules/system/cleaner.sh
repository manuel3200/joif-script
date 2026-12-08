#!/bin/bash
# =========================================================
# JOIF Cloud - Limpiador del Sistema y Optimización de Memoria
# =========================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

trim_limitador_log() {
    local log_file="${JOIF_LIMITADOR_LOG:-/var/log/joif-limitador.log}"
    if [ -f "$log_file" ] && [ ! -L "$log_file" ]; then
        tail -n 100 "$log_file" > /var/log/joif-limitador.log.tmp 2>/dev/null \
            && mv -f /var/log/joif-limitador.log.tmp "$log_file"
    fi
}

trim_smartdns_log() {
    local log_file="${JOIF_SMARTDNS_FAILOVER_LOG:-/var/log/joif-smartdns-failover.log}"
    if [ -f "$log_file" ] && [ ! -L "$log_file" ]; then
        local tmp_file
        tmp_file=$(mktemp "${log_file}.tmp.XXXXXX" 2>/dev/null) || return 1
        if tail -n 200 "$log_file" > "$tmp_file" 2>/dev/null; then
            mv -f "$tmp_file" "$log_file" 2>/dev/null || rm -f "$tmp_file" 2>/dev/null || true
        else
            rm -f "$tmp_file" 2>/dev/null || true
        fi
    fi
}

menu_cleaner() {
    while true; do
        clear
        draw_header
        echo -e "${yellow}             [ LIMPIEZA Y OPTIMIZACIÓN DE VPS ]${plain}"
        echo -e "${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"
        echo -e " ${green}[1]${plain} > 🧹 Limpiar Caché de RAM (drop_caches)"
        echo -e " ${green}[2]${plain} > 📦 Limpiar paquetes huérfanos y caché APT"
        echo -e " ${green}[3]${plain} > 📜 Truncar registros y logs antiguos (/var/log)"
        echo -e " ${green}[4]${plain} > 🚀 LIMPIEZA COMPLETA PROFUNDA (Todo en uno)"
        echo -e " ${white}[0]${plain} > Volver"
        echo -e "${cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${plain}"
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_clean

        case $opt_clean in
            1)
                echo -e "\n${yellow}[*] Liberando memoria RAM de buffers y caché...${plain}"
                sync; echo 3 > /proc/sys/vm/drop_caches
                echo -e "${green}✔ Caché de RAM liberada exitosamente.${plain}"
                pause
                ;;
            2)
                echo -e "\n${yellow}[*] Limpiando paquetes y repositorios...${plain}"
                apt-get clean -y >/dev/null 2>&1
                apt-get autoremove -y >/dev/null 2>&1
                echo -e "${green}✔ Paquetes temporales y huérfanos eliminados.${plain}"
                pause
                ;;
            3)
                echo -e "\n${yellow}[*] Vaciando registros masivos...${plain}"
                journalctl --vacuum-time=3d >/dev/null 2>&1
                trim_limitador_log
                trim_smartdns_log
                echo -e "${green}✔ Logs reducidos y optimizados.${plain}"
                pause
                ;;
            4)
                echo -e "\n${yellow}[*] Ejecutando Limpieza Completa Profunda...${plain}"
                sync; echo 3 > /proc/sys/vm/drop_caches
                apt-get clean -y >/dev/null 2>&1
                apt-get autoremove -y >/dev/null 2>&1
                journalctl --vacuum-time=3d >/dev/null 2>&1
                trim_limitador_log
                trim_smartdns_log
                echo -e "${green}✔ ¡Limpieza profunda completada al 100%!${plain}"
                pause
                ;;
            0)
                break
                ;;
            *)
                echo -e "${red}Opción inválida.${plain}"
                sleep 1
                ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    menu_cleaner "$@"
fi
