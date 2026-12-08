#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Gestor del Bot de Telegram
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

ENV_FILE="${JOIF_ENV:-/root/joif-core/.env}"
TG_SVC="${JOIF_TG_SVC:-/etc/systemd/system/joif-telegram.service}"

set_env_tg() {
    local key="$1" val="$2"
    local env_file="${JOIF_ENV:-$ENV_FILE}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
    val="${val//$'\r'/}"
    val="${val//$'\n'/}"
    touch "$env_file"
    sed -i "/^${key}=/d" "$env_file"
    printf '%s=%s\n' "$key" "$val" >> "$env_file"
    chmod 600 "$env_file" 2>/dev/null || true
}

unset_env_tg() {
    local key="$1"
    local env_file="${JOIF_ENV:-$ENV_FILE}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
    [ -f "$env_file" ] || return 0
    sed -i "/^${key}=/d" "$env_file"
    chmod 600 "$env_file" 2>/dev/null || true
}

is_valid_telegram_admin_id() {
    [[ "${1:-}" =~ ^-?[0-9]+$ ]]
}

normalize_telegram_admin_user_ids() {
    printf '%s' "${1:-}" | tr -d '\r\n' | sed 's/[[:space:]]*,[[:space:]]*/,/g; s/^[[:space:]]*//; s/[[:space:]]*$//'
}

is_valid_telegram_admin_user_ids() {
    local raw="${1:-}"
    [[ "$raw" =~ ^[0-9]+(,[0-9]+)*$ ]] || return 1
    local part
    local -a parts=()
    IFS=',' read -ra parts <<< "$raw"
    for part in "${parts[@]}"; do
        [[ "$part" =~ ^0+$ ]] && return 1
    done
    return 0
}

activar_bot() {
    local env_file="${JOIF_ENV:-$ENV_FILE}"
    local tg_svc="${JOIF_TG_SVC:-$TG_SVC}"
    ui_title "ACTIVAR BOT DE TELEGRAM"
    echo -e "  ${gray}1. Crea tu bot en @BotFather y copia el Token.${plain}"
    echo -e "  ${gray}2. Obtén tu ID numérico en @userinfobot.${plain}\n"

    local cur_token cur_admin cur_admin_users
    cur_token=$(grep -m1 '^TELEGRAM_BOT_TOKEN=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    cur_admin=$(grep -m1 '^TELEGRAM_ADMIN_ID=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    cur_admin_users=$(grep -m1 '^TELEGRAM_ADMIN_USER_ID=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')

    read -r -p "$(echo -e "  ${green}► TELEGRAM_BOT_TOKEN [${cur_token:+configurado}]: ${plain}")" in_token
    in_token="${in_token:-$cur_token}"
    read -r -p "$(echo -e "  ${green}► TELEGRAM_ADMIN_ID [${cur_admin:-tu_id}]: ${plain}")" in_admin
    in_admin="${in_admin:-$cur_admin}"

    in_token=$(echo "$in_token" | tr -d '[:space:]')
    in_admin=$(echo "$in_admin" | tr -d '[:space:]')

    if [ -z "$in_token" ] || [ -z "$in_admin" ]; then
        echo -e "\n  ${red}✖ Debes ingresar tanto el TOKEN como tu ADMIN_ID.${plain}"
        pause; return 1
    fi
    if ! is_valid_telegram_admin_id "$in_admin"; then
        echo -e "\n  ${red}✖ TELEGRAM_ADMIN_ID inválido (debe ser numérico, ej: 123456789 o -1001234567890).${plain}"
        pause; return 1
    fi

    local in_admin_users=""
    local clear_admin_users=0
    if [[ "$in_admin" == -* ]]; then
        echo -e "\n  ${yellow}⚠ ID negativo detectado (grupo/supergrupo): debes autorizar al menos un TELEGRAM_ADMIN_USER_ID positivo.${plain}"
        read -r -p "$(echo -e "  ${green}► TELEGRAM_ADMIN_USER_ID (ID numérico o lista separada por comas) [${cur_admin_users:-obligatorio}]: ${plain}")" in_admin_users
        in_admin_users="${in_admin_users:-$cur_admin_users}"
        in_admin_users=$(normalize_telegram_admin_user_ids "$in_admin_users")
        if [ -z "$in_admin_users" ] || ! is_valid_telegram_admin_user_ids "$in_admin_users"; then
            echo -e "\n  ${red}✖ TELEGRAM_ADMIN_USER_ID inválido o faltante (requerido para grupos; usa IDs numéricos positivos, ej: 123456789 o 111,222).${plain}"
            pause; return 1
        fi
    else
        local opt_hint="Enter=omitir"
        if [ -n "$cur_admin_users" ]; then
            opt_hint="actual: ${cur_admin_users}; Enter=mantener, '-'=limpiar"
        fi
        read -r -p "$(echo -e "  ${green}► TELEGRAM_ADMIN_USER_ID opcional [${opt_hint}]: ${plain}")" in_admin_users || true
        in_admin_users=$(normalize_telegram_admin_user_ids "$in_admin_users")
        case "${in_admin_users,,}" in
            -|limpiar|clear|none)
                in_admin_users=""
                clear_admin_users=1
                ;;
            "")
                in_admin_users="$cur_admin_users"
                ;;
            *)
                if ! is_valid_telegram_admin_user_ids "$in_admin_users"; then
                    echo -e "\n  ${red}✖ TELEGRAM_ADMIN_USER_ID inválido (usa IDs numéricos positivos separados por comas, ej: 123456789 o 111,222).${plain}"
                    pause; return 1
                fi
                ;;
        esac
    fi

    set_env_tg "TELEGRAM_BOT_TOKEN" "$in_token"
    set_env_tg "TELEGRAM_ADMIN_ID" "$in_admin"
    if [ -n "$in_admin_users" ]; then
        set_env_tg "TELEGRAM_ADMIN_USER_ID" "$in_admin_users"
    elif [ "$clear_admin_users" -eq 1 ]; then
        unset_env_tg "TELEGRAM_ADMIN_USER_ID"
    fi

    local node_bin
    node_bin=$(command -v node 2>/dev/null || echo "/usr/bin/node")

    cat << EOF > "$tg_svc"
[Unit]
Description=JOIF Cloud Telegram Admin Bot
After=network-online.target joif.service
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=NODE_ENV=production
Environment=NODE_OPTIONS=--max-old-space-size=96
WorkingDirectory=/root/joif-core
ExecStart=${node_bin} /root/joif-core/telegram-bot.js
Restart=always
RestartSec=5
TimeoutStopSec=5
MemoryHigh=96M

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable joif-telegram >/dev/null 2>&1
    systemctl restart joif-telegram
    sleep 2

    if systemctl is-active --quiet joif-telegram 2>/dev/null; then
        echo -e "\n  ${green}✔ Bot de Telegram ACTIVO. Revisa tu chat de Telegram.${plain}"
        pause
        return 0
    else
        echo -e "\n  ${red}✖ El bot no pudo iniciar. Revisa los logs:${plain}"
        journalctl -u joif-telegram -n 10 --no-pager 2>/dev/null
        pause
        return 1
    fi
}

desactivar_bot() {
    systemctl stop joif-telegram 2>/dev/null || true
    systemctl disable joif-telegram 2>/dev/null || true
    echo -e "\n  ${yellow}● Bot de Telegram detenido y desactivado.${plain}"
    pause
}

show_telegram_status() {
    local env_file="${JOIF_ENV:-$ENV_FILE}"
    local tg_st="${red}[OFF]${plain}"
    systemctl is-active --quiet joif-telegram 2>/dev/null && tg_st="${green}[ON]${plain}"
    local st_admin st_admin_users
    st_admin=$(grep -m1 '^TELEGRAM_ADMIN_ID=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    st_admin_users=$(grep -m1 '^TELEGRAM_ADMIN_USER_ID=' "$env_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r\n')
    echo -e "  ${white}Estado actual        : ${tg_st}${plain}"
    echo -e "  ${white}TELEGRAM_ADMIN_ID    :${plain} ${cyan}${st_admin:-no configurado}${plain}"
    if [[ "$st_admin" == -* ]] && [ -z "$st_admin_users" ]; then
        echo -e "  ${white}TELEGRAM_ADMIN_USER_ID:${plain} ${red}no configurado (requerido para grupo)${plain}"
    else
        echo -e "  ${white}TELEGRAM_ADMIN_USER_ID:${plain} ${cyan}${st_admin_users:-no configurado (opcional en chat privado)}${plain}"
    fi
}

menu_telegram() {
    while true; do
        draw_header
        echo -e "  ${yellow}BOT DE ADMINISTRACIÓN Y ALERTAS TELEGRAM${plain}"
        show_telegram_status
        ui_subline
        echo -e "  ${gray}Comandos:${plain} /status /online /usuario /por_vencer"
        echo -e "            /demo /crear /renovar /bloquear /desbloquear"
        echo -e "            /reset_trafico /purgar /backup"
        echo -e "  ${gray}Seguridad:${plain} grupos con TELEGRAM_ADMIN_USER_ID, bloqueo"
        echo -e "             de reenvíos/canales y confirmación en 2 pasos."
        ui_subline
        echo -e "  ${green}[1]${plain} Activar / Configurar Token y Admin ID"
        echo -e "  ${red}[2]${plain} Desactivar Bot de Telegram"
        echo -e "  ${cyan}[3]${plain} Ver últimos logs del Bot"
        echo -e "  ${white}[0]${plain} Volver"
        ui_line
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_tg

        case "$opt_tg" in
            1) activar_bot ;;
            2) desactivar_bot ;;
            3)
                ui_title "LOGS DEL BOT DE TELEGRAM"
                journalctl -u joif-telegram -n 25 --no-pager 2>/dev/null || echo "  Sin registros."
                pause
                ;;
            0|00|"") break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    menu_telegram "$@"
fi
