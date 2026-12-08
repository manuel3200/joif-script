#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Gestor de Memoria SWAP (Asistente en 1 Paso)
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

SWAP_FILE="${JOIF_SWAP_FILE:-/swapfile}"

is_swapfile_active() {
    swapon --show=NAME --noheadings 2>/dev/null | grep -qxF "$SWAP_FILE" \
        || grep -qE "^${SWAP_FILE}[[:space:]]" /proc/swaps 2>/dev/null
}

crear_y_activar_swap() {
    local size_gb="$1"
    local quiet="${2:-0}"
    echo -e "\n${yellow}[*] Configurando SWAP de ${size_gb}GB en ${SWAP_FILE}...${plain}"

    if [ -f "$SWAP_FILE" ]; then
        if is_swapfile_active && ! swapoff "$SWAP_FILE" 2>/dev/null; then
            echo -e "  ${red}✖ No se pudo desactivar ${SWAP_FILE} (RAM insuficiente). Operación abortada.${plain}"
            [ "$quiet" -eq 0 ] && pause
            return 1
        fi
        sed -i "\|^${SWAP_FILE}[[:space:]]|d" /etc/fstab
        rm -f "$SWAP_FILE"
    fi

    cleanup_swap_fail() {
        if is_swapfile_active; then
            swapoff "$SWAP_FILE" 2>/dev/null || return 1
        fi
        rm -f "$SWAP_FILE"
    }

    if ! (fallocate -l "${size_gb}G" "$SWAP_FILE" 2>/dev/null || dd if=/dev/zero of="$SWAP_FILE" bs=1M count="$((size_gb * 1024))" status=none); then
        echo -e "  ${red}✖ Error al asignar ${SWAP_FILE}.${plain}"
        cleanup_swap_fail
        [ "$quiet" -eq 0 ] && pause
        return 1
    fi

    chmod 600 "$SWAP_FILE"
    if ! mkswap "$SWAP_FILE" >/dev/null 2>&1 || ! swapon "$SWAP_FILE"; then
        echo -e "  ${red}✖ Error al activar SWAP en ${SWAP_FILE}.${plain}"
        cleanup_swap_fail
        [ "$quiet" -eq 0 ] && pause
        return 1
    fi

    grep -qE "^[[:space:]]*${SWAP_FILE}[[:space:]]" /etc/fstab || echo "${SWAP_FILE} none swap sw 0 0" >> /etc/fstab

    sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
    echo "vm.swappiness=10" > /etc/sysctl.d/98-joif-swap.conf

    echo -e "  ${green}✔ SWAP de ${size_gb}GB creada, activada de forma permanente y optimizada (swappiness=10).${plain}"
    [ "$quiet" -eq 0 ] && pause
}

asegurar_swap_auto() {
    if [ -n "$(swapon --show --noheadings 2>/dev/null)" ]; then
        echo -e "  ${green}✔ SWAP ya se encuentra activa; omitiendo creación automática.${plain}"
        return 0
    fi
    local total_ram_mb
    total_ram_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 1024)
    [[ ! "$total_ram_mb" =~ ^[0-9]+$ ]] && total_ram_mb=1024
    if [ "$total_ram_mb" -le 1536 ]; then
        crear_y_activar_swap 1 1
    else
        crear_y_activar_swap 2 1
    fi
}

eliminar_swap() {
    echo -e "\n${yellow}[*] Desactivando y eliminando ${SWAP_FILE}...${plain}"
    if is_swapfile_active && ! swapoff "$SWAP_FILE" 2>/dev/null; then
        echo -e "  ${red}✖ Error: swapoff falló sobre ${SWAP_FILE} (memoria ocupada); no se eliminó el archivo.${plain}"
        pause
        return 1
    fi
    sed -i "\|^${SWAP_FILE}[[:space:]]|d" /etc/fstab 2>/dev/null || true
    rm -f "$SWAP_FILE" /etc/sysctl.d/98-joif-swap.conf
    echo -e "  ${green}✔ Memoria SWAP eliminada correctamente.${plain}"
    pause
}

menu_swap() {
    while true; do
        ui_title "GESTOR DE MEMORIA VIRTUAL SWAP"
        local_swap=$(free -h 2>/dev/null | awk '/^Swap:/ {print $3 " / " $2}')
        cur_swappiness=$(cat /proc/sys/vm/swappiness 2>/dev/null || echo "60")
        echo -e "  ${gray}SWAP actual:${plain} ${white}${local_swap:-N/A}${plain}   ${gray}│   Swappiness:${plain} ${cyan}${cur_swappiness}${plain}"
        ui_subline
        echo -e "  ${green}[1]${plain} Crear y activar SWAP de 1 GB (recomendado para VPS <= 1 GB RAM)"
        echo -e "  ${green}[2]${plain} Crear y activar SWAP de 2 GB (recomendado para VPS 1.5–2 GB RAM)"
        echo -e "  ${green}[3]${plain} Crear y activar SWAP de 4 GB"
        echo -e "  ${green}[4]${plain} Crear y activar SWAP de 8 GB"
        echo -e "  ${yellow}[5]${plain} Cambiar prioridad swappiness (actual: ${cur_swappiness}, recomendado: 10)"
        echo -e "  ${red}[6]${plain} Desactivar y eliminar archivo SWAP"
        echo -e "  ${white}[0]${plain} Volver"
        ui_line
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_sw

        case "$opt_sw" in
            1) crear_y_activar_swap 1 ;;
            2) crear_y_activar_swap 2 ;;
            3) crear_y_activar_swap 4 ;;
            4) crear_y_activar_swap 8 ;;
            5)
                read -r -p "$(echo -e "${white}Nuevo valor de swappiness [1-100] (recomendado 10): ${plain}")" sw_val
                if [[ "$sw_val" =~ ^[0-9]+$ ]] && (( 10#$sw_val >= 1 && 10#$sw_val <= 100 )); then
                    sw_val=$((10#$sw_val))
                    sysctl -w "vm.swappiness=${sw_val}" >/dev/null 2>&1 || true
                    echo "vm.swappiness=${sw_val}" > /etc/sysctl.d/98-joif-swap.conf
                    echo -e "  ${green}✔ Swappiness configurado en ${sw_val}.${plain}"
                else
                    echo -e "  ${red}✖ Valor inválido.${plain}"
                fi
                pause
                ;;
            6) eliminar_swap ;;
            0|00) break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "${1:-}" == "--auto" ]]; then
        asegurar_swap_auto
        exit $?
    fi
    menu_swap "$@"
fi
