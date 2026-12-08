#!/bin/bash
# =========================================================================
# JOIF Cloud v2.0 — Backup Atómico SQLite (WAL-safe) y Restauración
# =========================================================================

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
source "${SCRIPT_DIR}/../../core/utils.sh" 2>/dev/null || source /root/joif-core/core/utils.sh 2>/dev/null

DB_FILE="${JOIF_DB:-/root/joif-core/database.sqlite}"
BACKUP_DIR="${JOIF_BACKUP_DIR:-/root/joif-backups}"

restaurar_backup() {
    if is_managed_mode; then
        echo -e "\n  ${yellow}⚠ Restauración bloqueada: el nodo está en modo MANAGED (Auspex Sync).${plain}"
        echo -e "  ${gray}Las cuentas se administran desde panel.joif.net / Auspex; restaurar SQLite local causaría desincronización.${plain}"
        pause
        return 1
    fi
    local db_file="${JOIF_DB:-$DB_FILE}"
    local backup_dir="${JOIF_BACKUP_DIR:-$BACKUP_DIR}"
    mkdir -p "$backup_dir" 2>/dev/null || true

    mapfile -t files < <(ls -1t "${backup_dir}"/*.sqlite 2>/dev/null)
    if [ "${#files[@]}" -eq 0 ]; then
        echo -e "\n  ${yellow}No hay respaldos en ${backup_dir}.${plain}"
        pause
        return 1
    fi
    echo ""
    idx=1
    for f in "${files[@]}"; do
        echo -e "  ${green}[${idx}]${plain} $(basename "$f") ${gray}($(du -h "$f" 2>/dev/null | cut -f1))${plain}"
        ((idx++))
    done
    echo ""
    read -r -p "$(echo -e "${white}Número del archivo a restaurar (0 cancelar): ${plain}")" sel_idx
    if [[ "$sel_idx" =~ ^[0-9]+$ ]] && (( 10#$sel_idx >= 1 && 10#$sel_idx <= ${#files[@]} )); then
        TARGET_FILE="${files[$((10#$sel_idx - 1))]}"
        read -r -p "$(echo -e "${yellow}¿Confirmas sobrescribir la base de datos actual? [s/N]: ${plain}")" confirm_r
        if [[ "$confirm_r" =~ ^[SsYy]$ ]]; then
            # 1. Validar el respaldo ANTES de detener servicios o tocar database.sqlite
            if [ ! -f "$TARGET_FILE" ] || [ ! -s "$TARGET_FILE" ]; then
                echo -e "\n  ${red}✖ El archivo de respaldo no existe o está vacío: ${TARGET_FILE}.${plain}"
                pause
                return 1
            fi
            if ! command -v sqlite3 >/dev/null 2>&1; then
                echo -e "\n  ${red}✖ sqlite3 no está disponible para validar la integridad del respaldo.${plain}"
                pause
                return 1
            fi
            local integrity_chk has_users_tbl
            integrity_chk=$(sqlite3 "$TARGET_FILE" "PRAGMA integrity_check;" 2>/dev/null | tr -d '\r' || true)
            if [ "${integrity_chk,,}" != "ok" ]; then
                echo -e "\n  ${red}✖ El respaldo está corrupto o falló PRAGMA integrity_check (${integrity_chk:-error}). Restauración cancelada.${plain}"
                pause
                return 1
            fi
            has_users_tbl=$(sqlite3 "$TARGET_FILE" "SELECT name FROM sqlite_master WHERE type='table' AND name='users';" 2>/dev/null | tr -d '\r\n ' || true)
            if [ "$has_users_tbl" != "users" ]; then
                echo -e "\n  ${red}✖ El respaldo no contiene la tabla 'users'. Restauración cancelada.${plain}"
                pause
                return 1
            fi

            # 2. Detener escritores SQLite y verificar que joif ya no esté activo
            local was_proxy=0 was_limitador=0
            systemctl is-active --quiet joif-proxy 2>/dev/null && was_proxy=1
            systemctl is-active --quiet joif-limitador 2>/dev/null && was_limitador=1
            systemctl stop joif joif-proxy joif-limitador 2>/dev/null || true
            if systemctl is-active --quiet joif 2>/dev/null; then
                echo -e "\n  ${red}✖ No se pudo detener joif.service; restauración abortada sin modificar la base actual.${plain}"
                [ "$was_proxy" -eq 1 ] && systemctl restart joif-proxy 2>/dev/null || true
                [ "$was_limitador" -eq 1 ] && systemctl restart joif-limitador 2>/dev/null || true
                pause
                return 1
            fi

            _restart_restore_services() {
                systemctl restart joif 2>/dev/null || true
                [ "$was_proxy" -eq 1 ] && systemctl restart joif-proxy 2>/dev/null || true
                [ "$was_limitador" -eq 1 ] && systemctl restart joif-limitador 2>/dev/null || true
            }

            # 3. Guardar respaldo de rollback previo de $DB_FILE antes de sobrescribir
            local rollback_file=""
            if [ -f "$db_file" ]; then
                rollback_file="${backup_dir}/pre-restore-$(date +%Y%m%d_%H%M%S).$$.sqlite"
                if ! sqlite3 "$db_file" ".backup '${rollback_file}'" 2>/dev/null; then
                    if ! cp -f "$db_file" "$rollback_file" 2>/dev/null; then
                        echo -e "\n  ${red}✖ No se pudo crear respaldo de rollback previo de ${db_file}. Restauración abortada.${plain}"
                        _restart_restore_services
                        pause
                        return 1
                    fi
                fi
                if [ ! -s "$rollback_file" ]; then
                    rm -f "$rollback_file" 2>/dev/null || true
                    echo -e "\n  ${red}✖ El respaldo de rollback previo quedó vacío. Restauración abortada.${plain}"
                    _restart_restore_services
                    pause
                    return 1
                fi
                chmod 600 "$rollback_file" 2>/dev/null || true
            fi

            # 4. Reemplazo seguro en archivo temporal + verificación de códigos de retorno + rollback ante fallo
            local restore_tmp="${db_file}.restore.tmp"
            rm -f "$restore_tmp" 2>/dev/null || true
            _rollback_restore_db() {
                rm -f "$restore_tmp" 2>/dev/null || true
                if [ -n "$rollback_file" ] && [ -f "$rollback_file" ]; then
                    rm -f "${db_file}-wal" "${db_file}-shm" 2>/dev/null || true
                    cp -f "$rollback_file" "$db_file" 2>/dev/null && chmod 600 "$db_file" 2>/dev/null || true
                fi
                _restart_restore_services
            }

            cp -f "$TARGET_FILE" "$restore_tmp" || {
                echo -e "\n  ${red}✖ Error al copiar el respaldo a ${restore_tmp}.${plain}"
                _rollback_restore_db
                pause
                return 1
            }
            chmod 600 "$restore_tmp" || {
                echo -e "\n  ${red}✖ Error al aplicar permisos 600 a ${restore_tmp}.${plain}"
                _rollback_restore_db
                pause
                return 1
            }
            rm -f "${db_file}-wal" "${db_file}-shm" || {
                echo -e "\n  ${red}✖ Error al eliminar archivos WAL/SHM previos.${plain}"
                _rollback_restore_db
                pause
                return 1
            }
            mv -f "$restore_tmp" "$db_file" || {
                echo -e "\n  ${red}✖ Error al reemplazar ${db_file}; se restauró la copia previa.${plain}"
                _rollback_restore_db
                pause
                return 1
            }

            _restart_restore_services
            echo -e "\n  ${green}✔ Base de datos restaurada con éxito.${plain}"
            pause
            return 0
        else
            echo -e "\n  ${yellow}Operación cancelada.${plain}"
        fi
    fi
    pause
}

menu_backup() {
    mkdir -p "$BACKUP_DIR"
    while true; do
        draw_header
        echo -e "  ${yellow}BACKUP Y RESTAURACIÓN DE CUENTAS (SQLITE WAL-SAFE)${plain}"
        ui_subline
        echo -e "  ${green}[1]${plain} Crear copia de seguridad atómica ahora"
        echo -e "  ${green}[2]${plain} Restaurar copia de seguridad"
        echo -e "  ${green}[3]${plain} Listar copias guardadas"
        echo -e "  ${red}[0]${plain} Volver"
        ui_line
        read -r -p "$(echo -e "${white}Selecciona una opción: ${plain}")" opt_bk

        case "$opt_bk" in
            1)
                if [ ! -f "$DB_FILE" ]; then
                    echo -e "\n  ${red}✖ No se encontró la base de datos en ${DB_FILE}.${plain}"
                    pause; continue
                fi
                DEST="${BACKUP_DIR}/backup-joif-$(date +%Y%m%d_%H%M%S).sqlite"
                if sqlite3 "$DB_FILE" ".backup '${DEST}'" 2>/dev/null; then
                    chmod 600 "$DEST"
                    TOTAL_USERS=$(sqlite3 "$DEST" "SELECT COUNT(*) FROM users;" 2>/dev/null || echo "0")
                    echo -e "\n  ${green}✔ Copia de seguridad atómica creada:${plain}"
                    echo -e "    • Archivo : ${yellow}${DEST}${plain}"
                    echo -e "    • Cuentas : ${white}${TOTAL_USERS} usuarios${plain}"
                    echo -e "    • Tamaño  : $(du -h "$DEST" | cut -f1)"
                else
                    echo -e "\n  ${red}✖ Error creando backup con sqlite3 .backup.${plain}"
                fi
                pause
                ;;
            2)
                restaurar_backup
                ;;
            3)
                echo -e "\n  ${yellow}Respaldos guardados:${plain}"
                ls -lh "${BACKUP_DIR}"/*.sqlite 2>/dev/null || echo "  (Ninguno)"
                pause
                ;;
            0|00) break ;;
            *) echo -e "  ${red}Opción inválida.${plain}"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    menu_backup "$@"
fi
