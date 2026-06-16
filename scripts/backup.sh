#!/bin/bash
# ═══════════════════════════════════════════════════════════
# OpenSCA Scanner — Docker 环境数据备份脚本
# ═══════════════════════════════════════════════════════════
# 用法:
#   ./scripts/backup.sh                  # 备份全部（默认）
#   ./scripts/backup.sh mysql            # 仅备份 MySQL
#   ./scripts/backup.sh minio            # 仅备份 MinIO
#   ./scripts/backup.sh all              # 备份全部
#
# 备份目录: ./backups/YYYY-MM-DD_HHMMSS/
# ═══════════════════════════════════════════════════════════

set -euo pipefail

BACKUP_ROOT="./backups"
TIMESTAMP=$(date +"%Y-%m-%d_%H%M%S")
BACKUP_DIR="${BACKUP_ROOT}/${TIMESTAMP}"
COMPOSE_PROJECT=${COMPOSE_PROJECT:-"opensca"}
MYSQL_CONTAINER="${COMPOSE_PROJECT}-mysql-1"
MINIO_CONTAINER="${COMPOSE_PROJECT}-minio-1"
MYSQL_USER=${MYSQL_USER:-"opensca"}
MYSQL_PASSWORD=${MYSQL_PASSWORD:-"opensca_mysql_2026"}
MYSQL_DATABASE=${MYSQL_DATABASE:-"opensca"}

mkdir -p "${BACKUP_DIR}"
echo "[$(date '+%H:%M:%S')] 备份目录: ${BACKUP_DIR}"
echo ""

backup_mysql() {
  echo "────────────────────────────────────────"
  echo " [1/2] 备份 MySQL 数据库..."
  echo "────────────────────────────────────────"
  local dump_file="${BACKUP_DIR}/mysql_${MYSQL_DATABASE}.sql"
  local compressed="${dump_file}.gz"

  if docker ps --format '{{.Names}}' | grep -q "${MYSQL_CONTAINER}"; then
    echo "  容器: ${MYSQL_CONTAINER}"
    docker exec "${MYSQL_CONTAINER}" \
      mysqldump -u"${MYSQL_USER}" -p"${MYSQL_PASSWORD}" \
        --single-transaction --routines --triggers \
        "${MYSQL_DATABASE}" > "${dump_file}"
    gzip -f "${dump_file}"
    echo "  OK → ${compressed} ($(du -h "${compressed}" | cut -f1))"
  else
    echo "  ⚠️  容器 ${MYSQL_CONTAINER} 未运行，跳过 MySQL 备份"
  fi
  echo ""
}

backup_minio() {
  echo "────────────────────────────────────────"
  echo " [2/2] 备份 MinIO 对象存储..."
  echo "────────────────────────────────────────"
  local minio_backup="${BACKUP_DIR}/minio"

  if docker ps --format '{{.Names}}' | grep -q "${MINIO_CONTAINER}"; then
    echo "  容器: ${MINIO_CONTAINER}"
    # Copy MinIO data volume to backup directory
    docker run --rm \
      --volumes-from "${MINIO_CONTAINER}" \
      -v "${BACKUP_DIR}:/backup" \
      alpine:3.19 \
      tar czf "/backup/minio_data.tar.gz" -C "/data" .
    echo "  OK → ${minio_backup}_data.tar.gz"
  else
    echo "  ⚠️  容器 ${MINIO_CONTAINER} 未运行，跳过 MinIO 备份"
  fi
  echo ""
}

print_summary() {
  echo "════════════════════════════════════════════"
  echo " 备份完成"
  echo " 目录: ${BACKUP_DIR}"
  echo " 大小: $(du -sh "${BACKUP_DIR}" | cut -f1)"
  echo " 文件:"
  ls -lh "${BACKUP_DIR}/" 2>/dev/null | awk '{print "   " $9 " (" $5 ")"}'
  echo "════════════════════════════════════════════"
}

# --- main ---
case "${1:-all}" in
  mysql)
    backup_mysql
    ;;
  minio)
    backup_minio
    ;;
  all|"")
    backup_mysql
    backup_minio
    print_summary
    ;;
  *)
    echo "用法: $0 {mysql|minio|all}"
    exit 1
    ;;
esac
