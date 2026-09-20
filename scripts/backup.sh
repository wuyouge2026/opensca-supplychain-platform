#!/bin/bash
# ═══════════════════════════════════════════════════════════
# OpenSCA Scanner — Docker 环境数据备份脚本
# ═══════════════════════════════════════════════════════════
# 用法:
#   bash scripts/backup.sh                # 备份全部（默认）
#   bash scripts/backup.sh mysql          # 仅备份 MySQL
#   bash scripts/backup.sh minio          # 仅备份 MinIO
#   bash scripts/backup.sh all            # 备份全部
#   bash scripts/backup.sh prune          # 只清理过期备份（按 KEEP_DAYS）
#
# 备份目录: <仓库根>/backups/YYYY-MM-DD_HHMMSS/
#
# 设计要点（为什么这么写）：
#   1. 用 compose service 名（mysql / minio），不再拼容器名。compose 里设了
#      container_name，以前拼 "${项目}-mysql-1" 永远对不上，脚本每次都走
#      "容器未运行，跳过"分支 —— 有备份脚本、却一个字节都没备（实测踩过）。
#   2. 脚本里不落任何口令：数据库凭据由 mysql 容器自己的环境变量提供，
#      容器内用 MYSQL_PWD 传给 mysqldump（不进命令行、不进 ps、不进仓库）。
#   3. 失败要吵：服务没起来、产物为空、内容异常一律 exit 非 0。否则在定时
#      任务里"备份失败"会被当成"备份成功"，等真要恢复时才发现没有备份。
#   4. 全程不挂宿主机路径：数据都从容器 stdout 落到宿主机文件，避免 Windows
#      上 MSYS 路径转换、以及容器内 uid 权限一类与备份无关的失败。
#   5. 备份工具镜像可换：默认用离线包清单里"必有"的镜像，免得内网拉不到
#      alpine 导致 MinIO 备份静默失败。
# ═══════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
COMPOSE_FILE="${COMPOSE_FILE:-${COMPOSE_DIR}/docker-compose.yml}"
BACKUP_ROOT="${BACKUP_ROOT:-${COMPOSE_DIR}/backups}"
TIMESTAMP="$(date +%Y-%m-%d_%H%M%S)"
BACKUP_DIR="${BACKUP_ROOT}/${TIMESTAMP}"

MYSQL_SERVICE="${MYSQL_SERVICE:-mysql}"
MINIO_SERVICE="${MINIO_SERVICE:-minio}"
# tar 工具镜像：默认取离线部署清单里的必有镜像（内网一定有），不用 alpine:3.19
BACKUP_TOOL_IMAGE="${BACKUP_TOOL_IMAGE:-public.ecr.aws/docker/library/nginx:1.27-alpine}"
# 保留天数：每日备份必须配保留周期，否则磁盘迟早被自己的备份撞满
KEEP_DAYS="${KEEP_DAYS:-14}"

fail() { echo "  ✗ $*" >&2; exit 1; }

compose() { docker compose -f "${COMPOSE_FILE}" "$@"; }

# 服务在运行时回容器 ID，否则回空串
running_cid() { compose ps -q "$1" 2>/dev/null || true; }

backup_mysql() {
  echo "────────────────────────────────────────"
  echo " [1/2] 备份 MySQL 数据库..."
  echo "────────────────────────────────────────"
  local cid db dump_file
  cid="$(running_cid "${MYSQL_SERVICE}")"
  [ -n "${cid}" ] || fail "MySQL 服务(${MYSQL_SERVICE}) 未运行，未备份（退出码非 0，请先检查 compose 栈）"

  # --no-tablespaces：逻辑备份不需要 tablespace DDL，而部署账号没有 PROCESS 权限
  # （实测 mysqldump 会报 "Access denied; you need PROCESS privilege"）。
  db="$(compose exec -T "${MYSQL_SERVICE}" sh -c 'printf %s "$MYSQL_DATABASE"')"
  [ -n "${db}" ] || fail "无法从容器环境读取 MYSQL_DATABASE"
  dump_file="${BACKUP_DIR}/mysql_${db}.sql"

  compose exec -T "${MYSQL_SERVICE}" sh -c '
      export MYSQL_PWD="$MYSQL_PASSWORD"
      exec mysqldump -u"$MYSQL_USER" \
        --single-transaction --routines --triggers --no-tablespaces \
        --default-character-set=utf8mb4 "$MYSQL_DATABASE"
    ' > "${dump_file}"

  [ -s "${dump_file}" ] || fail "MySQL 导出文件为空：${dump_file}"
  grep -q 'CREATE TABLE' "${dump_file}" || fail "MySQL 导出内容异常（未找到 CREATE TABLE）：${dump_file}"
  gzip -f "${dump_file}"
  gzip -t "${dump_file}.gz" || fail "压缩包损坏：${dump_file}.gz"
  echo "  OK → $(basename "${dump_file}").gz ($(du -h "${dump_file}.gz" | cut -f1))"
  echo ""
}

backup_minio() {
  echo "────────────────────────────────────────"
  echo " [2/2] 备份 MinIO 对象存储..."
  echo "────────────────────────────────────────"
  local cid out
  cid="$(running_cid "${MINIO_SERVICE}")"
  [ -n "${cid}" ] || fail "MinIO 服务(${MINIO_SERVICE}) 未运行，未备份（退出码非 0，请先检查 compose 栈）"

  out="${BACKUP_DIR}/minio_data.tar.gz"
  # MSYS_NO_PATHCONV=1：Git-Bash 把容器内的 /data 当成宿主机路径改写
  # （实测被拐成 <git安装目录>/data，tar 直接失败）；Linux 上该变量无害。
  MSYS_NO_PATHCONV=1 docker run --rm \
    --volumes-from "${cid}" \
    --entrypoint tar \
    "${BACKUP_TOOL_IMAGE}" \
    czf - -C /data . > "${out}"

  [ -s "${out}" ] || fail "MinIO 备份文件为空：${out}"
  if command -v tar >/dev/null 2>&1; then
    tar tzf "${out}" >/dev/null 2>&1 || fail "MinIO 备份包损坏：${out}"
  fi
  echo "  OK → $(basename "${out}") ($(du -h "${out}" | cut -f1))"
  echo ""
}

# 清理超过 KEEP_DAYS 天的备份目录。只认严格的时间戳目录名（YYYY-MM-DD_HHMMSS），
# 避免误删 backups/ 下的其他目录；本次刚生成的目录永不删。
prune_backups() {
  echo "────────────────────────────────────────"
  echo " [prune] 清理 ${KEEP_DAYS} 天前的备份目录..."
  echo "────────────────────────────────────────"
  local removed=0 dir
  while IFS= read -r dir; do
    [ -n "${dir}" ] || continue
    if [ "${dir}" = "${BACKUP_DIR}" ]; then
      continue
    fi
    rm -rf "${dir}"
    echo "  已删除 $(basename "${dir}")"
    removed=$((removed + 1))
  done < <(find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d \
             -name '????-??-??_??????' -mtime "+${KEEP_DAYS}" 2>/dev/null | sort)
  if [ "${removed}" -eq 0 ]; then
    echo "  无需清理（保留 ${KEEP_DAYS} 天）"
  fi
  echo ""
}

print_summary() {
  echo "════════════════════════════════════════════"
  echo " 备份完成"
  echo " 目录: ${BACKUP_DIR}"
  echo " 大小: $(du -sh "${BACKUP_DIR}" | cut -f1)"
  echo " 文件:"
  ls -lh "${BACKUP_DIR}/" | awk 'NR>1 {print "   " $9 " (" $5 ")"}'
  echo "────────────────────────────────────────────"
  echo " 恢复 MySQL : gzip -dc <dump>.sql.gz | docker compose exec -T mysql sh -c 'MYSQL_PWD=\$MYSQL_PASSWORD mysql -u\$MYSQL_USER \$MYSQL_DATABASE'"
  echo " 恢复 MinIO : docker run --rm -i --volumes-from <minio容器ID> --entrypoint tar ${BACKUP_TOOL_IMAGE} xzf - -C /data < minio_data.tar.gz"
  echo "════════════════════════════════════════════"
}

# --- main ---
case "${1:-all}" in
  mysql)
    mkdir -p "${BACKUP_DIR}"
    echo "[$(date '+%H:%M:%S')] 备份目录: ${BACKUP_DIR}"
    echo ""
    backup_mysql
    print_summary
    ;;
  minio)
    mkdir -p "${BACKUP_DIR}"
    echo "[$(date '+%H:%M:%S')] 备份目录: ${BACKUP_DIR}"
    echo ""
    backup_minio
    print_summary
    ;;
  all|"")
    mkdir -p "${BACKUP_DIR}"
    echo "[$(date '+%H:%M:%S')] 备份目录: ${BACKUP_DIR}"
    echo ""
    backup_mysql
    backup_minio
    prune_backups
    print_summary
    ;;
  prune)
    mkdir -p "${BACKUP_ROOT}"
    prune_backups
    ;;
  *)
    echo "用法: $0 {mysql|minio|all|prune}"
    exit 1
    ;;
esac