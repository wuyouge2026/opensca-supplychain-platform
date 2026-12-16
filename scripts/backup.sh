#!/bin/bash
# ═══════════════════════════════════════════════════════════
# OpenSCA Scanner — Docker 环境数据备份脚本
# ═══════════════════════════════════════════════════════════
# 用法:
#   bash scripts/backup.sh                # 备份全部（默认）
#   bash scripts/backup.sh mysql          # 仅备份 MySQL
#   bash scripts/backup.sh minio          # 仅备份 MinIO
#   bash scripts/backup.sh all            # 备份全部
#   bash scripts/backup.sh prune          # 只清理已标记成功的旧备份（按 KEEP_BACKUPS）
#
# 常用环境变量:
#   KEEP_BACKUPS    保留最近 N 个成功备份目录（默认 7）
#   MIN_FREE_MB     备份盘最低可用空间（MB，默认 2048）；实际要求取
#                   max(2× 上次成功备份大小, MIN_FREE_MB)
#   BACKUP_ROOT     备份根目录（默认 <仓库根>/backups）
#
# 备份目录: <仓库根>/backups/YYYY-MM-DD_HHMMSS/
# 状态文件:
#   backups/.last-success   最近一次成功备份的时间戳、目录、字节数
#   backups/LAST_FAILED     最近一次失败的时间戳、原因、退出码（成功后自动清除）
#   <备份目录>/.complete    目录内标记：只有完整成功的备份才有，保留策略只认它
#
# 设计要点（为什么这么写）：
#   1. 用 compose service 名（mysql / minio），不再拼容器名。compose 里设了
#      container_name，以前拼 "${项目}-mysql-1" 永远对不上，脚本每次都走
#      "容器未运行，跳过"分支 —— 有备份脚本、却一个字节都没备（实测踩过）。
#   2. 脚本里不落任何口令：数据库凭据由 mysql 容器自己的环境变量提供，
#      容器内用 MYSQL_PWD 传给 mysqldump（不进命令行、不进 ps、不进仓库）。
#   3. 失败要吵：服务没起来/不健康、磁盘不够、产物为空、内容异常一律 exit 非 0，
#      并写 LAST_FAILED。否则在定时任务里"备份失败"会被当成"备份成功"。
#   4. 先预检再落盘：2026-12-15 实测磁盘写满时只留下 1.6GB 截断包（正常约 5.5GB），
#      所以现在在创建时间戳目录前检查可用空间与服务健康。
#   5. 保留策略只删带 .complete 的旧目录，且只在新备份成功之后执行；失败时
#      一个旧备份都不删。删除前校验解析后的路径必须仍位于备份根目录内。
#   6. 全程不挂宿主机路径：数据都从容器 stdout 落到宿主机文件，避免 Windows
#      上 MSYS 路径转换、以及容器内 uid 权限一类与备份无关的失败。
#   7. 备份工具镜像可换：默认用离线包清单里"必有"的镜像，免得内网拉不到
#      alpine 导致 MinIO 备份静默失败。
# ═══════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
COMPOSE_FILE="${COMPOSE_FILE:-${COMPOSE_DIR}/docker-compose.yml}"
BACKUP_ROOT="${BACKUP_ROOT:-${COMPOSE_DIR}/backups}"
TIMESTAMP="$(date +%Y-%m-%d_%H%M%S)"
BACKUP_DIR="${BACKUP_ROOT}/${TIMESTAMP}"
MODE="${1:-all}"

MYSQL_SERVICE="${MYSQL_SERVICE:-mysql}"
MINIO_SERVICE="${MINIO_SERVICE:-minio}"
# tar 工具镜像：默认取离线部署清单里的必有镜像（内网一定有），不用 alpine:3.19
BACKUP_TOOL_IMAGE="${BACKUP_TOOL_IMAGE:-public.ecr.aws/docker/library/nginx:1.27-alpine}"
# 保留最近 N 个成功备份目录。只按成功备份数量计算，不按天数，避免备份停跑后
# 真正需要的那份被“按时间”清掉。
KEEP_BACKUPS="${KEEP_BACKUPS:-7}"
# 最低可用空间（MB）；另外还会按 2× 上次成功备份大小计算，取较大者。
MIN_FREE_MB="${MIN_FREE_MB:-2048}"

COMPLETE_MARKER=".complete"
LAST_SUCCESS_FILE="${BACKUP_ROOT}/.last-success"
LAST_FAILED_FILE="${BACKUP_ROOT}/LAST_FAILED"
BACKUP_ROOT_ABS=""
FAILURE_MARKED=0

fail() {
  local reason="$*"
  echo "  ✗ ${reason}" >&2
  mark_failed "${reason}" 1
  exit 1
}

# 写失败标记；由 fail / ERR trap / EXIT trap 共用，保证只写一次。
mark_failed() {
  local reason="$1" code="${2:-1}"
  [ "${FAILURE_MARKED:-0}" -eq 0 ] || return 0
  FAILURE_MARKED=1
  mkdir -p "${BACKUP_ROOT}" 2>/dev/null || return 0
  if {
    printf 'timestamp=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %z')"
    printf 'reason=%s\n' "${reason//$'\n'/ }"
    printf 'mode=%s\n' "${MODE}"
    printf 'exit_code=%s\n' "${code}"
    printf 'backup_dir=%s\n' "${BACKUP_DIR}"
  } > "${LAST_FAILED_FILE}" 2>/dev/null; then
    printf '  !! 备份失败，已写入失败标记：%s\n' "${LAST_FAILED_FILE}" >&2
  fi
}

on_err() {
  local code=$?
  local line="${1:-?}"
  local cmd="${2:-?}"
  mark_failed "命令失败（exit ${code}）于第 ${line} 行: ${cmd}" "${code}"
}

on_exit() {
  local code=$?
  if [ "${code}" -ne 0 ]; then
    mark_failed "脚本异常退出（exit ${code}），详见上方日志" "${code}"
  fi
}

trap on_exit EXIT
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR

compose() { docker compose -f "${COMPOSE_FILE}" "$@"; }

# 服务在运行时回容器 ID，否则回空串
running_cid() { compose ps -q "$1" 2>/dev/null || true; }

ensure_backup_root() {
  mkdir -p "${BACKUP_ROOT}" || fail "无法创建备份根目录：${BACKUP_ROOT}"
  BACKUP_ROOT_ABS="$(cd "${BACKUP_ROOT}" && pwd -P)" || fail "无法解析备份根目录：${BACKUP_ROOT}"
}

# 容器必须处于 running / healthy。没有 healthcheck 的服务只看 running；
# 有 healthcheck 但还在 starting 或 unhealthy 时拒绝备份，避免导出半可用数据。
ensure_service_ready() {
  local service="$1" cid status
  cid="$(running_cid "${service}")"
  if [ -z "${cid}" ]; then
    fail "${service} 服务未运行，未备份（退出码非 0，请先检查 compose 栈）"
  fi
  status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${cid}" 2>/dev/null || echo unknown)"
  case "${status}" in
    healthy|running) ;;
    starting) fail "${service} 容器尚未就绪（health=starting），请稍后重试" ;;
    *) fail "${service} 容器状态异常（state=${status}），拒绝备份" ;;
  esac
  echo "  ✓ ${service} 容器状态：${status}"
}

# 没有 .last-success 时，用现有最大时间戳目录估算（至少不会低估已有备份规模）。
largest_existing_backup_kb() {
  local max_kb=0 dir kb
  while IFS= read -r dir; do
    [ -n "${dir}" ] || continue
    kb="$(du -sk "${dir}" 2>/dev/null | awk '{print $1}')"
    case "${kb}" in ''|*[!0-9]*) kb=0 ;; esac
    if [ "${kb}" -gt "${max_kb}" ]; then max_kb="${kb}"; fi
  done < <(find "${BACKUP_ROOT_ABS}" -mindepth 1 -maxdepth 1 -type d \
             -name '????-??-??_??????' -print 2>/dev/null)
  echo "${max_kb}"
}

required_free_bytes() {
  local last_bytes=0 baseline_bytes=0 required min_bytes
  min_bytes=$((MIN_FREE_MB * 1024 * 1024))
  if [ -f "${LAST_SUCCESS_FILE}" ]; then
    last_bytes="$(awk -F= '$1=="bytes" {print $2; exit}' "${LAST_SUCCESS_FILE}" 2>/dev/null | tr -d '\r')"
    case "${last_bytes}" in ''|*[!0-9]*) last_bytes=0 ;; esac
  fi
  if [ "${last_bytes}" -gt 0 ]; then
    baseline_bytes="${last_bytes}"
  else
    baseline_bytes=$(( $(largest_existing_backup_kb) * 1024 ))
  fi
  required=$((baseline_bytes * 2))
  if [ "${required}" -lt "${min_bytes}" ]; then required="${min_bytes}"; fi
  echo "${required}"
}

check_disk_space() {
  local required free_kb free_bytes
  required="$(required_free_bytes)"
  free_kb="$(df -Pk "${BACKUP_ROOT_ABS}" | awk 'NR==2 {print $4}')"
  case "${free_kb}" in
    ''|*[!0-9]*) fail "无法读取备份盘剩余空间（df 输出异常），拒绝在没有空间校验的情况下备份" ;;
  esac
  free_bytes=$((free_kb * 1024))
  echo "  磁盘检查：可用 $((free_bytes / 1024 / 1024)) MB，要求至少 $((required / 1024 / 1024)) MB（2× 最近成功备份 或 MIN_FREE_MB=${MIN_FREE_MB}）"
  if [ "${free_bytes}" -lt "${required}" ]; then
    fail "备份盘空间不足：可用 $((free_bytes / 1024 / 1024)) MB，需要约 $((required / 1024 / 1024)) MB。已中止，未生成新的备份目录"
  fi
  echo "  ✓ 磁盘空间检查通过"
}

preflight() {
  ensure_backup_root
  check_disk_space
  case "${MODE}" in
    mysql) ensure_service_ready "${MYSQL_SERVICE}" ;;
    minio) ensure_service_ready "${MINIO_SERVICE}" ;;
    all|"") ensure_service_ready "${MYSQL_SERVICE}"; ensure_service_ready "${MINIO_SERVICE}" ;;
  esac
}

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
  # 完整性双校验（2026-12-16）：先 gzip -t 校验压缩流，再 tar tzf 校验归档能完整读到末尾。
  # 2026-12-15 磁盘写满曾产生 1.6GB 截断包；双校验任一失败都整体判失败，绝不写 .complete。
  gzip -t "${out}" || fail "MinIO 备份压缩流损坏（gzip -t 失败，疑似截断）：${out}"
  if command -v tar >/dev/null 2>&1; then
    tar tzf "${out}" >/dev/null 2>&1 || fail "MinIO 备份包损坏（tar tzf 失败）：${out}"
  else
    fail "宿主机缺少 tar，无法校验 MinIO 备份包完整性：${out}"
  fi
  echo "  OK → $(basename "${out}") ($(du -h "${out}" | cut -f1))"
  echo ""
}

# 清理旧的成功备份目录：只保留按时间戳排序的最新 KEEP_BACKUPS 个。
# 保守约束：
#   - 只认严格时间戳目录名（YYYY-MM-DD_HHMMSS），并跳过符号链接；
#   - 只删带 .complete 的目录（失败/中断的目录和旧版无标记目录一律不碰）；
#   - 绝不删本次刚创建的目录；
#   - rm 前把目录解析成真实路径，必须位于备份根目录之下。
prune_backups() {
  echo "────────────────────────────────────────"
  echo " [prune] 保留最近 ${KEEP_BACKUPS} 个成功备份..."
  echo "────────────────────────────────────────"
  local root_abs dir resolved base
  root_abs="${BACKUP_ROOT_ABS:-$(cd "${BACKUP_ROOT}" 2>/dev/null && pwd -P || true)}"
  if [ -z "${root_abs}" ] || [ ! -d "${root_abs}" ]; then
    echo "  备份根目录不存在，跳过清理"
    return 0
  fi

  local dirs=()
  while IFS= read -r dir; do
    [ -n "${dir}" ] || continue
    [ -d "${dir}" ] || continue
    [ -L "${dir}" ] && continue
    base="$(basename "${dir}")"
    case "${base}" in
      ????-??-??_??????) ;;
      *) continue ;;
    esac
    [ -f "${dir}/${COMPLETE_MARKER}" ] || continue
    [ "${dir}" != "${BACKUP_DIR}" ] || continue
    resolved="$(cd "${dir}" 2>/dev/null && pwd -P)" || continue
    case "${resolved}" in
      "${root_abs}"/*) ;;
      *) echo "  跳过（路径不在备份根目录内）：${dir}"; continue ;;
    esac
    dirs+=("${resolved}")
  done < <(find "${root_abs}" -mindepth 1 -maxdepth 1 -type d \
             -name '????-??-??_??????' -print 2>/dev/null | sort)

  local total="${#dirs[@]}" to_delete i
  if [ "${total}" -le "${KEEP_BACKUPS}" ]; then
    echo "  无需清理（当前 ${total} 个成功备份，保留上限 ${KEEP_BACKUPS}）"
    echo ""
    return 0
  fi
  to_delete=$((total - KEEP_BACKUPS))
  for ((i = 0; i < to_delete; i++)); do
    dir="${dirs[i]}"
    base="$(basename "${dir}")"
    # 二次校验，避免任何拼接/变量展开导致的越界删除
    case "${dir}" in
      "${root_abs}"/*) ;;
      *) echo "  跳过（路径校验失败）：${dir}"; continue ;;
    esac
    case "${base}" in
      ????-??-??_??????) ;;
      *) echo "  跳过（目录名不匹配时间戳）：${dir}"; continue ;;
    esac
    rm -rf -- "${dir}"
    echo "  已删除 ${base}"
  done
  echo ""
}

mark_complete() {
  local size_kb size_bytes
  size_kb="$(du -sk "${BACKUP_DIR}" | awk '{print $1}')"
  size_bytes=$((size_kb * 1024))
  {
    printf 'timestamp=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %z')"
    printf 'mode=%s\n' "${MODE}"
    printf 'backup_name=%s\n' "$(basename "${BACKUP_DIR}")"
  } > "${BACKUP_DIR}/${COMPLETE_MARKER}"

  local tmp="${LAST_SUCCESS_FILE}.tmp.$$"
  {
    printf 'timestamp=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %z')"
    printf 'mode=%s\n' "${MODE}"
    printf 'backup_name=%s\n' "$(basename "${BACKUP_DIR}")"
    printf 'backup_dir=%s\n' "${BACKUP_DIR}"
    printf 'bytes=%s\n' "${size_bytes}"
  } > "${tmp}"
  mv -f "${tmp}" "${LAST_SUCCESS_FILE}"
  rm -f "${LAST_FAILED_FILE}" || true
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
  echo " 恢复手册   : docs/ops/backup-restore.md"
  echo "════════════════════════════════════════════"
}

# --- main ---
case "${KEEP_BACKUPS}" in
  ''|*[!0-9]*) fail "KEEP_BACKUPS 必须为正整数（当前：${KEEP_BACKUPS}）" ;;
esac
[ "${KEEP_BACKUPS}" -ge 1 ] || fail "KEEP_BACKUPS 必须 >= 1（当前：${KEEP_BACKUPS}）"
case "${MIN_FREE_MB}" in
  ''|*[!0-9]*) fail "MIN_FREE_MB 必须为非负整数（当前：${MIN_FREE_MB}）" ;;
esac

case "${MODE}" in
  mysql|minio|all|"") ;;
  prune)
    ensure_backup_root
    prune_backups
    exit 0
    ;;
  *)
    echo "用法: $0 {mysql|minio|all|prune}"
    FAILURE_MARKED=1
    exit 1
    ;;
esac

# 预检必须在创建时间戳目录之前完成：失败时不应留下一个新的（空的/半成品）备份目录。
preflight

mkdir -p "${BACKUP_DIR}" || fail "无法创建备份目录：${BACKUP_DIR}"
echo "[$(date '+%H:%M:%S')] 备份目录: ${BACKUP_DIR}"
echo ""

case "${MODE}" in
  mysql) backup_mysql ;;
  minio) backup_minio ;;
  all|"") backup_mysql; backup_minio ;;
esac

# 只有全部成功才会走到这里：写 .complete / .last-success、清除 LAST_FAILED，
# 然后才允许执行保留清理。
mark_complete
prune_backups
print_summary
