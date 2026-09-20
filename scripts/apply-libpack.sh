#!/bin/sh
# 离线库包（libpack）应用脚本：外网收集 → 内网导入 → 原子切换。
#
# 设计要点（为什么这么写）：
#   1. 校验先行：manifest + sha256 不过就直接退出，绝不落地半成品；
#   2. 版本目录 + current 软链：切换是原子的，且天然保留上一版可回滚；
#   3. 每次 apply 都追加历史（谁、什么时候、从哪版切到哪版），便于审计与追溯；
#   4. 只做"落地与切换"，不重启服务——规则/库在每次扫描时读取，下一次扫描即生效；
#   5. 默认按容器用户（999:999）改属主：否则引擎以非 root 运行时会因权限写不了缓存。
#
# 用法：
#   apply-libpack.sh <package-dir> [--dry-run]
#   apply-libpack.sh --rollback
#
# 环境变量：
#   LIBROOT  库包根目录（默认 /libpack）；容器内对应卷挂载点
set -eu

LIBROOT="${LIBROOT:-/libpack}"
OWNER="${LIBPACK_OWNER:-999:999}"
HISTORY="${LIBROOT}/apply-history.log"

log() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

stamp() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

record() {
  printf '%s\t%s\t%s\t%s\n' "$(stamp)" "${LIBPACK_ACTOR:-unknown}" "$1" "$2" >> "${HISTORY}"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$1"
  fi
}

# ── 回滚：切回历史中的上一版 ─────────────────────────────
if [ "${1:-}" = "--rollback" ]; then
  [ -f "${HISTORY}" ] || fail "没有历史记录，无法回滚：${HISTORY}"
  current_target=$(readlink -f "${LIBROOT}/current" 2>/dev/null || echo "")
  # 依据“目录时间 + 排除当前版本”挑上一版：比解析历史文本更稳（历史是给人看的，不是状态源）
  prev=$(ls -1dt "${LIBROOT}"/*/ 2>/dev/null | while read -r dir; do
    dir=${dir%/}
    [ "$(readlink -f "${dir}")" = "${current_target}" ] && continue
    basename "${dir}"
    break
  done)
  [ -n "${prev}" ] || fail "历史记录里找不到上一版"
  [ -d "${LIBROOT}/${prev}" ] || fail "上一版目录不存在：${LIBROOT}/${prev}"
  # 相对软链：与 APPLY 同理，避免换挂载点后指向不存在的路径
  ln -sfn "${prev}" "${LIBROOT}/current"
  record "ROLLBACK" "${prev}"
  log "已回滚 current -> ${prev}"
  exit 0
fi

PKG="${1:-}"
DRY_RUN="no"
[ "${2:-}" = "--dry-run" ] && DRY_RUN="yes"
[ -n "${PKG}" ] || fail "用法：apply-libpack.sh <package-dir> [--dry-run]"
[ -d "${PKG}" ] || fail "包目录不存在：${PKG}"
mkdir -p "${LIBROOT}"

# ── 1. 读取 manifest 并校验 ─────────────────────────────
MANIFEST="${PKG}/manifest.json"
[ -f "${MANIFEST}" ] || fail "缺少 manifest.json（离线包必须带清单）"
VERSION=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1],encoding='utf-8')).get('packageVersion',''))" "${MANIFEST}")
[ -n "${VERSION}" ] || fail "manifest.json 缺少 packageVersion"

log "包版本: ${VERSION}"
python3 - "${MANIFEST}" "${PKG}" <<'PY'
import json, sys
manifest, pkg = json.load(open(sys.argv[1], encoding="utf-8")), sys.argv[2]
items = manifest.get("components") or []
missing_checksums = [i.get("name") for i in items if not i.get("sha256")]
print(f"清单条目: {len(items)}")
if missing_checksums:
    print(f"WARNING: 以下库未提供 sha256，本次不做内容校验: {', '.join(str(x) for x in missing_checksums)}")
PY

# 逐条校验声明了 sha256 的库
python3 - "${MANIFEST}" "${PKG}" <<'PY' | while IFS='|' read -r name path expect; do
import json, sys
manifest, pkg = json.load(open(sys.argv[1], encoding="utf-8")), sys.argv[2]
for item in manifest.get("components") or []:
    if item.get("sha256"):
        print(f"{item.get('name')}|{item.get('path')}|{item.get('sha256')}")
PY
  target="${PKG}/${path}"
  [ -e "${target}" ] || fail "清单声明的路径不存在：${path}"
  actual=$(sha256 "${target}")
  [ "${actual}" = "${expect}" ] || fail "校验失败：${name}（期望 ${expect}，实际 ${actual}）"
  log "校验通过: ${name}"
done

if [ "${DRY_RUN}" = "yes" ]; then
  # 干跑必须**无副作用**：不写 apply-history.log，也不切换 current。
  # 为什么要强调：干跑的意义就是"能在只读环境/CI 里先验一遍"，写历史会让它在只读卷上失败，
  # 也让人以为"没动过"，实际动了。校验记录看终端/CI 输出即可。
  log "dry-run：校验通过，未做任何切换（也不写 apply-history.log）"
  exit 0
fi

# ── 2. 落地到版本目录（已存在则覆盖式更新）───────────────
DEST="${LIBROOT}/${VERSION}"
mkdir -p "${DEST}"
cp -a "${PKG}/." "${DEST}/"
chown -R "${OWNER}" "${DEST}" 2>/dev/null || log "WARNING: 改属主失败（非 root 运行时属正常），请确认容器用户可读"

# ── 3. 原子切换 current ─────────────────────────────────
# 用相对软链（current -> <版本目录名>）：相对软链按所在目录解析，换容器挂载点也不会断。
# 为什么强调这个：写绝对路径实际踩过坑——LIBROOT 默认 /libpack，而 compose 把同一个卷挂在
# /opt/opensca/libpack，链就指向容器里不存在的 /libpack/...，引擎只能静默回落默认行为。
PREV=""
[ -L "${LIBROOT}/current" ] && PREV=$(basename "$(readlink -f "${LIBROOT}/current")")
ln -sfn "${VERSION}" "${LIBROOT}/current"
record "APPLY" "${VERSION}"

log "已切换 ${LIBROOT}/current -> ${VERSION}（相对软链）${PREV:+（上一版 ${PREV}，可用 --rollback 回滚）}"
log "生效时机：下一次扫描即读取新库，无需重启服务；如需强制刷新缓存可重启扫描容器。"