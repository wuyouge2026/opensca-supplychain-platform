#!/bin/bash
# ============================================================
# Dependency-Track 对接验证：Trivy CycloneDX SBOM -> DT API
# ============================================================
# 前置：docker-compose.dtrack.yml 已启动（opensca-dtrack 容器）
# 流程：
#   1. 用 trivy 从 package-lock.json 生成 CycloneDX SBOM（offline）
#   2. 登录 DT 获取 bearer token（bundled 首次强制改密自动处理）
#   3. 创建项目（opensca-demo-web）
#   4. 上传 SBOM 并轮询分析状态，最后展示项目漏洞概况
# 注意：
#   - 在 opensca-api 容器内运行时默认用 DT 容器 IP 172.21.0.2:8080
#   - forceChangePassword 的字段名是 newPassword / confirmPassword
#     （旧版文档的 passwordConfirm 绑定不上会报 passwords do not match）
# ============================================================
set -euo pipefail

DT="${DT_URL:-http://172.21.0.2:8080}/api/v1"
NEW_PW="${DT_ADMIN_PASSWORD:-OpenSc@2026!}"
# UI 端口（与 docker-compose.dtrack.yml 的 DTRACK_PORT 保持一致，默认 8083）
DTRACK_PORT="${DTRACK_PORT:-8083}"
mkdir -p /tmp/demo-web

echo "===== 1. 生成 CycloneDX SBOM（Trivy, offline） ====="
if [ ! -f /tmp/demo-web/package-lock.json ] && [ -f /tmp/sbom-web-src/package-lock.json ]; then
  cp /tmp/sbom-web-src/package-lock.json /tmp/demo-web/
fi
if [ -f /tmp/sbom-web.cdx.json ]; then
  echo "  复用已有 /tmp/sbom-web.cdx.json"
else
  [ -f /tmp/demo-web/package-lock.json ] || { echo "  缺 package-lock.json / SBOM"; exit 1; }
  trivy fs --format cyclonedx --exit-code 0 --offline-scan \
    --output /tmp/sbom-web.cdx.json /tmp/demo-web
fi
COMPONENTS=$(python3 -c "import json; print(len(json.load(open('/tmp/sbom-web.cdx.json')).get('components', [])))")
echo "  components: $COMPONENTS"

echo ""
echo "===== 2. 获取 DT bearer token（含首次强制改密处理） ====="
TOKEN=""
for pw in "$NEW_PW" "admin"; do
  BODY=$(curl -s -X POST "$DT/user/login" \
    --data-urlencode "username=admin" --data-urlencode "password=$pw")
  case "$BODY" in
    eyJ*)
      TOKEN="$BODY"; break ;;
    *FORCE_PASSWORD_CHANGE*)
      echo "  检测到首次登录强制改密，自动改密为: $NEW_PW"
      curl -s -X POST "$DT/user/forceChangePassword" \
        --data-urlencode "username=admin" --data-urlencode "password=$pw" \
        --data-urlencode "newPassword=$NEW_PW" --data-urlencode "confirmPassword=$NEW_PW" >/dev/null
      ;;
  esac
done
[ -n "$TOKEN" ] || { echo "  登录失败"; exit 1; }
echo "  OK (token: ${TOKEN:0:12}...)"

echo ""
echo "===== 3. 创建/复用项目 opensca-demo-web ====="
# 同名项目已存在则复用（PUT 已存在项目会返回 409）
PID=$(curl -s -H "Authorization: Bearer $TOKEN" \
  "$DT/project?name=opensca-demo-web" \
  | python3 -c '
import sys,json
try:
    d=json.load(sys.stdin)
    items = d.get("projects", d) if isinstance(d, dict) else d
    ids=[p.get("uuid") for p in items if p.get("name")=="opensca-demo-web"]
    print(ids[0] if ids else "")
except Exception:
    print("")
')
if [ -z "$PID" ]; then
  PID=$(curl -s -X PUT "$DT/project" -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"name":"opensca-demo-web","version":"1.0.0","description":"OpenSCA frontend SBOM (Trivy CycloneDX)"}' \
    | python3 -c 'import sys,json; print(json.load(sys.stdin).get("uuid",""))')
fi
echo "  项目 uuid: $PID"

echo ""
echo "===== 4. 上传 SBOM（Trivy -> DT 对接） ====="
UPLOAD=$(curl -s -X POST "$DT/bom" -H "Authorization: Bearer $TOKEN" \
  -F "project=$PID" -F "autoCreate=false" -F "bom=@/tmp/sbom-web.cdx.json;type=application/json")
TOKEN_ID=$(echo "$UPLOAD" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("token",""))' 2>/dev/null || echo "")
echo "  bom token: $TOKEN_ID"

echo ""
echo "===== 5. 轮询 BOM 处理状态 ====="
N=0
while [ "$N" -lt 12 ]; do
  N=$((N+1))
  sleep 5
  # processing=true 表示仍在处理；false 表示完成
  PROCESSING=$(curl -s "$DT/bom/token/$TOKEN_ID" -H "Authorization: Bearer $TOKEN" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin).get("processing","unknown"))' 2>/dev/null || echo "unknown")
  echo "  [$N] processing=$PROCESSING"
  [ "$PROCESSING" = "false" ] && break
done

echo ""
echo "===== 6. 组件入库 + 漏洞概况 ====="
# 组件接口默认每页 100 条，循环翻页直到取完
PAGE_SIZE=100
TOTAL=0
OFFSET=0
while :; do
  CNT=$(curl -s -H "Authorization: Bearer $TOKEN" \
    "$DT/component/project/$PID?offset=$OFFSET&limit=$PAGE_SIZE" \
    | python3 -c 'import sys,json; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)
  TOTAL=$((TOTAL+CNT))
  [ "$CNT" -lt "$PAGE_SIZE" ] && break
  OFFSET=$((OFFSET+PAGE_SIZE))
done
echo "  组件数: $TOTAL"
curl -s "$DT/vulnerability/project/$PID" -H "Authorization: Bearer $TOKEN" \
  | python3 -c '
import sys,json
try:
    vs=json.load(sys.stdin)
except Exception:
    vs=[]
sev={}
for v in vs:
    s=v.get("severity") or "UNKNOWN"
    sev[s]=sev.get(s,0)+1
print("  漏洞统计:", sev if sev else "0（离线环境 NVD/GitHub advisories 未同步，仅组件清单入库）")
' 2>/dev/null || true
echo "  UI 查看: http://localhost:${DTRACK_PORT}  (admin / $NEW_PW)"
echo "  完成"