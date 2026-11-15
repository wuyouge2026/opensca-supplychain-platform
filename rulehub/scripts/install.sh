#!/usr/bin/env bash
# RuleHub Linux 部署脚本（裸机 Python 模式）
#
# 用法：
#   ./scripts/install.sh                                   # 默认 8300 端口 + ./data
#   ./scripts/install.sh --port 8400 --data-dir /var/lib/rulehub
#   ./scripts/install.sh --admin-token <tok> --reader-token <tok>
#
# 生产建议：安装后用 deploy/systemd/rulehub.service 托管（见 INSTALL.md）。
set -euo pipefail

PORT=8300
DATA_DIR=./data
ADMIN_TOKEN=""
READER_TOKEN=""
PYTHON="${PYTHON:-python3}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port) PORT="$2"; shift 2 ;;
        --data-dir) DATA_DIR="$2"; shift 2 ;;
        --admin-token) ADMIN_TOKEN="$2"; shift 2 ;;
        --reader-token) READER_TOKEN="$2"; shift 2 ;;
        *) echo "未知参数: $1"; exit 1 ;;
    esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "== RuleHub 安装（裸机 Python 模式）=="
echo "根目录: $ROOT"

# 1. Python 版本检查
if ! command -v "$PYTHON" >/dev/null; then
    echo "未找到 $PYTHON，请安装 Python >= 3.10"; exit 1
fi
PYVER=$("$PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')
"$PYTHON" - "$PYVER" <<'EOF'
import sys
ver = sys.argv[1]
major, minor = (int(x) for x in ver.split("."))
if (major, minor) < (3, 10):
    print(f"Python {ver} 过低（需要 >= 3.10）"); sys.exit(1)
EOF
echo "[1/5] Python $PYVER OK"

# 2. Token
SCRIPT_DIR="$ROOT/scripts"
if [[ -z "$ADMIN_TOKEN" ]]; then ADMIN_TOKEN=$("$PYTHON" "$SCRIPT_DIR/make_token.py"); fi
if [[ -z "$READER_TOKEN" ]]; then READER_TOKEN=$("$PYTHON" "$SCRIPT_DIR/make_token.py"); fi
echo "[2/5] Token 已生成"

# 3. .env
cat > "$ROOT/.env" <<EOF
RULEHUB_TOKENS=admin:$ADMIN_TOKEN,scanner:$READER_TOKEN
RULEHUB_PORT=$PORT
RULEHUB_DATA_DIR=$DATA_DIR
RULEHUB_KEEP_VERSIONS=5
RULEHUB_MAX_UPLOAD_MB=2048
RULEHUB_MAX_DOWNLOAD_MB=2048
RULEHUB_JOB_STALE_SECONDS=3600
EOF
chmod 600 "$ROOT/.env"
echo "[3/5] .env 已写入: $ROOT/.env（权限 600）"

# 4. venv + 依赖
if [[ ! -d "$ROOT/.venv" ]]; then "$PYTHON" -m venv "$ROOT/.venv"; fi
"$ROOT/.venv/bin/pip" install --quiet -r "$ROOT/requirements.txt"
echo "[4/5] 依赖已安装（.venv）"

# 5. 自检
"$ROOT/.venv/bin/python" "$SCRIPT_DIR/preflight_check.py" --port "$PORT" --data-dir "$DATA_DIR"
echo "[5/5] 自检通过"

echo
echo "================ 部署完成 ================"
echo "管理页:    http://127.0.0.1:$PORT/admin"
echo "API 文档:  http://127.0.0.1:$PORT/api/v1/docs"
echo "admin Token:  $ADMIN_TOKEN"
echo "reader Token: $READER_TOKEN"
echo "（已写入 $ROOT/.env，请妥善保管）"
echo
echo "前台启动:"
echo "  cd $ROOT && ./.venv/bin/python -m rulehub serve --port $PORT"
echo "systemd 托管:"
echo "  参考 deploy/systemd/rulehub.service（EnvironmentFile 指向 $ROOT/.env 的转换文件）"
