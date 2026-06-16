#!/bin/sh
# ═══════════════════════════════════════════════════════════
# OpenSCA Scanner — Docker 入口脚本
# ═══════════════════════════════════════════════════════════
#
# 职责:
#   1. 初始化环境变量默认值
#   2. 创建运行时目录
#   3. 通过 tini 启动应用（确保信号正确处理）
#
# ═══════════════════════════════════════════════════════════

set -e

# ── 环境变量默认值 ────────────────────────────────────────

# 输出目录
export OUTPUT_DIR="${OUTPUT_DIR:-/app/output}"
export DATA_DIR="${DATA_DIR:-/app/data}"

# ── 创建运行时目录 ────────────────────────────────────────

mkdir -p "${OUTPUT_DIR}" "${DATA_DIR}"

# 优先启用镜像内置或挂载的 Linux OpenSCA CLI。
if [ -z "${OPEN_SCA_CLI_PATH:-}" ] && [ -x /opt/opensca/bin/opensca-cli ]; then
    if [ "$(head -c 4 /opt/opensca/bin/opensca-cli 2>/dev/null || true)" = "$(printf '\177ELF')" ]; then
        export OPEN_SCA_CLI_PATH="/opt/opensca/bin/opensca-cli"
    fi
fi

if [ -n "${OPEN_SCA_CLI_PATH:-}" ] && [ -f "${OPEN_SCA_CLI_PATH}" ]; then
    chmod +x "${OPEN_SCA_CLI_PATH}" 2>/dev/null || true
fi

# ── 日志配置 ──────────────────────────────────────────────

echo "[docker-entrypoint] Starting OpenSCA Scanner..."
echo "[docker-entrypoint] Python: $(python --version 2>&1)"
echo "[docker-entrypoint] DATABASE_URL: ${DATABASE_URL:+configured}${DATABASE_URL:-not set (using JSON file storage)}"
echo "[docker-entrypoint] REDIS_URL: ${REDIS_URL:+configured}${REDIS_URL:-not set}"
echo "[docker-entrypoint] OPEN_SCA_CLI_PATH: ${OPEN_SCA_CLI_PATH:-not set (mock fallback enabled)}"
echo "[docker-entrypoint] trivy: $(command -v trivy || true)"
echo "[docker-entrypoint] semgrep: $(command -v semgrep || true)"
echo "[docker-entrypoint] osv-scanner: $(command -v osv-scanner || true)"

# ── 通过 tini 启动主进程 ────────────────────────────────
# tini 确保信号能正确转发到子进程（SIGTERM → 优雅关闭）

exec /usr/bin/tini -- "$@"
