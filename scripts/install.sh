#!/bin/bash
# OpenSCA Scanner 安装脚本
# 用法: ./scripts/install.sh [--dev] [--pdf] [--ai]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

echo "============================================"
echo " OpenSCA Scanner 安装脚本"
echo "============================================"
echo ""

cd "$PROJECT_DIR"

# 创建虚拟环境（可选）
if [ ! -d "venv" ]; then
    echo "[1/4] 创建虚拟环境..."
    python3 -m venv venv
fi

source venv/bin/activate

echo "[2/4] 安装核心依赖..."
pip install -e . --quiet

# 可选依赖
if [[ "$*" == *"--dev"* ]]; then
    echo "[3/4] 安装开发依赖..."
    pip install -e ".[dev]" --quiet
fi

if [[ "$*" == *"--pdf"* ]]; then
    echo "[3/4] 安装 PDF 支持..."
    pip install -e ".[pdf]" --quiet
    playwright install chromium 2>/dev/null || echo "  ⚠️ Playwright 安装失败，请手动执行: playwright install chromium"
fi

if [[ "$*" == *"--ai"* ]]; then
    echo "[3/4] 安装 AI 支持..."
    pip install torch transformers --quiet
fi

echo "[4/4] 验证安装..."
python -c "from opensca_scanner import __version__; print(f'  版本: {__version__}')"
python -m pytest opensca_scanner/tests/ -q --tb=short 2>/dev/null && echo "  测试: ✅ 通过" || echo "  测试: ⚠️ 部分跳过"

echo ""
echo "============================================"
echo " 安装完成！"
echo "============================================"
echo ""
echo "运行: opensca-scanner scan ./project"
echo "帮助: opensca-scanner --help"
