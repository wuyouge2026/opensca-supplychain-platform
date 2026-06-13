#!/bin/bash
# OpenSCA Scanner 构建脚本
# 用法: ./scripts/build.sh [--wheel|--sdist]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

echo "============================================"
echo " OpenSCA Scanner 构建脚本"
echo "============================================"
echo ""

# 安装构建工具
pip install build --quiet --upgrade

BUILD_TYPE="${1:---wheel}"

echo "开始构建: $BUILD_TYPE..."

if [ "$BUILD_TYPE" = "--wheel" ]; then
    python -m build --wheel
    echo ""
    echo "Wheel 包已生成:"
    ls -lh dist/*.whl 2>/dev/null || echo "  (无 wheel 包)"
elif [ "$BUILD_TYPE" = "--sdist" ]; then
    python -m build --sdist
    echo ""
    echo "源码包已生成:"
    ls -lh dist/*.tar.gz 2>/dev/null || echo "  (无源码包)"
else
    python -m build
    echo ""
    echo "构建产物:"
    ls -lh dist/
fi

echo ""
echo "============================================"
echo " 构建完成！"
echo "============================================"
echo ""
echo "安装构建产物: pip install dist/opensca_scanner-*.whl"
echo "运行测试: pytest opensca_scanner/tests/"
