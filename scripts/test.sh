#!/bin/bash
# OpenSCA Scanner — 运行全部测试
# 用法: ./scripts/test.sh [--cov] [--verbose]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

PYTEST_ARGS="opensca_scanner/tests/"

if [[ "$*" == *"--cov"* ]]; then
    PYTEST_ARGS="$PYTEST_ARGS --cov=opensca_scanner --cov-report=term-missing"
fi

if [[ "$*" == *"--verbose"* ]]; then
    PYTEST_ARGS="$PYTEST_ARGS -v"
else
    PYTEST_ARGS="$PYTEST_ARGS -q"
fi

echo "============================================"
echo " OpenSCA Scanner 测试运行"
echo "============================================"
echo ""

python -m pytest $PYTEST_ARGS --tb=short

echo ""
echo "============================================"
echo " 测试完成！"
echo "============================================"
