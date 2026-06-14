#!/bin/bash
# OpenSCA 性能测试脚本
#
# 模拟 100 个项目并发扫描，验证任务队列稳定性
#
# 使用:
#   ./scripts/load-test.sh                  # 默认 10 个并发
#   ./scripts/load-test.sh 100              # 100 个并发
#   ./scripts/load-test.sh 50 /tmp/projects # 50 个，使用自定义项目目录

set -euo pipefail

CONCURRENCY=${1:-10}
PROJECT_DIR=${2:-/tmp/load-test-projects}
API_URL=${API_URL:-http://localhost:8000}

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}OpenSCA 负载测试${NC}"
echo "  并发数:    $CONCURRENCY"
echo "  API URL:   $API_URL"
echo "  项目目录:  $PROJECT_DIR"
echo ""

# 创建测试项目
mkdir -p "$PROJECT_DIR"
for i in $(seq 1 "$CONCURRENCY"); do
    PROJ="$PROJECT_DIR/project-$i"
    mkdir -p "$PROJ"
    echo "{\"name\": \"load-test-$i\", \"version\": \"1.0.0\"}" > "$PROJ/package.json"
    echo "print('hello')" > "$PROJ/main.py"
done

echo -e "${YELLOW}创建了 $CONCURRENCY 个测试项目${NC}"
echo ""

# 并发提交扫描任务
START_TIME=$(date +%s)
SUCCESS=0
FAILED=0

for i in $(seq 1 "$CONCURRENCY"); do
    PROJ="$PROJECT_DIR/project-$i"
    (
        RESP=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API_URL/scan" \
            -H "Content-Type: application/json" \
            -d "{\"project_path\": \"$PROJ\", \"output_formats\": [\"json\"]}" 2>/dev/null)
        if [ "$RESP" = "200" ] || [ "$RESP" = "201" ]; then
            echo -e "${GREEN}[$i] 扫描提交成功${NC}"
        else
            echo -e "${RED}[$i] 扫描提交失败: $RESP${NC}"
        fi
    ) &
done

wait
END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))

echo ""
echo -e "${GREEN}负载测试完成${NC}"
echo "  耗时: $DURATION 秒"
echo "  并发: $CONCURRENCY"
echo "  平均: $(echo "scale=2; $DURATION / $CONCURRENCY" | bc) 秒/任务"

# 检查任务队列状态
sleep 5
QUEUE_STATUS=$(curl -s "$API_URL/scan" 2>/dev/null | python -c "import sys,json; data=json.load(sys.stdin); print(f'总计: {len(data)}, 完成: {sum(1 for s in data if s.get(\"status\")==\"completed\")}, 失败: {sum(1 for s in data if s.get(\"status\")==\"failed\")}')" 2>/dev/null || echo "无法获取队列状态")
echo -e "  队列状态: $QUEUE_STATUS"

# 清理
rm -rf "$PROJECT_DIR"
