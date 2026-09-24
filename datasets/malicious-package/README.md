# 恶意包训练数据集（真实数据）

本目录存放**可复现、带溯源**的恶意包检测训练数据集。数据本身由脚本采集，不是手工整理。

## 文件

| 文件 | 内容 |
|---|---|
| `real-dataset-2026-09-24.json` | 1868 条：**恶意 599 / 正常 1269**；生态 npm 914 / PyPI 864 / Maven 90 |

Schema（与平台数据集一致）：

```json
{"samples": [{"name": "...", "version": "...", "label": 1, "description": "...", "ecosystem": "npm"}],
 "meta": {"malicious_sources": [...], "benign_sources": [...], "counts": {...}, "note": "..."}}
```

`label`：1=恶意、0=正常。`meta` 保留采集来源、时间与统计，便于事后追溯“这个模型是用什么数据训的”。

## 怎么复现 / 更新

```bash
python scripts/collect-real-dataset.py \
  --out datasets/malicious-package/real-dataset-<日期>.json \
  --malicious-per-ecosystem 300 --benign-per-ecosystem 500 \
  --platform-findings <平台导出组件 JSON> \   # 可选：平台真实扫到的组件当正常样本
  --benign-from-registry                       # npm 搜索接口 + top-pypi 榜单
```

脚本默认把下载物（OSV 全量包、注册表描述）缓存在 `./.cache/real-dataset/`，重跑只打增量请求。

## 采集口径（改脚本前请先读）

1. **只用推理时可见的字段**：推理输入是「包名 + 注册表描述」，而恶意包往往**已被下架**
   （拿不到描述）。因此描述一律取**包注册表真实字段**，取不到就留空；
   **不使用 OSV 通告正文**——那是事后情报，推理时不存在。空描述本身就是真实分布的一部分
   （本数据集里恶意侧覆盖率 49%，正常侧 85%）。
2. **恶意来源**：OSV 公共桶 `osv-vulnerabilities.storage.googleapis.com/{npm,PyPI}/all.zip`
   里的 `MAL-*` 条目（上游即 OSSF malicious-packages）。实测 npm 侧 221,862 条、PyPI 侧
   11,769 条 MAL-* 条目，脚本按包去重后按上限取样。
3. **正常来源**：知名/在用包清单 + 平台真实扫到的组件 + npm 搜索接口/top-pypi 榜单。
4. **去重与去污**：同名包只留一条；同一坐标若恶意情报命中则从正常侧剔除；
   过滤搜索接口混入的噪声名（如 `src\index.js`）。
5. **npm 用 `/latest`**：整包元数据会把所有历史版本一起下载（实测 lodash 单包 247KB，
   热门包到 MB 级），会让采集慢一个数量级。

## 已知边界（不要把它当成“已具备真实检出能力”）

1. 正常侧以**知名/在用包**为主，未覆盖“合法但冷门”的包 → 实测误报率偏乐观；
   上生产前应补一批冷门但合法的负样本（只能靠真实生产数据补）。
2. 恶意侧来自**已公开**的 OSV/OSSF 情报 → 对“新出现、尚未入库”的攻击没有识别能力，
   需要持续更新数据集并重训。
3. 模型输入依赖注册表描述；扫描侧经常拿不到描述（manifest 常无 `description`），
   只能用名字信号 → 实际能力会低于留出集指标。

相关决策记录见 [`docs/decisions/ai-malicious-model-2026-09-24.md`](../../docs/decisions/ai-malicious-model-2026-09-24.md)
与 [`docs/decisions/ai-malicious-real-data-2026-09-24.md`](../../docs/decisions/ai-malicious-real-data-2026-09-24.md)。
