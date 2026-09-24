# 导出功能的交付形态：一律「附件下载到本地」——决策与入口清单

| 项目 | 值 |
| --- | --- |
| 日期 | 2026-09-24 |
| 要求 | 软件涉及导出功能的，一律变成附件下载到本地 |
| 结论 | 统一为「浏览器落盘」：后端带 `Content-Disposition: attachment`，或前端用 `<a download>` 触发 blob 落盘；**不允许**“只返回 JSON 让用户自己复制”“新开标签页预览”“只写服务端目录并提示已导出” |
| 状态 | 已实施（本轮补齐 1 处不合规；其余已合规，清单见 §2） |

---

## 1. 为什么要写成规则（而不是改完就算）

导出功能最容易出现三种“看起来完成了”的假交付：

1. **只返回 JSON**：接口 200 就以为导出成功，用户其实还得自己复制粘贴；
2. **新开标签页预览**：PDF/HTML 直接在浏览器里渲染，用户要再手动“另存为”；
3. **只写服务端目录**：文件生成在容器内（`/models/...`、`/app/output/...`），界面只说“已导出”，用户拿不到文件——本轮修的就是这一处。

因此判定标准只有一条：**用户点一次，文件出现在浏览器的下载目录里**（文件名可辨识）。

## 2. 入口清单（逐个核对过）

| 入口 | 位置 | 交付方式 | 结论 |
| --- | --- | --- | --- |
| 风险中心 · 导出 CSV | `RiskCenter.jsx` → `exportCsv` | 前端 blob + `a.download` | ✅ 已合规 |
| 风险中心 · 导出 OpenVEX | `RiskCenter.jsx` → `GET /findings/vex/export`（前端落盘） | 前端 blob + `a.download` | ✅ 已合规（前端落盘，内容与页面口径同源） |
| 风险中心 · 生成 VEX 附录 | `downloadWithAuth('/findings/vex/appendix')` | 后端 `attachment` | ✅ 已合规 |
| 风险中心 · 导出当前筛选结果 CSV | `RiskCenter.jsx` | 前端 blob | ✅ 已合规 |
| 资产中心 · 导出 CSV | `AssetCenter.jsx` | 前端 blob | ✅ 已合规 |
| 审计中心 · 导出日志 | `AuditCenter.jsx` | 前端 blob（按钮上明示“已加载范围”） | ✅ 已合规 |
| 企业仪表盘 · 导出 CSV | `EnterpriseDashboard.jsx` → `GET /enterprise/dashboard/export` | 后端返回 CSV 文本 → 前端 blob 落盘 | ✅ 已合规（服务端可直接改成 `text/csv` 附件，属可选优化） |
| 供应链拓扑 · 导出拓扑附录 | `downloadWithAuth(getTopologyAppendixUrl)` | 后端 `attachment` | ✅ 已合规 |
| 许可证策略 · 导出义务与结论附录 | `downloadWithAuth(getLicenseAppendixUrl)` | 后端 `attachment` | ✅ 已合规 |
| 报告中心 / 报告预览 / 扫描详情 / 扫描结果 · 下载报告 | `downloadWithAuth(getReportDownloadUrl)` | 后端 `attachment` | ✅ 已合规 |
| SBOM 中心 / SBOM 详情 · 下载 | `downloadWithAuth(...)` | 后端 `attachment` | ✅ 已合规 |
| 证据中心 · 导出证据包（ZIP） | `downloadWithAuth(getProjectEvidenceExportUrl)` | 后端 `attachment` | ✅ 已合规 |
| 检查表评估 · 下载报告 | `downloadChecklistReport` → blob | 后端 `attachment` + 前端落盘 | ✅ 已合规 |
| **模型管理 · 导出 ONNX** | `ModelManagement.handleExportOnnx` | 原来只把文件写进**服务端产物目录**并提示“已导出，共 N 个文件” | ❌ **本轮修复** |

## 3. 本轮改动（模型管理 · 导出 ONNX）

| 层 | 改动 | 为什么这么做 |
| --- | --- | --- |
| Python | `model_admin.onnx_zip(version, quantize)`：把产物目录下的 `onnx/` 打成 ZIP，返回临时文件与建议文件名 | ONNX 是**目录**（模型 + 可能的外部权重 + tokenizer），单文件下载会漏；落临时文件而不是在内存里拼，避免几百 MB 的包把进程顶爆 |
| Python | 新增 `GET /internal/models/artifacts/{version}/onnx/zip`（内部凭据） | 交付与导出分离：导出仍由 `POST .../export-onnx` 触发（会刷新指纹与元数据），本端点只负责把已打好的包回流；`FileResponse(filename=...)` 自带 `Content-Disposition: attachment` |
| Java | `ScannerBusinessClient.downloadTo(path, target)`：把上游响应体落到临时文件（4xx/5xx 保留状态与原因） | `RestClient` 的响应在 exchange 回调结束后即关闭，把流留到回调外消费不受支持；也不把整包读进堆 |
| Java | `ModelAdminService.prepareOnnxDownload` + `GET /api/system/models/artifacts/{version}/onnx/download` | 统一走“单一前门”：管理员判权、量化白名单、审计（`DOWNLOAD_MODEL_ONNX`）都在 Java 侧；响应用 `StreamingResponseBody` 流式写回，写完删除临时 ZIP |
| 前端 | `getOnnxDownloadUrl(...)` + `handleExportOnnx` 导出成功后立刻 `downloadWithAuth(...)`；按钮文案改为“导出并下载 / 重新导出并下载 / 导出并下载(INT8)” | 用户点一次就拿到文件；文案与行为一致，避免“导出完了但文件在服务端”的误解 |

## 4. 验证

| 验证 | 结果 |
| --- | --- |
| Python 单测（新增 3 条） | `pytest tests/test_model_artifacts_onnx.py` → 8 passed / 1 skipped（跳过的为原有依赖 torch 的用例）：打包内容与文件名（含 int8 变体）、未导出时明确报错而非回空包 |
| Python lint | `ruff check .` → All checks passed |
| Java 单测（新增 4 条） | `mvn -o test` → **212 tests / 0 failures**：走的是打包端点、文件名带变体、上游失败时删除临时文件（不留孤儿）、未知量化选项被拒且不发请求 |
| 前端测试 | `vitest run` → **182 passed**：导出后必须**同时**触发一次附件下载，且下载 URL 指向 `onnx/download` |
| 链路现场核对 | 见 §5（本环境没有 ONNX 产物，只能核对“路由存在 + 失败可读”；成功路径无法在此复现） |

## 5. 未做 / 待补充

1. **ONNX 成功下载路径未做端到端复现**：本环境未训练出产物（导出依赖 `INSTALL_TRAINING_DEPS=true` 与 torch/onnx），因此只验证了“产物不存在时链路返回可读错误”。等有真实产物时，建议核对：文件名（`model-<version>-onnx[-int8].zip`）、包内文件齐全（`model.onnx` + `model.onnx_data` + tokenizer）、以及临时 ZIP 已删除；
2. 企业仪表盘导出可进一步改成服务端 `text/csv` + 附件（当前前端落盘已满足要求，属可选优化）；
3. 新增导出功能时，按 §1 的三条假交付自查，并同步更新 §2 清单。
