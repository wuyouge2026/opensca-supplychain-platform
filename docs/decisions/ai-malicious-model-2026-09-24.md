# AI 恶意包检测：链路修复、数据边界与真实数据接入路径（2026-09-24）

> 触发：用户问「Chinese RoBERTa 预训练模型的恶意包智能检测能力」，实测后确认该能力**不成立**；
> 用户决定：① 修训练/导出链路并重训；② 承认目前只有测试数据、无法提供真实数据。

## 1. 实测结论：为什么一个恶意包都报不出来（五道门，逐层实测）

| 门 | 事实 | 证据 |
|---|---|---|
| 开关 | `ai_enabled=false` | `GET /api/system/ai-config` |
| 模型路径 | `ai_model_path` 指向**基础模型**（`BertForMaskedLM`，无分类头）；`/models/fine-tuned` 是它的别名 | 容器内 `config.json` |
| 推理依赖 | api 容器 **没有** torch / transformers / onnxruntime，也无 `onnx/model.onnx` | 容器内探针：`No module named 'torch'` |
| **产物质量** | 产物分类头 `classifier.weight` std = **0.0199**（`initializer_range=0.02`，即随机初始化），`bias≈0` | safetensors 权重统计 |
| 数据真实性 | 数据集是模板：`evil-pkg-N` / `good-pkg-N` + 两段固定描述 | `dataset.json` |

**最深的根因（本轮新发现）**：`train.py` 在 CPU 环境默认 `--freeze-backbone`（只训分类头），
但学习率沿用了**全量微调**的 2e-5 —— 对比实验（同数据集、同参数、同冻结主干）显示：
训完分类头 std 仍为 0.02026（等于初始化值），内存中 F1 就是 0，且 **保存/重载完全一致**
（std 均为 0.02026）→ **不是保存或导出的问题，是训练根本没推动随机初始化的分类头**。
平台自己记录的 `metrics`（f1=0 / tp=0 / fn=500）是**正确**的；训练器那句 `eval_f1=1.0` 才可疑。
把 lr 换成 1e-3 后 loss 从 0.62 降到 0.017（学起来了），验证了判断。

## 2. 本轮修了什么

| 位置 | 改动 |
|---|---|
| `scripts/fine_tune/train.py` | 冻结主干时把学习率自动抬到 1e-3 量级（`effective_learning_rate()`），并把**实际生效**的 lr 与 `freeze_backbone` 写进元数据 |
| `service/training_tasks.py` | ① 在**留出集**（`split_samples` 的 test 段）上评估，不再在全量数据集上评（指标会偏高）；② **质量门禁** `_usability_limitations()`：tp+fp=0 或 F1<0.5 → 作业消息显示「训练完成但**未生效**」，并写入产物的 `limitations` |
| `service/model_admin.py` | 产物 `meta.json` 新增 `dataset_kind`（synthetic/real/unknown，判据保守）与 `limitations` |
| `core/nlp/health.py` | 新增 `training_data_of()`：从产物 meta 读出训练数据来源与适用边界，供状态上报 |
| `core/rules/ai_malicious.py` | 检测器状态带上 `training_data`（前端可直接展示"不代表真实检出能力"） |
| `Dockerfile` | `INSTALL_AI_RUNTIME=true` 默认装推理依赖（onnxruntime + transformers，不拉 torch） |

## 3. 数据边界（**必须对用户说清**）

当前数据集是**模板合成**的（名字形如 `evil-pkg-N` + 固定描述），因此：

- 即使链路修好、留出集 F1 接近 1.0，**它只证明"链路通了"，不证明"能识别真实恶意包"**——
  真实恶意包（event-stream、colors、crossorigin、ua-parser-js 投毒、xz-utils 后门一类）
  名字与描述**看上去都很正常**，这正是供应链攻击的要点。
- 所以产物会被标成 `dataset_kind=synthetic`，检测器状态里带一句
  「该模型用合成模板样本训练，只能识别已收录的模板模式，不代表对真实恶意包的检出能力；
  上生产前必须用真实情报/真实正常包重训」。**不要把「已启用」读成「有检出能力」。**

## 4. 真实数据接入路径（拿到数据后照这个做，不用改代码）

**数据格式**（JSON，每行一条样本；`label`：1=恶意、0=正常）：

```json
{"samples": [
  {"name": "event-stream", "version": "3.3.6", "label": 1,
   "description": "malicious maintainer added flatmap-stream which steals npm credentials",
   "ecosystem": "npm"},
  {"name": "lodash", "version": "4.17.21", "label": 0,
   "description": "A modern JavaScript utility library delivering modularity, performance",
   "ecosystem": "npm"}
]}
```

要点：
- **负样本要"真实且正常"**（取生产里真正在用的包），否则模型只会学到"名字奇怪就是恶意"；
- 正负样本尽量平衡，且按**组件**（不是按漏洞）划分训练/测试，避免同源泄漏；
- 训练/测试切分由代码负责（`split_samples`），不要把测试样本混进训练集。

**操作步骤**（全部有界面入口，也可用接口）：

| 步骤 | 接口 | 说明 |
|---|---|---|
| 1. 导入数据集 | `POST /api/system/models/datasets`（multipart） | 返回 `dataset_id` 与统计（有效/恶意/正常/不合格） |
| 2. 提交训练 | `POST /api/system/models/training-jobs` `{dataset_id, params:{num_epochs,batch_size,learning_rate,max_length}}` | 冻结主干时 lr 会被自动抬到 1e-3；作业消息会明确说是否「未生效」 |
| 3. 看指标 | `GET /api/system/models/training-jobs/{jobId}` + 产物 `meta.metrics` | **留出集** precision/recall/F1 + 混淆矩阵；`meta.dataset_kind` 会标成 `real` |
| 4. 导出 ONNX | `POST /api/system/models/artifacts/{version}/export-onnx` | 推理只需 onnxruntime（镜像已装）；会做 fp32/int8 一致性对比 |
| 5. 启用 | `POST /api/system/models/artifacts/{version}/activate` | 写入 `ai_model_path`；`ai_enabled=true` 后新扫描生效 |
| 6. 验收 | 扫描详情页「检测器状态」 | 期望 `已启用` + 命中数；探针须显示「有判别力」（恶意样本 prob>阈值、良性接近 0） |

**验收口径（缺一不可）**：
1. `meta.metrics` 的留出集 F1 达标（≥0.8 才有意义），且 `dataset_kind=real`；
2. 检测器探针 `state=ready`（不是 `unavailable`）；
3. 一次真实扫描里出现 `AI_MALICIOUS` 发现，且**不误报**正常包（先在一批已知正常项目上跑一遍看假阳率）。

**数据来源建议**（有授权时）：公司内部恶意包情报、OSSF `malicious-packages` 数据集、
GitHub Advisory Database 中标为 malware 的条目、OpenSSF Package Analysis 的告警。
平台侧不需要改代码——按上面的格式导入即可。
