# 供应链安全风险评估服务 — 待完成开发项总结

> 版本：v1.0 | 更新日期：2026-06-13  
> 基准：《供应链安全风险评估服务 —— 差距落地实施计划》

---

## 一、总体状态

| 阶段 | 任务数 | 已完成 | 待完成 | 完成率 |
|------|--------|--------|--------|--------|
| 阶段一：补齐评估核心能力 | 6 | 6 | 0 | **100%** |
| 阶段二：AI 深度集成 | 4 | 4**\*** | 0† | **100%**（代码基建） |
| 阶段三：合规与生态适配 | 4 | 3 | 1 | **75%** |
| **合计** | **14** | **13** | **1**†† | **93%** |

> **\*** 阶段二代码已完成，但 AI 模型需 GPU + 数据集微调后方可实际生效  
> † 部分功能需 LLM API key 方可启用  
> †† 信创适配需要国产操作系统硬件环境

---

## 二、待完成任务详情

### 2.1 信创适配（任务 3.1）

**状态**：❌ 未开始  
**优先级**：P1 — 强烈建议  
**预计工作量**：1 人月  
**硬性依赖**：麒麟 V10 / 统信 UOS 测试机 + arm64 架构硬件

#### 需求清单

| # | 子项 | 说明 | 依赖 |
|---|------|------|------|
| 1 | 麒麟 V10 运行测试 | 在麒麟 V10 x86_64 上安装并运行 opensca-scanner + 5 个外部引擎 | 麒麟 V10 测试环境 |
| 2 | 统信 UOS 运行测试 | 在统信 UOS x86_64 上安装并运行全部功能 | 统信 UOS 测试环境 |
| 3 | arm64 架构适配 | 在 arm64（如鲲鹏/飞腾）上编译运行 opensca-scanner | arm64 服务器 |
| 4 | 外部引擎兼容性验证 | 5 个引擎在国产系统上逐一验证 | 测试环境 |
| 5 | Docker 多架构构建 | 构建 amd64 + arm64 双架构 Docker 镜像 | Docker Buildx |
| 6 | CI 国产系统测试 | 在 CI 流程中增加国产系统测试步骤 | CI 环境 |

#### 外部引擎兼容性预期

| 引擎 | 安装方式 | arm64 支持 | 预期兼容性 |
|------|---------|-----------|-----------|
| Trivy | 预编译二进制 | ✅ 官方支持 | 高 |
| Semgrep | pip install | ✅ Python 跨平台 | 高 |
| DepReach | pip install | ✅ Python 跨平台 | 中（依赖系统库） |
| OSV-Scanner | 预编译二进制 | ✅ 官方支持 | 高 |
| Jelly | Node.js | ✅ 跨平台 | 高 |

#### 已就绪的脚本

以下脚本已创建，待测试环境就绪后可直接使用：

| 脚本 | 用途 | 路径 |
|------|------|------|
| `scripts/install.sh` | 一键安装脚本 | ✅ 已存在 |
| `scripts/build.sh` | Python 包构建 | ✅ 已存在 |
| `Dockerfile` | 容器化部署框架 | 待创建多架构版本 |

---

### 2.2 AI 恶意包检测模型微调（任务 2.1）

**状态**：🟡 代码完成，需执行训练  
**前提条件**：NVIDIA GPU + 数据集

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `scripts/fine_tune/prepare_dataset.py` | 数据集准备脚本 |
| `scripts/fine_tune/train.py` | Transformer 微调训练 |
| `scripts/fine_tune/evaluate.py` | F1/Precision/Recall 评估 |
| `scripts/fine_tune/export_onnx.py` | ONNX 导出加速推理 |
| `core/nlp/detector.py` | ONNX 推理 + PyTorch 双模式推理 |

#### 前置条件对比

| 条件 | 要求 | 当前状态 |
|------|------|---------|
| GPU 硬件 | NVIDIA GPU，≥6GB 显存 | ❌ 待准备 |
| CUDA 环境 | CUDA 11.x+，PyTorch CUDA 版 | ❌ 待安装 |
| 恶意包数据集 | ≥500 个恶意包样本 | ❌ 待收集 |
| 正常包数据集 | ≥500 个正常包样本 | ❌ 待收集 |

#### 训练执行步骤

```bash
# 0. 安装依赖
pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu118
pip install transformers datasets onnx onnxruntime-gpu scikit-learn

# 1. 准备数据集
#    prepare_dataset.py 已提供模板格式，需替换为真实数据源
#    PyPI 恶意包: https://github.com/datejer/pypi-malware
#    npm 恶意包: GitHub Advisory Database
python scripts/fine_tune/prepare_dataset.py --output ./data/dataset.json

# 2. 执行微调（RTX 3060 ≈ 30 分钟）
python scripts/fine_tune/train.py \
  --model-name "hfl/chinese-roberta-wwm-ext" \
  --dataset-path ./data/dataset.json \
  --output-dir ./models/fine-tuned \
  --num-epochs 5 --batch-size 16

# 3. 导出 ONNX 加速推理
python scripts/fine_tune/export_onnx.py \
  --model-path ./models/fine-tuned

# 4. 验证生效
opensca-scanner scan ./my-project \
  --ai --ai-model-path ./models/fine-tuned
```

#### 验收指标

| 指标 | 目标值 | 当前基线 |
|------|--------|---------|
| 恶意包检测 F1 | ≥ 0.85 | ❌ 模型未训练 |
| 单次推理延迟（ONNX） | < 50ms | ✅ 代码已就绪 |
| 模型自动跳过（未训练时） | 不误报 | ✅ 已有 `is_fine_tuned` 检测 |

---

### 2.3 智能风险评估摘要模型微调（任务 2.2）

**状态**：🟡 代码完成，需执行训练  
**前提条件**：NVIDIA GPU + 标注数据

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `scripts/fine_tune/train_summarizer.py` | BART-base-chinese 微调 |
| `core/nlp/summarizer.py` | RiskSummarizer（模型 + 模板双模式） |

#### 执行步骤

```bash
python scripts/fine_tune/train_summarizer.py \
  --dataset-path ./data/summary_dataset.json \
  --output-dir ./models/summarizer
```

**注意**：当前 `RiskSummarizer` 在无模型时自动降级为规则模板模式，不影响正常功能。

---

### 2.4 LLM 辅助功能启用（任务 2.3 + 2.4）

**状态**：🟡 代码完成，需 API key  
**前提条件**：DeepSeek / OpenAI 兼容 API key

#### 已就绪的代码基建

| 文件 | 用途 |
|------|------|
| `core/nlp/llm_extractor.py` | LLM 版本范围提取（带 SQLite 缓存） |
| `cli/entry.py` | `--enable-llm` / `--llm-api-key` / `--llm-endpoint` 参数 |
| `cli/scan_engine.py` | LLM 集成到版本提取流程 |
| `core/nlp/summarizer.py` | LLM 生成执行摘要 + TOP3 风险 |

#### 启用方式

```bash
opensca-scanner scan ./my-project \
  --enable-llm \
  --llm-api-key "sk-xxxxxxxx" \
  --llm-endpoint "https://api.deepseek.com/v1/chat/completions"
```

#### 成本估算

| 模型 | 每次调用 | 1000 次调用 |
|------|---------|------------|
| DeepSeek Chat | ~¥0.001 | ~¥1 |
| GPT-4o-mini | ~$0.00015 | ~$0.15 |

---

## 三、优先级建议

根据资源投入后的优先级排序：

| 优先级 | 任务 | 条件 | 预计投入 | 收益 |
|--------|------|------|---------|------|
| 🥇 | **LLM 启用** | DeepSeek API key（免费额度即可） | 0 天 | 即时提升版本抽取准确率 |
| 🥇 | **AI 模型微调** | GPU + 数据集 | 1-2 天 | F1>0.85 恶意包检测 |
| 🥈 | **信创适配** | 国产 OS 测试机 | 1 人月 | 进入政企市场 |
| 🥉 | **摘要模型微调** | GPU + 标注数据 | 1 天 | 更精准的摘要 |

## 四、已知限制

1. **信创适配**：opensca-scanner 本身是 Python 应用，跨平台兼容性较好，主要风险在外部引擎的国产系统兼容性
2. **AI 模型数据**：恶意包数据集质量直接影响模型效果，建议优先从 OSV.dev + GitHub Advisory Database 等权威来源采集
3. **LLM 成本**：无预算限制的情况下建议使用 DeepSeek（性价比最高），也可改用本地部署的开源模型
