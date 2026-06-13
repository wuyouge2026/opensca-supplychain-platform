# OpenSCA 供应链安全评估引擎 — 用户手册

> 版本：3.0 | 最后更新：2026-06-13

---

## 目录

- [1. 简介](#1-简介)
- [2. 安装与配置](#2-安装与配置)
- [3. CLI 命令](#3-cli-命令)
  - [3.1 scan — 扫描项目](#31-scan--扫描项目)
  - [3.2 serve — 启动 API 服务](#32-serve--启动-api-服务)
  - [3.3 scan-multi — 批量扫描](#33-scan-multi--批量扫描)
  - [3.4 version — 版本信息](#34-version--版本信息)
- [4. 风险检测规则](#4-风险检测规则)
- [5. 自定义规则](#5-自定义规则)
- [6. AI 恶意包检测](#6-ai-恶意包检测)
- [7. 外部扫描引擎](#7-外部扫描引擎)
  - [7.1 Trivy — 依赖漏洞扫描](#71-trivy--依赖漏洞扫描)
  - [7.2 Semgrep — SAST 代码分析](#72-semgrep--sast-代码分析)
  - [7.3 DepReach — SCA + 可达性分析](#73-depreach--sca--可达性分析)
  - [7.4 OSV-Scanner — OSV 数据库扫描](#74-osv-scanner--osv-数据库扫描)
  - [7.5 Jelly — 调用图 + 漏洞模式匹配](#75-jelly--调用图--漏洞模式匹配)
  - [7.6 引擎扫描顺序](#76-引擎扫描顺序)
- [8. 报告与评分](#8-报告与评分)
  - [8.1 评分维度说明](#81-评分维度说明)
- [9. REST API](#9-rest-api)
- [10. 批量扫描](#10-批量扫描)
- [11. 配置文件](#11-配置文件)
- [12. 常见问题](#12-常见问题)

---

## 1. 简介

**opensca-scanner** 是一个供应链安全评估工具，基于 OpenSCA CLI 的依赖解析能力，扩展了多维度风险检测、AI 智能分析、综合评分与多格式报告生成能力。

### 核心能力

| 能力 | 说明 |
|------|------|
| **依赖解析** | 基于 OpenSCA 引擎，支持 Java、JavaScript、Python、Go、Rust 等多语言生态 |
| **漏洞匹配** | NVD + CNNVD + CNVD 三库覆盖，含版本范围精确匹配 |
| **恶意包检测** | 黑名单精确匹配 + Levenshtein 模糊匹配 + AI 模型智能分析 |
| **来源风险检测** | 组件来源 URL/仓库可信度评估 |
| **版本策略检测** | 未固定版本、预发布版本识别 |
| **许可证合规** | SPDX 标准分类，允许/限制/禁止三级评估 |
| **综合评分** | 六维加权评分模型，0-100 分可解释评分 |
| **报告生成** | HTML（ECharts 可视化）、JSON（结构化）、PDF（印刷级） |
| **REST API** | FastAPI 服务，支持远程调用 |
| **批量扫描** | 多项目列表批量处理与合并报告 |
| **自定义规则** | YAML/JSON 配置驱动，无需编码 |
| **外部引擎集成** | 可插拔架构，支持 Trivy/Semgrep/DepReach/OSV-Scanner/Jelly 等 5 种第三方工具 |
| **国内漏洞库** | CNNVD/CNVD SQLite 索引，离线版本范围匹配 |
| **等保合规** | 自动映射等保 2.0 六大控制项 |
| **LLM 辅助** | DeepSeek/OpenAI 驱动的版本抽取与执行摘要 |
| **国标 SBOM** | CycloneDX 输出，含 GB/T 43698—2024 扩展字段 |
| **数据脱敏** | 扫描结果路径脱敏，审计日志记录 |

---

## 2. 安装与配置

### 环境要求

- Python 3.10+
- OpenSCA CLI v3.0.11+（可选，用于真实扫描；Mock 模式可独立运行）

### 安装步骤

```bash
# 1. 克隆或进入项目目录
cd opensca-scanner

# 2. 安装核心依赖
pip install -e .

# 3. 安装可选扩展
pip install -e ".[dev]"          # 开发工具（pytest, black, mypy 等）
pip install -e ".[pdf]"          # PDF 报告支持（需 playwright）

# 4. 安装服务模块依赖（如需 API 服务）
pip install fastapi uvicorn

# 5. 安装 AI 模块依赖（如需 AI 分析）
pip install torch transformers
```

### 验证安装

```bash
opensca-scanner --help
opensca-scanner version
```

---

## 3. CLI 命令

### 3.1 scan — 扫描项目

```bash
opensca-scanner scan [OPTIONS] PROJECT_PATH
```

#### 基本用法

```bash
# 默认扫描（输出 HTML+JSON 报告到 ./output/）
opensca-scanner scan ./my-project

# 指定输出格式和目录
opensca-scanner scan ./my-project --format html,json --output-dir ./reports

# 仅输出 JSON
opensca-scanner scan ./my-project --format json
```

#### 管道路径（JSON stdout）

```bash
# 输出 JSON 到标准输出（方便管道处理）
opensca-scanner scan ./my-project --format json --json-stdout
opensca-scanner scan ./my-project --format json --json-stdout | jq '.summary.overall_score'
opensca-scanner scan ./my-project --format json --json-stdout > report.json
```

#### 规则控制

```bash
# 禁用特定检测规则
opensca-scanner scan ./my-project --no-malicious --no-source-risk

# 仅启用部分规则
opensca-scanner scan ./my-project --no-cn-vuln --no-malicious --no-source-risk \
  --no-version-policy

# 启用 AI 分析（需模型路径）
opensca-scanner scan ./my-project --ai --ai-model-path ./models/chinese-roberta-wwm-ext
```

#### 自定义规则

```bash
# 加载自定义规则目录
opensca-scanner scan ./my-project --custom-rules ./my-rules/
```

#### Mock 模式

```bash
# 使用 demo 数据进行测试（无需真实 OpenSCA CLI）
opensca-scanner scan ./my-project --demo ./db-demo.json
```

#### 完整参数列表

| 参数 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `PROJECT_PATH` | 位置参数 | — | 待扫描的项目路径 |
| `--format`, `-f` | 字符串 | `html,json` | 输出格式，逗号分隔 |
| `--output-dir`, `-o` | 字符串 | `./output` | 报告输出目录 |
| `--config`, `-c` | 字符串 | `""` | 配置文件路径 |
| `--demo` | 字符串 | `""` | Demo 数据路径（Mock 模式） |
| `--json-stdout` | 标志 | `False` | 输出 JSON 到 stdout |
| `--cn-vuln/--no-cn-vuln` | 标志 | `True` | 启用 CN 漏洞检测 |
| `--malicious/--no-malicious` | 标志 | `True` | 启用恶意包检测 |
| `--source-risk/--no-source-risk` | 标志 | `True` | 启用来源风险检测 |
| `--version-policy/--no-version-policy` | 标志 | `True` | 启用版本策略检测 |
| `--license-check/--no-license-check` | 标志 | `True` | 启用许可证检测 |
| `--ai/--no-ai` | 标志 | `False` | 启用 AI 分析 |
| `--ai-model-path` | 字符串 | `""` | NLP 模型路径 |
| `--ai-threshold` | 浮点数 | `0.8` | AI 检测阈值 |
| `--custom-rules` | 字符串 | `""` | 自定义规则目录路径 |
| `--trivy-path` | 字符串 | `""` | Trivy CLI 路径（如 `/usr/bin/trivy`） |
| `--semgrep-path` | 字符串 | `""` | Semgrep CLI 路径（如 `/usr/bin/semgrep`） |
| `--semgrep-config` | 字符串 | `auto` | Semgrep 规则配置（`auto`=内置规则，或规则目录路径） |
| `--depreach-path` | 字符串 | `""` | DepReach 源码目录路径（含 `depreach.py`） |
| `--osvscanner-path` | 字符串 | `""` | OSV-Scanner CLI 路径（如 `/usr/bin/osv-scanner`） |
| `--jelly-path` | 字符串 | `""` | Jelly CLI 路径（如 `/usr/bin/jelly`） |
| `--jelly-vulns` | 字符串 | `""` | Jelly 漏洞模式 JSON 文件路径（需与 `--jelly-path` 同时设置） |
| `--trivy-scan-type` | 字符串 | `fs` | Trivy 扫描模式：`fs`=文件系统扫描, `image`=Docker 镜像扫描 |
| `--cn-vuln-db` | 字符串 | `""` | 国内漏洞库 SQLite 数据库路径 |
| `--report-template` | 字符串 | `default` | 报告模板：`default`=通用, `evaluation`=评估专用（含可达性/合规/SBOM） |
| `--enable-llm` | 标志 | `False` | 启用 LLM 辅助版本范围抽取（需配置 API key） |
| `--llm-api-key` | 字符串 | `""` | LLM API Key（如 DeepSeek API key） |
| `--llm-endpoint` | 字符串 | `https://api.deepseek.com/...` | LLM API 端点 |
| `--anonymize-paths` | 标志 | `False` | 脱敏处理：将绝对路径替换为相对路径 |
| `--audit-log` | 字符串 | `""` | 审计日志输出路径，留空则不记录 |
| `--sbom-sign-key` | 字符串 | `""` | SBOM 签名私钥路径（PEM 格式） |
| `--dedup-strategy` | 字符串 | `standard` | 去重策略：`standard`=后胜出+合并, `aggressive`=保留更高CVSS, `minimal`=仅CVE |
| `--enable-summary/--no-summary` | 标志 | `False` | 启用风险摘要生成（含执行摘要和TOP N推荐） |
| `--enable-compliance/--no-compliance` | 标志 | `False` | 启用等保 2.0 合规检查（含 6 个控制项映射） |

#### 外部引擎用法示例

```bash
# 单引擎扫描
opensca-scanner scan ./my-project --trivy-path /usr/bin/trivy

# 多引擎扫描
opensca-scanner scan ./my-project \
  --trivy-path /usr/bin/trivy \
  --semgrep-path /usr/bin/semgrep \
  --semgrep-config /path/to/rules.yaml \
  --depreach-path "/path/to/DepReach/DepReach" \
  --osvscanner-path /usr/bin/osv-scanner \
  --jelly-path /usr/bin/jelly \
  --jelly-vulns ./vulnerability-patterns.json
```

> 所有引擎均为可选，传路径即启用，留空则自动跳过，互不影响。

#### P2 深度分析用法示例

```bash
# 启用风险摘要生成（在执行摘要页显示 TOP N 风险点）
opensca-scanner scan ./my-project --enable-summary

# 启用等保 2.0 合规检查（在报告中显示合规状态映射）
opensca-scanner scan ./my-project --enable-compliance

# 同时启用摘要 + 合规检查
opensca-scanner scan ./my-project --enable-summary --enable-compliance

# 完整 P2 深度分析
opensca-scanner scan ./my-project \
  --enable-summary \
  --enable-compliance \
  --report-template evaluation
```

### 3.2 serve — 启动 API 服务

```bash
opensca-scanner serve [OPTIONS]
```

```bash
# 默认启动（127.0.0.1:8000）
opensca-scanner serve

# 指定地址和端口
opensca-scanner serve --host 0.0.0.0 --port 8080

# 开发模式（热重载）
opensca-scanner serve --reload
```

启动后访问：
- API 文档：`http://localhost:8000/docs`
- 健康检查：`http://localhost:8000/health`

### 3.3 scan-multi — 批量扫描

```bash
opensca-scanner scan-multi [OPTIONS] PROJECT_LIST
```

`PROJECT_LIST` 可以是：
- 文本文件（每行一个项目路径）
- JSON 文件（项目路径数组）

```bash
# 文本格式
echo "/path/to/project/a" > projects.txt
echo "/path/to/project/b" >> projects.txt
opensca-scanner scan-multi projects.txt

# JSON 格式
echo '["/project/a", "/project/b"]' > projects.json
opensca-scanner scan-multi projects.json

# 指定输出目录和格式
opensca-scanner scan-multi projects.txt -o ./batch_output -f html,json
```

批量扫描完成后，在输出目录生成 `batch_summary.json` 汇总报告。

### 3.4 version — 版本信息

```bash
opensca-scanner version
```

输出引擎名称和版本号。

### 3.5 vulndb-update — 漏洞库增量更新

从 JSON 文件增量更新国内漏洞库 SQLite 数据库。

```bash
# 从 JSON 文件更新到指定数据库
opensca-scanner vulndb-update ./vulndb_data.json --db ./vulndb.sqlite

# 使用默认数据库路径（./vulndb.sqlite）
opensca-scanner vulndb-update ./vulndb_data.json
```

---

## 4. 风险检测规则

### 规则优先级

规则按 priority 升序执行，数值越小优先级越高：

| 优先级 | 规则 | 类别 | 说明 |
|--------|------|------|------|
| 10 | CNVulnRule | vulnerability | 国内漏洞库（CNNVD/CNVD）匹配 |
| 20 | MaliciousRule | malicious | 恶意包黑名单匹配（精确+模糊） |
| 25 | AIMaliciousRule | malicious | AI 模型智能恶意包检测 |
| 30 | SourceRiskRule | source_risk | 组件来源可信度检查 |
| 40 | VersionPolicyRule | version_policy | 版本固定性/预发布检查 |
| 50 | LicenseCheckRule | license | SPDX 许可证合规分析 |

### 规则说明

#### CNVulnRule — 国内漏洞库匹配
- 从 `rules/cn_vuln_db.json` 加载国内漏洞数据
- 按厂商名+组件名匹配，使用 VersionRange 解析器检查版本范围
- 支持 OpenSCA 原生版本范围语法

#### MaliciousRule — 恶意包检测
- 从 `rules/malicious_packages.json` 加载黑名单
- 支持精确匹配 + Levenshtein 模糊匹配（防拼写混淆攻击）

#### SourceRiskRule — 来源风险检测
- 从 `rules/source_risk_domains.json` 加载高风险来源列表
- 检查组件来源 URL / 仓库域名

#### VersionPolicyRule — 版本策略检测
- 检测未固定版本（如 `^1.0.0`、`~1.0`）
- 检测预发布版本（如 `1.0.0-beta`、`1.0.0-rc1`）

#### LicenseCheckRule — 许可证合规分析
- 从 `rules/license_db.json` 加载 SPDX 许可证数据库
- 分类为：允许（Permissive）、限制（Restrictive）、禁止（Prohibited）

---

## 5. 自定义规则

用户可通过 YAML/JSON 文件定义自定义检测规则，无需编写 Python 代码。

### 规则格式

```yaml
# rules/custom/company-policy.yaml
rules:
  - rule_id: "CUSTOM-001"
    rule_name: "禁止使用 lodash"
    severity: "medium"
    priority: 35
    description: "检测到组件 {{name}} (v{{version}})"
    recommendation: "建议替换为原生 Array/Object 方法"
    match:
      type: "component_name"
      pattern: "lodash"
      mode: "exact"
```

### 匹配类型

| 类型 | 匹配字段 | 示例 |
|------|----------|------|
| `component_name` | 组件名 | `lodash`, `express` |
| `vendor` | 厂商名 | `org.apache.logging`, `moment` |
| `language` | 编程语言 | `java`, `python`, `javascript` |
| `license` | 许可证 | `GPL-3.0`, `MIT` |

### 匹配模式

| 模式 | 说明 | 示例 |
|------|------|------|
| `exact` | 精确匹配 | `lodash` 仅匹配 `lodash` |
| `contains` | 包含匹配 | `log` 匹配 `logging`, `log4j` |
| `prefix` | 前缀匹配 | `apache` 匹配 `apache-log4j` |
| `suffix` | 后缀匹配 | `-core` 匹配 `log4j-core` |
| `regex` | 正则匹配 | `unknown\..*corp` 匹配未知厂商 |

### 模板变量

在 `description` 和 `recommendation` 中可使用模板变量自动替换：

| 变量 | 替换为 |
|------|--------|
| `{{name}}` | 组件名 |
| `{{version}}` | 组件版本 |
| `{{vendor}}` | 厂商名 |
| `{{language}}` | 编程语言 |

### 严重级别

| 级别 | 说明 |
|------|------|
| `critical` | 严重 |
| `high` | 高危 |
| `medium` | 中危 |
| `low` | 低危 |
| `info` | 信息 |

### JSON 格式

```json
{
  "rules": [
    {
      "rule_id": "CUSTOM-001",
      "rule_name": "禁止 GPL 许可证组件",
      "severity": "high",
      "priority": 55,
      "description": "检测到 GPL 许可证组件 {{name}}",
      "recommendation": "替换为兼容许可证替代组件",
      "match": {
        "type": "license",
        "pattern": "GPL",
        "mode": "contains"
      }
    }
  ]
}
```

### 示例规则文件

项目已内置示例规则文件 `rules/custom/example.yaml`，包含 3 条示例规则可供参考。

---

## 6. AI 恶意包检测

### 概述

基于 Chinese RoBERTa 预训练模型的恶意包智能检测系统，作为黑名单匹配的补充，可以发现尚未收录黑名单的新型恶意包。

### 架构

```
组件信息 → MaliciousDetector → BERT 模型推理 → 恶意概率 → Finding
```

### 使用前提

1. **安装依赖**：
   ```bash
   pip install torch transformers
   ```

2. **准备模型**：
   - 使用预训练的 Chinese RoBERTa 模型（如 `chinese-roberta-wwm-ext`）
   - 使用收集的恶意包数据集进行微调（参考 Section 6.1）

3. **启用 AI 检测**：
   ```bash
   opensca-scanner scan ./project --ai --ai-model-path ./models/chinese-roberta-wwm-ext
   ```

### 6.1 模型微调

项目中提供了完整的微调脚本，位于 `opensca_scanner/scripts/fine_tune/` 目录：

| 脚本 | 说明 |
|------|------|
| `prepare_dataset.py` | 数据集准备与预处理（格式转换、tokenization） |
| `train.py` | 恶意包分类模型微调（基于 transformers Trainer） |
| `evaluate.py` | 模型评估（精度、召回率、F1 分数） |
| `export_onnx.py` | 导出 ONNX 格式以加速推理 |
| `train_summarizer.py` | BART 摘要模型微调脚本 |

**使用前提**：
- 需要安装额外依赖：`pip install torch transformers datasets onnx onnxruntime`
- 需要准备标注数据集（CSV/JSON 格式，含组件名和恶意/正常标签）

**微调示例**（在项目根目录运行）：
```bash
# 1. 准备数据集
python opensca_scanner/scripts/fine_tune/prepare_dataset.py \
  --input ./data/malicious_packages.csv \
  --output ./data/processed/

# 2. 执行微调
python opensca_scanner/scripts/fine_tune/train.py \
  --base-model ./models/chinese-roberta-wwm-ext \
  --train-data ./data/processed/train.json \
  --output-dir ./models/fine-tuned/

# 3. 评估
python opensca_scanner/scripts/fine_tune/evaluate.py \
  --model-path ./models/fine-tuned/ \
  --test-data ./data/processed/test.json
```

### 模型微调（可选）

默认加载的预训练模型分类头未经过微调，不会产生检测结果。如需启用实际的 AI 检测能力，需用收集的数据微调分类头：

```python
# 微调示例
from transformers import AutoModelForSequenceClassification, Trainer, TrainingArguments

model = AutoModelForSequenceClassification.from_pretrained(
    "./models/chinese-roberta-wwm-ext", num_labels=2
)

# ... 使用您的训练数据进行微调 ...
trainer.train()
model.save_pretrained("./models/fine-tuned-model")
```

微调后，AI 检测将自动生效：
```bash
opensca-scanner scan ./project --ai --ai-model-path ./models/fine-tuned-model
```

### AI 检测阈值

可通过 `--ai-threshold` 调整检测灵敏度（默认 0.8）：

| 阈值 | 行为 | 适用场景 |
|------|------|----------|
| 0.9 | 高精度、低召回 | 生产环境，宁漏勿误 |
| 0.8 | 平衡模式 | 默认推荐 |
| 0.7 | 高召回、低精度 | 安全审计，勿漏过任何可疑包 |

### 漏洞版本范围提取

在扫描流程中，引擎会自动对每个漏洞的 CVE 描述进行版本范围提取，用于增强漏洞匹配的准确性。

支持的模式：
- 英文：`before X`、`X through Y`、`prior to X`、`fixed in version X`
- 中文：`影响版本 X 至 Y`、`在 X 之前`、`修复于版本 X`

版本范围提取结果会自动填充到漏洞对象的 `affected_version` 字段中，供评分模型参考。

---

## 7. 外部扫描引擎

支持集成 5 种第三方安全扫描工具作为可选增强引擎，通过 CLI 参数控制启用/禁用。

### 引擎概览

| 引擎 | 类型 | 调用方式 | 核心能力 | 启用参数 |
|------|------|---------|---------|----------|
| **Trivy** | Go 二进制 | subprocess | SBOM 依赖漏洞扫描，支持多语言生态 CVE 匹配 | `--trivy-path` |
| **Semgrep** | Python CLI | subprocess | SAST 代码静态分析，内置安全/质量规则集 | `--semgrep-path` |
| **DepReach** | Python 模块 | importlib 导入 | SCA + 可达性分析，判断漏洞函数是否被实际调用 | `--depreach-path` |
| **OSV-Scanner** | Go 二进制 | subprocess + 临时文件 | OSV 开源漏洞数据库扫描 + 调用分析 | `--osvscanner-path` |
| **Jelly** | Node.js 二进制 | subprocess + 临时文件 | JS/TS 调用图构建 + 漏洞模式匹配定位 | `--jelly-path` `--jelly-vulns` |

### 7.1 Trivy — 依赖漏洞扫描

Trivy 是 Aqua Security 开源的容器/依赖漏洞扫描器，支持多种语言和包管理器。

```bash
opensca-scanner scan ./my-project --trivy-path /usr/bin/trivy
```

**特性**：
- 检测系统包（OS）和应用依赖（library）漏洞
- 支持 CRITICAL/HIGH/MEDIUM/LOW 严重级别筛选
- 覆盖 npm、pip、maven、go modules、cargo 等生态系统
- 发现会按 CVE ID 与 OpenSCA 结果去重合并

### 7.2 Semgrep — SAST 代码分析

Semgrep 是 r2c 开源的静态分析工具，通过规则模式匹配发现代码安全问题。

```bash
# 使用内置规则集
opensca-scanner scan ./my-project --semgrep-path /usr/bin/semgrep

# 使用自定义规则集
opensca-scanner scan ./my-project --semgrep-path /usr/bin/semgrep \
  --semgrep-config /path/to/rules.yaml
```

**特性**：
- 支持 30+ 编程语言
- 从规则 ID 自动推断分类（security / code_quality / bug / performance 等）
- 有 CVE 关联的发现归 vulnerability，其余归 code_quality
- 按文件路径关联到项目组件

### 7.3 DepReach — SCA + 可达性分析

DepReach 是下一代 SCA 工具，在传统漏洞扫描基础上增加了**可达性分析**能力。

```bash
opensca-scanner scan ./my-project --depreach-path "/path/to/DepReach/DepReach"
```

**特性**：
- 生成 SBOM → 扫描漏洞 → 构建调用图 → 可达性分析
- 可达漏洞在报告中标记为 `[REACHABLE]`，不可达标记为不可达
- 需要 Python 环境，通过 `importlib` 动态导入 depreach 模块
- 首次运行会自动更新漏洞数据库

### 7.4 OSV-Scanner — OSV 数据库扫描

OSV-Scanner 是 Google 开源的漏洞扫描器，基于 OSV.dev 数据库，支持**调用分析**。

```bash
opensca-scanner scan ./my-project --osvscanner-path /usr/bin/osv-scanner
```

**特性**：
- 覆盖 C/C++、Dart、Go、Java、JS、PHP、Python、R、Ruby、Rust 等语言
- 调用分析（Call Analysis）：判断漏洞函数是否被实际调用
- 被调用的漏洞标记 `[CALLED]`，未调用的标记 `[NOT_CALLED]`
- 返回码 1 表示发现漏洞（正常行为，引擎已正确处理）

### 7.5 Jelly — 调用图 + 漏洞模式匹配

Jelly 是丹麦奥胡斯大学开发的 JS/TS 调用图分析工具，通过漏洞模式匹配定位代码中的安全问题。

```bash
# 需同时指定 Jelly 二进制路径和漏洞模式文件
opensca-scanner scan ./my-project \
  --jelly-path /usr/bin/jelly \
  --jelly-vulns ./vulnerability-patterns.json
```

**特性**：
- 构建精确的 JavaScript/TypeScript 调用图
- 支持自定义漏洞模式文件（JSON 格式，基于 OSV CVE 描述）
- 输出匹配位置（文件:行:列），按文件名关联到组件
- CVE 开头的漏洞 severity=high，其余为 medium

### 7.6 引擎扫描顺序

```
输入 → OpenSCA Wrapper → Pipeline → 版本范围提取 →
  ┌─ Trivy      (依赖漏洞扫描)
  ├─ Semgrep    (SAST 代码分析)
  ├─ DepReach   (SCA + 可达性分析)
  ├─ OSV-Scanner(OSV 数据库 + 调用分析)
  └─ Jelly      (调用图 + 漏洞模式匹配)
→ 评分计算 → 报告生成
```

所有引擎的结果统一汇入 `all_findings`，参与综合评分计算。

---

## 8. 报告与评分

### 评分模型

综合评分使用六维加权模型，总分 0-100，**分数越高越安全**：

| 维度 | 权重 | 说明 |
|------|------|------|
| 漏洞密度 (vulnerability_density) | 25% | 存在漏洞的组件比例 |
| 利用难度 (exploit_difficulty) | 20% | 漏洞利用的难易程度 |
| 恶意风险 (malicious_risk) | 20% | 恶意包/可疑包检测结果 |
| 许可证风险 (license_risk) | 15% | 许可证合规性 |
| 来源风险 (source_risk) | 10% | 组件来源可信度 |
| 版本策略 (version_policy) | 10% | 版本固定性与稳定性 |

### 风险等级

| 等级 | 分数范围 | 颜色 | 说明 |
|------|----------|------|------|
| critical | 0-39 | 深红 | 存在严重风险，需立即处理 |
| high | 40-59 | 红色 | 存在较高风险，尽快处理 |
| medium | 60-74 | 橙色 | 存在中等风险，安排处理 |
| low | 75-89 | 蓝色 | 存在较低风险，关注即可 |
| safe | 90-100 | 绿色 | 安全，风险可控 |

### HTML 报告

HTML 报告包含 8 个页面：

1. **封面** — 项目名称、扫描时间、引擎版本、综合评分与等级
2. **综合评分** — ECharts 雷达图（六维）+ 评分仪表盘 + 统计摘要
3. **风险列表** — 按严重程度排序的所有发现项，含描述与修复建议
4. **组件详情** — 每个组件的漏洞、发现、评分详情
5. **SBOM 清单** — 全量组件清单表格，含组件名、版本、许可证、PURL
6. **许可证分析** — 合规/违规/未知分类，违规详情及常见许可证风险图例
7. **附录** — 分析方法说明、版本信息

### JSON 报告

JSON 报告包含完整的结构化数据，适合程序消费：
- `summary` — 项目概览与综合评分
- `dimension_scores` — 六维评分明细
- `components` — 每个增强组件的详细信息
- `findings` — 所有发现的规则检测结果
- `sbom` — SBOM 清单

### PDF 报告

PDF 报告由 HTML 渲染生成（需安装 Playwright），适合正式交付。

---

## 9. REST API

### 启动服务

```bash
opensca-scanner serve --host 0.0.0.0 --port 8000
```

### 端点

#### GET /health

健康检查。

```bash
curl http://localhost:8000/health
```

响应：
```json
{
  "status": "ok",
  "version": "2.0.0"
}
```

#### POST /scan

提交扫描任务（异步执行）。

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "project_path": "./my-project",
    "formats": ["json", "html"],
    "enable_ai": true,
    "ai_model_path": "./models/chinese-roberta-wwm-ext"
  }'
```

请求体：
```json
{
  "project_path": "./my-project",
  "formats": ["json"],
  "output_dir": "./output",
  "enable_cn_vuln": true,
  "enable_malicious": true,
  "enable_ai": false,
  "ai_model_path": "",
  "ai_threshold": 0.8,
  "custom_rules_path": ""
}
```

响应：
```json
{
  "scan_id": "a1b2c3d4e5f6",
  "status": "accepted",
  "message": "扫描任务已提交，scan_id: a1b2c3d4e5f6"
}
```

#### GET /scan/{scan_id}

查询扫描结果。

```bash
curl http://localhost:8000/scan/a1b2c3d4e5f6
```

响应：
```json
{
  "scan_id": "a1b2c3d4e5f6",
  "status": "completed",
  "project_name": "my-project",
  "overall_score": 72.5,
  "overall_level": "medium",
  "total_components": 42,
  "total_findings": 15,
  "report_paths": ["./output/my-project_report.json"],
  "error": null
}
```

可能的状态：`pending` → `running` → `completed` / `failed`

#### GET /scan

列出所有扫描任务。

```bash
curl http://localhost:8000/scan
```

### Swagger UI

启动服务后访问 `http://localhost:8000/docs` 查看交互式 API 文档。

---

## 10. 批量扫描

### 项目列表文件格式

支持两种格式：

**文本格式**（每行一个项目路径）：
```
/path/to/project/a
/path/to/project/b
/path/to/project/c
```

**JSON 格式**（项目路径数组）：
```json
["/path/to/project/a", "/path/to/project/b"]
```

### 执行批量扫描

```bash
opensca-scanner scan-multi projects.txt -o ./batch_results
```

### 输出

每个项目的报告会放在独立的子目录中，输出目录格式：
```
batch_results/
├── project_a/
│   └── project_a_report.json
├── project_b/
│   └── project_b_report.json
└── batch_summary.json
```

批量汇总报告 `batch_summary.json` 包含：
```json
{
  "batch_scan": {
    "scan_time": "2026-06-13T12:00:00",
    "total_projects": 3,
    "success_count": 3,
    "fail_count": 0,
    "total_components": 156,
    "total_findings": 42,
    "average_score": 74.3
  },
  "projects": [
    {
      "project_path": "/path/to/project/a",
      "project_name": "project-a",
      "status": "success",
      "overall_score": 72.5,
      "overall_level": "medium",
      "total_components": 42,
      "total_findings": 15
    }
  ]
}
```

---

## 11. 配置文件

### 主配置文件

`config.yaml` 位于项目根目录：

```yaml
cli:
  path: "../opensca-cli"          # OpenSCA CLI 可执行文件路径
  config_path: "../config.json"   # OpenSCA 原生配置
  timeout: 300                    # CLI 调用超时（秒）
  db_demo_path: "../db-demo.json" # 漏洞库示例数据

rules:
  malicious_packages: "rules/malicious_packages.json"
  source_risk_domains: "rules/source_risk_domains.json"
  license_db: "rules/license_db.json"
  cn_vuln_db: "rules/cn_vuln_db.json"

output:
  dir: "./output"
  formats: ["html", "json"]

scoring:
  weights:
    vulnerability_density: 0.30
    exploit_difficulty: 0.20
    license_risk: 0.10
    source_risk: 0.15
    version_policy: 0.10
    malicious_risk: 0.15
```

### 规则数据文件

| 文件 | 格式 | 说明 |
|------|------|------|
| `rules/cn_vuln_db.json` | JSON | 国内漏洞库数据（CNNVD/CNVD） |
| `rules/malicious_packages.json` | JSON | 恶意包黑名单 |
| `rules/source_risk_domains.json` | JSON | 高风险来源域名/URL 模式 |
| `rules/license_db.json` | JSON | 许可证数据库（SPDX ID） |
| `rules/custom/example.yaml` | YAML | 自定义规则示例 |

---

## 12. 常见问题

### Q: 是否需要安装 OpenSCA CLI？

**不需要**。扫描引擎内置 Mock 模式，使用 `--demo ./db-demo.json` 即可在无 OpenSCA CLI 的环境下运行测试。实际使用中，安装 OpenSCA CLI 可获得真实的依赖解析能力。

### Q: PDF 报告如何生成？

PDF 报告依赖 Playwright（Chromium），安装方式：
```bash
pip install -e ".[pdf]"
playwright install chromium
```

如果环境中无法安装 Playwright，可降级使用 HTML+JSON 报告。

### Q: AI 检测没有输出结果？

AI 模型默认加载的预训练权重未经过微调，分类头为随机初始化状态，此时引擎会自动跳过 AI 检测以避免误报。需要收集恶意包数据集对模型进行微调后方可使用。

### Q: 自定义规则不生效？

检查以下几点：
1. 规则目录路径是否正确
2. YAML/JSON 文件格式是否正确（必需包含 `rules` 顶层字段）
3. 文件扩展名是否为 `.yaml`、`.yml` 或 `.json`
4. 规则配置中 `match.type` 和 `match.mode` 是否为支持的值

### Q: 如何扩展新的检测规则？

开发新的规则需继承 `base.py` 中的 `BaseRule` 抽象类：
1. 新建规则文件（如 `core/rules/my_rule.py`）
2. 继承 `BaseRule`，实现 `analyze()` 方法
3. 在 `scan_engine.py` 的 `_create_pipeline()` 中注册
4. 编写测试用例

### Q: 评分权重可以调整吗？

可以。修改 `config.yaml` 中的 `scoring.weights` 即可调整各维度权重，无需修改代码。

### Q: 如何处理超大项目？

对于包含上千个组件的大型项目：
- 使用 `--format json` 减少渲染开销
- 使用 `--json-stdout` 管道输出，避免文件 I/O
- 批量扫描时逐项目处理，避免内存溢出

### Q: 如何贡献代码？

1. Fork 项目
2. 创建特性分支
3. 编写代码和测试
4. 确保 `python -m pytest opensca_scanner/tests/` 全部通过
5. 提交 Pull Request

### Q: 外部引擎无法使用？

检查以下几点：
1. 确认引擎可执行文件路径正确且具有执行权限
2. 对于 DepReach：确认 Python 环境满足其依赖（`pip install -r requirements.txt`）
3. 对于 Jelly：确认已编译（`npm install && npm run build`）且同时指定了 `--jelly-vulns`
4. 对于 OSV-Scanner：返回码 1 是发现漏洞的正常行为，不表示引擎故障
5. 检查日志输出中的 `WARNING` 级别的引擎相关消息

### Q: 不同引擎的扫描结果会重复吗？

不会。引擎按固定顺序执行且结果汇总时按以下逻辑处理：
- Trivy/OSV-Scanner/DepReach：通过 **CVE ID** 去重
- Semgrep：按 **check_id** 区分，无 CVE 归 code_quality 类别
- DepReach/OSV-Scanner/Jelly：各自的调用分析/可达性信息存入 `extra_data`，不冲突
- 所有引擎的 Finding 最终汇入 `all_findings`，参与综合评分
