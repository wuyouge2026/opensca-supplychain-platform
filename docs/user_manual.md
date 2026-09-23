# OpenSCA 供应链安全评估引擎 — 用户手册

> 版本：4.0 | 最后更新：2026-06-14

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
- [12. AI 误报识别](#12-ai-误报识别)
- [13. 固件分析](#13-固件分析)
- [14. 漏洞影响范围追溯](#14-漏洞影响范围追溯)
- [15. Webhook 自动扫描](#15-webhook-自动扫描)
- [16. 私有仓库扫描](#16-私有仓库扫描)
- [17. 加密算法合规检测](#17-加密算法合规检测)
- [18. AI 自动修复建议](#18-ai-自动修复建议)
- [19. 多源情报采集](#19-多源情报采集)
- [20. 分布式任务队列](#20-分布式任务队列)
- [21. CI/CD 与监控](#21-cicd-与监控)
- [22. 质量保障体系](#22-质量保障体系)
- [23. 常见问题](#23-常见问题)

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
| **AI 误报识别** | 规则启发式 + LogisticRegression 混合模型自动识别误报 |
| **固件分析** | 魔数检测 + binwalk 解包 + ELF 字符串指纹匹配 |
| **漏洞影响追溯** | 跨项目组件→漏洞索引构建，追踪漏洞影响范围 |
| **Webhook 自动扫描** | GitLab/GitHub Push/MR/PR 事件解析 + HMAC 签名验证 |
| **私有仓库扫描** | Nexus REST API + Artifactory AQL 查询 |
| **加密算法合规检测** | 11 条规则覆盖 MD5/DES/SHA1/RC4/ECB/弱 RSA 等 |
| **AI 自动修复建议** | DeepSeek/OpenAI/Qwen 兼容 LLM 接口 + 规则模板回退 |
| **多源情报采集** | NVD API 2.0 + GitHub Advisory + OSV |
| **分布式任务队列** | Celery + Redis broker + Beat 定时调度 |
| **CI/CD 与监控** | GitHub Actions 完整流水线 + Prometheus + Grafana |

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
| `--jelly-path` | 字符串 | `""` | Jelly CLI 路径（镜像内已内置 jelly 0.13.0，在 PATH 上：`/opt/jelly/bin/jelly`，留空即用 `jelly`） |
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
opensca-scanne   --jelly-path /opt/jelly/bin/jelly \
   --jelly-vulns ./vulnerability-patterns.jsonbin/semgrep \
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
- 需要安装额外依赖：先进入 `opensca_scanner/` 目录，再执行 `pip install -e ".[fine-tune]"`
- 需要准备标注数据集（CSV/JSON/JSONL 格式，含组件名和恶意/正常标签）
- 支持字段别名：`name`/`package_name`、`description`/`summary`、`ecosystem`/`language`、`label`/`is_malicious`

**微调示例**（在项目根目录运行）：
```bash
# 1. 准备数据集并分层拆分
opensca-finetune prepare \
  --input ./data/malicious_packages.csv \
  --output ./data/processed \
  --split

# 2. 基于 chinese-roberta-wwm-ext 微调二分类模型
opensca-finetune train \
  --base-model ./models/chinese-roberta-wwm-ext \
  --train-data ./data/processed/train.json \
  --validation-data ./data/processed/val.json \
  --output-dir ./models/fine-tuned \
  --num-epochs 5 \
  --batch-size 16

# 3. 评估并扫描候选阈值
opensca-finetune evaluate \
  --model-path ./models/fine-tuned \
  --test-data ./data/processed/test.json \
  --threshold 0.8 \
  --output ./models/fine-tuned/eval.json

# 4. 可选：导出 ONNX 以加速 CPU 推理
python -m opensca_scanner.scripts.fine_tune.export_onnx \
  --model-path ./models/fine-tuned

# 5. 上线启用
opensca-scanner scan ./project --ai --ai-model-path ./models/fine-tuned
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

## 12. AI 误报识别

### 概述

基于**规则启发式 + LogisticRegression 机器学习**的混合模型，自动识别扫描结果中的误报，减少安全人员的人工复核工作量。

### 架构

```
Finding → 规则启发式评分 → LogisticRegression 模型 → 误报概率 → 标记
```

### 使用方式

通过 REST API 调用：

```bash
# 分析单个发现是否为误报
curl -X POST http://localhost:8000/api/ai/false-positive \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"finding_id": "finding-001"}'

# 批量分析项目下所有发现
curl -X POST http://localhost:8000/api/ai/false-positive/batch \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"project_id": "project_a"}'
```

### 规则启发式特征

| 特征 | 说明 |
|------|------|
| 低严重级别 | info/low 级别发现更可能是误报 |
| 无 CVE 关联 | 无 CVE ID 的漏洞发现误报概率更高 |
| 组件版本范围宽 | 版本范围覆盖多个大版本的匹配可能不精确 |
| 修复版本已发布 | 已有修复版本的漏洞更容易确认有效 |
| 来源可信度 | 来源风险检测的发现误报率较高 |

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/ai/false-positive` | POST | 分析单个发现的误报概率 |
| `/api/ai/false-positive/batch` | POST | 批量分析项目下所有发现 |

---

## 13. 固件分析

### 概述

固件分析引擎支持对二进制固件文件进行安全检测，通过魔数识别、binwalk 解包和 ELF 字符串指纹匹配，发现固件中的已知漏洞组件。

### 支持的固件格式

| 格式 | 魔数 | 说明 |
|------|------|------|
| uImage | `27051956` | U-Boot 镜像 |
| FIT | `d00dfeed` | Flattened Image Tree |
| TRX | `30524448` | Broadcom TRX |
| EFI | `4e565a` | EFI 应用 |

### 使用方式

```bash
# 上传固件进行分析
curl -X POST http://localhost:8000/api/firmware/upload \
  -H "Authorization: Bearer <token>" \
  -F "file=@firmware.bin" \
  -F "project_id=project_a" \
  -F "tenant_id=tenant_a"
```

### 分析流程

```
固件文件 → 魔数检测 → binwalk 解包 → ELF 字符串提取 → 组件指纹匹配 → 漏洞关联
```

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/firmware/upload` | POST | 上传固件文件并启动分析 |
| `/api/firmware/{task_id}` | GET | 查询固件分析状态和结果 |

---

## 14. 漏洞影响范围追溯

### 概述

漏洞影响范围追溯功能可以跨项目追踪一个漏洞影响的组件和项目，构建组件→漏洞索引，帮助安全团队快速评估漏洞影响面。

### 使用方式

```bash
# 查询漏洞影响范围
curl "http://localhost:8000/api/impact/vulnerability/CVE-2021-44228" \
  -H "Authorization: Bearer <token>"

# 查询组件关联的漏洞
curl "http://localhost:8000/api/impact/component/log4j-core" \
  -H "Authorization: Bearer <token>"

# 查询项目影响摘要
curl "http://localhost:8000/api/impact/project/project_a" \
  -H "Authorization: Bearer <token>"
```

### 追溯维度

| 维度 | 说明 |
|------|------|
| 漏洞→组件 | 某个 CVE 影响哪些组件 |
| 组件→漏洞 | 某个组件存在哪些已知漏洞 |
| 漏洞→项目 | 某个 CVE 跨项目的影响范围 |
| 项目→风险 | 项目受影响的漏洞汇总 |

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/impact/vulnerability/{vuln_id}` | GET | 查询漏洞影响范围 |
| `/api/impact/component/{component_name}` | GET | 查询组件关联漏洞 |
| `/api/impact/project/{project_id}` | GET | 查询项目影响摘要 |

---

## 15. Webhook 自动扫描

### 概述

支持 GitLab 和 GitHub 的 Webhook 事件自动触发扫描。当代码仓库有新的 Push 或 Merge Request/Pull Request 时，自动发起供应链安全扫描。

### 支持的事件

| 平台 | 事件 | 说明 |
|------|------|------|
| GitLab | Push | 代码推送到分支 |
| GitLab | Merge Request | 合并请求创建/更新 |
| GitHub | Push | 代码推送到分支 |
| GitHub | Pull Request | PR 创建/更新 |

### 安全验证

所有 Webhook 请求通过 **HMAC 签名验证**确保来源可信：

- GitLab：`X-Gitlab-Token` Header 验证
- GitHub：`X-Hub-Signature-256` HMAC-SHA256 验证

### 配置方式

```bash
# 注册 Webhook
curl -X POST http://localhost:8000/api/webhooks/register \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "platform": "gitlab",
    "url": "https://gitlab.example.com",
    "secret": "your-webhook-secret",
    "project_id": "project_a",
    "events": ["push", "merge_request"]
  }'
```

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/webhooks/register` | POST | 注册 Webhook |
| `/api/webhooks/{hook_id}` | DELETE | 删除 Webhook |
| `/api/webhooks/gitlab` | POST | GitLab 事件接收端点 |
| `/api/webhooks/github` | POST | GitHub 事件接收端点 |

---

## 16. 私有仓库扫描

### 概述

支持对企业内部私有组件仓库的扫描，当前支持 Nexus Repository Manager 和 JFrog Artifactory 两种主流私有仓库平台。

### 支持的仓库平台

| 平台 | 查询方式 | 说明 |
|------|----------|------|
| Nexus Repository Manager | REST API | 支持 npm/maven/pypi/nuget 等格式 |
| JFrog Artifactory | AQL 查询 | 支持所有 Artifactory 支持的包格式 |

### 使用方式

```bash
# 扫描 Nexus 仓库
curl -X POST http://localhost:8000/api/registry/scan \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "platform": "nexus",
    "url": "https://nexus.example.com",
    "repository": "npm-releases",
    "username": "scanner",
    "password": "secret",
    "format": "npm"
  }'

# 扫描 Artifactory 仓库
curl -X POST http://localhost:8000/api/registry/scan \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "platform": "artifactory",
    "url": "https://artifactory.example.com",
    "repository": "npm-local",
    "username": "scanner",
    "password": "secret",
    "format": "npm"
  }'
```

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/registry/scan` | POST | 启动私有仓库扫描 |
| `/api/registry/{task_id}` | GET | 查询扫描状态和结果 |

---

## 17. 加密算法合规检测

### 概述

检测代码中使用的弱加密算法和不合规加密模式，覆盖 11 条检测规则，帮助满足等保 2.0 和国密合规要求。

### 检测规则

| 规则 ID | 检测内容 | 严重级别 | 说明 |
|---------|----------|----------|------|
| CRYPTO-001 | MD5 使用 | high | MD5 已被证明存在碰撞攻击 |
| CRYPTO-002 | SHA1 使用 | high | SHA1 已被证明存在碰撞攻击 |
| CRYPTO-003 | DES 使用 | critical | DES 密钥长度仅 56 位 |
| CRYPTO-004 | 3DES 使用 | high | 3DES 密钥长度不足 |
| CRYPTO-005 | RC4 使用 | critical | RC4 存在严重偏差漏洞 |
| CRYPTO-006 | ECB 模式 | high | ECB 模式无法隐藏数据模式 |
| CRYPTO-007 | 弱 RSA 密钥 | high | RSA 密钥长度 < 2048 位 |
| CRYPTO-008 | 硬编码密钥 | critical | 密钥不应硬编码在源代码中 |
| CRYPTO-009 | 不安全随机数 | medium | 使用 random 而非 secrets |
| CRYPTO-010 | 不安全 PRNG | medium | 弱伪随机数生成器 |
| CRYPTO-011 | AES-128 使用 | low | 建议使用 AES-256 |

### 使用方式

```bash
# 通过 REST API 检测
curl -X POST http://localhost:8000/api/crypto/scan \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"project_path": "/path/to/project", "project_id": "project_a"}'
```

### Semgrep 规则

项目内置 Semgrep 规则文件 `rules/sast/crypto_compliance.yaml`，可直接配合 Semgrep 使用：

```bash
opensca-scanner scan ./my-project \
  --semgrep-path /usr/bin/semgrep \
  --semgrep-config rules/sast/crypto_compliance.yaml
```

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/crypto/scan` | POST | 启动加密合规扫描 |
| `/api/crypto/result/{task_id}` | GET | 查询扫描结果 |

---

## 18. AI 自动修复建议

### 概述

基于大语言模型（LLM）为漏洞和风险发现自动生成修复建议。支持 DeepSeek、OpenAI 和 Qwen 等多种模型，当 LLM 不可用时自动回退到规则模板。

### 支持的 LLM 提供商

| 提供商 | 模型 | 说明 |
|--------|------|------|
| DeepSeek | deepseek-chat | 性价比最高，推荐使用 |
| OpenAI | gpt-4o-mini / gpt-4o | 质量最高，成本较高 |
| Qwen | qwen-plus | 国内访问友好 |

### 使用方式

```bash
# 为单个发现生成修复建议
curl -X POST http://localhost:8000/api/fix/suggest \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "finding_id": "finding-001",
    "llm_provider": "deepseek",
    "llm_api_key": "sk-xxxx"
  }'

# 为项目下所有发现批量生成
curl -X POST http://localhost:8000/api/fix/suggest/batch \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "project_a",
    "llm_provider": "deepseek",
    "llm_api_key": "sk-xxxx"
  }'
```

### 回退机制

当 LLM API 不可用时，系统自动回退到规则模板生成修复建议：

| 规则类型 | 模板内容 |
|----------|----------|
| 漏洞发现 | "升级 {component} 至 {fixed_version} 或以上版本" |
| 恶意包 | "立即移除 {component}，替换为可信替代组件" |
| 许可证风险 | "替换为兼容许可证组件或获取商业授权" |
| 来源风险 | "从可信源重新获取该组件" |
| 版本策略 | "固定依赖版本，移除范围声明符" |

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/fix/suggest` | POST | 为单个发现生成修复建议 |
| `/api/fix/suggest/batch` | POST | 批量生成修复建议 |

---

## 19. 多源情报采集

### 概述

支持从多个漏洞情报源自动采集和更新漏洞数据，当前支持 NVD、GitHub Advisory Database 和 OSV 三个数据源。

### 数据源

| 数据源 | 接口 | 覆盖范围 | 更新频率 |
|--------|------|----------|----------|
| NVD API 2.0 | REST API | 全球 CVE 漏洞库 | 实时 |
| GitHub Advisory | GraphQL API | 开源生态漏洞公告 | 实时 |
| OSV | REST API | 开源漏洞数据库 | 实时 |

### 使用方式

```bash
# 采集漏洞情报
curl -X POST http://localhost:8000/api/intel/collect \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "sources": ["nvd", "github", "osv"],
    "cve_ids": ["CVE-2021-44228", "CVE-2023-44487"]
  }'

# 查询已采集的情报
curl "http://localhost:8000/api/intel/query/CVE-2021-44228" \
  -H "Authorization: Bearer <token>"
```

### API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/intel/collect` | POST | 触发情报采集 |
| `/api/intel/query/{cve_id}` | GET | 查询已采集的漏洞情报 |
| `/api/intel/status` | GET | 查询情报源同步状态 |

---

## 20. 分布式任务队列

### 概述

基于 **Celery + Redis** 的分布式任务队列，支持扫描任务的异步执行、定时调度和水平扩展。

### 架构

```
FastAPI → Celery Client → Redis Broker → Celery Worker → ScanEngine
                                    ↗
                        Celery Beat → 定时任务调度
```

### Docker Compose 启动

```bash
# 启动完整服务栈（API + Worker + Beat + Redis + MinIO）
docker compose up -d
```

服务组件：

| 服务 | 端口 | 说明 |
|------|------|------|
| API | 8000 | FastAPI 服务 |
| Web | 80 | Nginx 前端 |
| PostgreSQL | 5432 | 生产数据库 |
| Redis | 6379 | Celery Broker + 缓存 |
| Worker | — | Celery 扫描执行器 |
| Beat | — | Celery 定时调度器 |
| MinIO | 9000 | 对象存储（固件/报告） |

### 环境变量

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `CELERY_BROKER_URL` | `redis://localhost:6379/0` | Redis Broker 地址 |
| `CELERY_RESULT_BACKEND` | `redis://localhost:6379/1` | Celery 结果后端 |
| `MINIO_ENDPOINT` | `localhost:9000` | MinIO 端点 |
| `MINIO_ACCESS_KEY` | `minioadmin` | MinIO 访问密钥 |
| `MINIO_SECRET_KEY` | `minioadmin` | MinIO 密钥 |

### 手动启动 Worker

```bash
# 启动 Celery Worker
celery -A opensca_scanner.service.celery_app worker --loglevel=info

# 启动 Celery Beat（定时调度）
celery -A opensca_scanner.service.celery_app beat --loglevel=info
```

---

## 21. CI/CD 与监控

### 概述

完整的 CI/CD 流水线和监控体系，确保代码质量和运行时可观测性。

### GitHub Actions CI 流水线

`.github/workflows/ci.yml` 配置了完整的 CI 流水线：

| 阶段 | 工具 | 说明 |
|------|------|------|
| Lint | Ruff | Python 代码检查（零错误标准） |
| Type Check | MyPy | 静态类型检查 |
| Backend Test | pytest | 708+ 后端测试 |
| Frontend Test | Vitest | 22 前端测试 |
| E2E Test | Playwright | 端到端测试 |
| Frontend Build | Vite | 生产构建 |

Python 版本矩阵：3.10 / 3.11 / 3.12 / 3.13

### Prometheus 监控

`deploy/monitoring/prometheus.yml` 配置了以下监控目标：

| 目标 | 端口 | 采集间隔 |
|------|------|----------|
| FastAPI 应用 | 8000 | 15s |
| PostgreSQL | 5432 | 30s |
| Redis | 6379 | 15s |
| Node Exporter | 9100 | 15s |

### Grafana 面板

`deploy/monitoring/grafana-dashboards/opensca-overview.json` 包含：

- 扫描任务统计（成功率/耗时/队列长度）
- 漏洞发现分布（严重级别/类型/趋势）
- 系统资源监控（CPU/内存/磁盘）
- API 请求延迟与错误率

### ELK 日志

`deploy/monitoring/logstash.conf` 配置了 Logstash 日志采集：

- 收集 FastAPI 应用日志
- 结构化解析并索引到 Elasticsearch
- 支持按级别、模块、时间范围查询

### 负载测试

`scripts/load-test.sh` 提供负载测试脚本：

```bash
# 执行负载测试
bash scripts/load-test.sh http://localhost:8000 10 60
# 参数：目标地址 并发数 持续时间（秒）
```

---

## 22. 质量保障体系

### 概述

完整的质量保障体系，覆盖代码静态分析、单元测试、集成测试和端到端测试。

### 测试覆盖

| 测试类型 | 工具 | 用例数 | 覆盖范围 |
|----------|------|--------|----------|
| 后端单元测试 | pytest | 708+ | 核心、规则、引擎、服务、API |
| 前端单元测试 | Vitest | 22 | 工具函数、登录页 |
| 端到端测试 | Playwright | — | 完整用户流程 |
| 集成测试 | pytest | 9 | 多模块联动 |

### 代码质量门禁

| 检查项 | 工具 | 标准 |
|--------|------|------|
| 代码风格 | Ruff | 零错误 |
| 类型检查 | MyPy | 核心模块通过 |
| 测试通过率 | pytest | 100% |
| 前端构建 | Vite | 零错误 |

### 集成测试覆盖

`tests/test_integration.py` 包含 9 个集成测试：

| 测试 | 说明 |
|------|------|
| 完整扫描流程 | CLI → 解析 → 管线 → 评分 → 报告 |
| REST API 扫描 | API 提交 → 查询 → 结果获取 |
| 外部引擎集成 | Trivy/Semgrep 结果合并 |
| SBOM 生成 | CycloneDX 完整输出 |
| 多项目批量 | 批量扫描 + 汇总报告 |
| 证据包导出 | ZIP 文件完整性 |
| 风险状态流转 | 确认 → 整改 → 复测 → 关闭 |
| 合规检查 | 等保控制项检查 |
| AI 模块联动 | LLM 版本抽取回退 |

---

## 23. 常见问题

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
