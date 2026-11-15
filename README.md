# OpenSCA 供应链安全评估引擎

> 基于 OpenSCA CLI 的增强型供应链安全评估工具，提供多维度风险检测、AI 智能分析、综合评分与报告生成能力。

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

---

## 项目概述

**opensca-scanner** 是一个基于 [OpenSCA](https://github.com/XmirrorSecurity/OpenSCA-cli) 开源项目的供应链安全评估引擎，在依赖解析与漏洞匹配的基础能力上扩展了：

- **多维度风险检测** — 国内漏洞库（CNNVD/CNVD）SQLite 索引、恶意包检测、来源风险、版本策略、许可证合规
- **自定义规则引擎** — 通过 YAML/JSON 文件定义自己的检测规则，无需编写代码
- **AI 智能分析** — 基于 Chinese RoBERTa 模型的恶意包检测（含 ONNX 加速推理）
- **综合评分模型** — 七维维度分（雷达图并列观测，不可相加）+ 组件口径综合分（系数见 `scoring/weights.yaml`）+ 可达性因子降权，可解释、可追溯
- **多格式报告** — 评估模板（8 页）/通用模板 + HTML/JSON/PDF/CycloneDX SBOM
- **等保合规映射** — 自动匹配等保 2.0 六大控制项，生成合规对照表
- **LLM 辅助分析** — DeepSeek/OpenAI 驱动的版本抽取与执行摘要
- **REST API 服务** — 通过 FastAPI 提供远程调用接口
- **批量扫描** — 支持多项目并发扫描与合并报告
- **外部引擎集成** — 可插拔架构，支持集成 Trivy、Semgrep、DepReach、OSV-Scanner、Jelly 等第三方安全工具

## 快速开始

### 安装

```bash
# 克隆项目
git clone https://github.com/your-repo/opensca-scanner.git
cd opensca-scanner

# 安装依赖
pip install -e .

# 安装可选依赖
pip install -e ".[dev]"      # 开发依赖
pip install -e ".[pdf]"      # PDF 报告支持
pip install fastapi uvicorn  # API 服务支持
pip install torch transformers  # AI 分析支持
```

### 基本使用

```bash
# 扫描项目并生成 HTML+JSON 报告
opensca-scanner scan ./project -o ./output

# JSON 管道输出（配合 jq 使用）
opensca-scanner scan ./project --format json --json-stdout | jq '.summary'

# 扫描并生成 PDF+HTML 报告
opensca-scanner scan ./project --format html,json,pdf

# 仅输出 JSON 报告
opensca-scanner scan ./project --format json
```

## 核心功能

### 风险检测规则

| 规则 | 优先级 | 说明 | CLI 控制 |
|------|--------|------|----------|
| CN 漏洞库 | 10 | CNNVD/CNVD 国内漏洞匹配 | `--cn-vuln/--no-cn-vuln` |
| 恶意包检测 | 20 | 黑名单模糊匹配 | `--malicious/--no-malicious` |
| AI 恶意包检测 | 25 | NLP 模型智能分析（需微调） | `--ai/--no-ai` |
| 来源风险 | 30 | 组件来源可信度检查 | `--source-risk/--no-source-risk` |
| 版本策略 | 40 | 版本固定性/预发布检查 | `--version-policy/--no-version-policy` |
| 许可证合规 | 50 | SPDX 许可证分类与合规分析 | `--license-check/--no-license-check` |

### 自定义规则

在 `rules/custom/` 或任意目录放置 YAML/JSON 规则文件：

```yaml
rules:
  - rule_id: "CUSTOM-001"
    rule_name: "禁止使用 lodash"
    severity: "medium"
    priority: 35
    match:
      type: "component_name"
      pattern: "lodash"
      mode: "exact"
```

```bash
opensca-scanner scan ./project --custom-rules ./my-rules/
```

### AI 恶意包检测

```bash
opensca-scanner scan ./project --ai --ai-model-path "./models/chinese-roberta-wwm-ext"
```

> **注意**：AI 模型需先微调后方可生效。未微调时自动跳过，不产生误报。

### REST API 服务

```bash
# 启动服务
opensca-scanner serve --host 0.0.0.0 --port 8000

# 提交扫描
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"project_path": "./myproject"}'

# 查询结果
curl http://localhost:8000/scan/{scan_id}
```

API 文档：启动服务后访问 `http://localhost:8000/docs`

### 批量扫描

```bash
# 准备项目列表文件
echo "./project/a" > projects.txt
echo "./project/b" >> projects.txt

# 批量扫描
opensca-scanner scan-multi projects.txt -o ./batch_output
```

### 外部扫描引擎

支持集成 5 种第三方安全扫描工具，传路径启用，留空跳过：

| 引擎 | 类型 | 能力 | CLI 参数 |
|------|------|------|----------|
| **Trivy** | 依赖漏洞扫描 | SBOM/CVE/OS 漏洞检测 | `--trivy-path` |
| **Semgrep** | SAST 代码分析 | 代码安全/质量规则匹配 | `--semgrep-path` `--semgrep-config` |
| **DepReach** | SCA + 可达性 | 依赖漏洞+代码可达性分析 | `--depreach-path` |
| **OSV-Scanner** | OSV 数据库扫描 | 多语言依赖漏洞 + 调用分析 | `--osvscanner-path` |
| **Jelly** | JS/TS 调用图分析 | 漏洞模式匹配 + 调用图构建 | `--jelly-path` `--jelly-vulns` |

```bash
# 单引擎扫描
opensca-scanner scan ./my-project --trivy-path /usr/bin/trivy

# 多引擎并行（全部启用）
opensca-scanner scan ./my-project \
  --trivy-path /usr/bin/trivy \
  --semgrep-path /usr/bin/semgrep \
  --depreach-path "/path/to/DepReach/DepReach" \
  --osvscanner-path /usr/bin/osv-scanner \
  --jelly-path /usr/bin/jelly \
  --jelly-vulns ./vulnerability-patterns.json
```

扫描执行顺序：Trivy → Semgrep → DepReach → OSV-Scanner → Jelly → 评分计算

### 评估服务专用功能

```bash
# 评估模板 + 国内漏洞库 + SBOM
opensca-scanner scan ./my-project \
  --report-template evaluation \
  --cn-vuln-db ./vulndb.sqlite \
  --format html,cyclonedx

# 等保合规 + 脱敏 + 审计日志
opensca-scanner scan ./my-project \
  --report-template evaluation \
  --anonymize-paths \
  --audit-log ./audit/scan.log

# LLM 辅助版本抽取 + 执行摘要
opensca-scanner scan ./my-project \
  --enable-llm --llm-api-key "sk-xxx" \
  --report-template evaluation
```

### AI 模型微调

```bash
# 准备数据集 → 微调 → ONNX 导出
python scripts/fine_tune/prepare_dataset.py --output ./data/dataset.json
python scripts/fine_tune/train.py \
  --dataset-path ./data/dataset.json \
  --output-dir ./models/fine-tuned
python scripts/fine_tune/export_onnx.py --model-path ./models/fine-tuned

# 启用 AI 检测（自动 ONNX 加速）
opensca-scanner scan ./my-project --ai --ai-model-path ./models/fine-tuned
```

## 报告格式

| 格式 | 说明 |
|------|------|
| **HTML** | 通用模板（8 页）或评估模板（8 页含可达性/等保/SBOM），ECharts 可视化 |
| **JSON** | 结构化数据，适用于程序化消费和管道集成 |
| **PDF** | HTML→PDF 渲染，适合正式交付 |
| **CycloneDX** | SBOM 输出，含 GB/T 43698 国标扩展字段 |

HTML 通用报告包含的页面：
1. 📄 **封面** — 项目信息概览
2. 📊 **综合评分** — 雷达图 + 评分仪表 + 统计
3. ⚠️ **风险列表** — 按严重程度排序的所有发现
4. 🔍 **组件详情** — 每个组件的详细风险信息
5. 📋 **SBOM 清单** — 全量组件清单（含 CycloneDX PURL）
6. 📜 **许可证分析** — 合规/违规/未知分类
7. 📑 **附录** — 分析方法说明

评估模板额外包含：
8. 🔬 **可达性分析** — 高亮可达/不可达漏洞
9. 📜 **等保合规对照表** — 6 项控制项自动匹配
10. 🤖 **执行摘要** — LLM/模板生成 TOP 风险 + 修复建议

## 开发

```bash
# 安装开发依赖
pip install -e ".[dev]"

# 运行全部测试
python -m pytest opensca_scanner/tests/ -q

# 运行测试 + 详细信息
python -m pytest opensca_scanner/tests/ --tb=short -q

# 仅运行某个引擎的测试
python -m pytest opensca_scanner/tests/test_trivy_engine.py -v
python -m pytest opensca_scanner/tests/test_semgrep_engine.py -v
python -m pytest opensca_scanner/tests/test_depreach_engine.py -v
python -m pytest opensca_scanner/tests/test_osvscanner_engine.py -v
python -m pytest opensca_scanner/tests/test_jelly_engine.py -v

# 代码格式化
black opensca_scanner/

# 类型检查
mypy opensca_scanner/
```

## 项目结构

```
opensca_scanner/
├── cli/                # CLI 入口与扫描引擎
│   ├── entry.py        # Typer 命令行接口
│   ├── scan_engine.py  # 扫描流程编排（含 5 种外部引擎调度）
│   ├── parser.py       # OpenSCA 结果解析
│   └── opensca_wrapper.py  # OpenSCA CLI 封装
├── core/
│   ├── models.py       # Pydantic 数据模型
│   ├── pipeline.py     # 规则编排器
│   ├── rules/          # 风险检测规则
│   │   ├── base.py     # 规则基类
│   │   ├── cn_vuln.py  # 国内漏洞库（支持 SQLite）
│   │   ├── malicious.py# 恶意包检测
│   │   ├── ai_malicious.py # AI 恶意包检测
│   │   ├── custom_rule.py  # 自定义规则
│   │   └── ...
│   ├── engines/        # 外部引擎封装
│   │   ├── trivy_engine.py    # Trivy（fs + image 模式）
│   │   ├── semgrep_engine.py  # Semgrep
│   │   ├── depreach_engine.py # DepReach
│   │   ├── osvscanner_engine.py # OSV-Scanner
│   │   └── jelly_engine.py    # Jelly
│   ├── aggregator/     # 结果聚合
│   │   └── result_merger.py   # 多引擎结果去重合并
│   ├── nlp/            # NLP 分析模块
│   │   ├── detector.py # 恶意包检测器（PyTorch + ONNX）
│   │   ├── version_extractor.py # 版本范围提取（semver + 缓存）
│   │   ├── summarizer.py    # 风险摘要生成 + 执行摘要
│   │   └── llm_extractor.py # LLM 辅助版本抽取
│   ├── scoring/        # 评分模型（含可达性因子）
│   ├── report/         # 报告渲染
│   │   └── sbom/       # CycloneDX 国标 SBOM 生成
│   ├── vulndb/         # 国内漏洞库 SQLite 索引
│   └── compliance/     # 等保 2.0 合规映射
├── service/            # FastAPI 服务
├── rules/              # 规则数据文件
├── templates/          # HTML 报告模板
│   └── evaluation/     # 评估服务专用模板（8 页）
├── scripts/
│   └── fine_tune/      # AI 模型微调管线
└── tests/              # 测试用例
```

## 许可证

Apache-2.0 License
