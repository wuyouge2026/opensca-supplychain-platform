# OpenSCA 供应链安全评估引擎

> 基于 OpenSCA CLI 的增强型供应链安全评估工具，提供多维度风险检测、AI 智能分析、综合评分与报告生成能力。

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

---

## 项目概述

**opensca-scanner** 是一个基于 [OpenSCA](https://github.com/XmirrorSecurity/OpenSCA-cli) 开源项目的供应链安全评估引擎，在依赖解析与漏洞匹配的基础能力上扩展了：

- **多维度风险检测** — 国内漏洞库（CNNVD/CNVD）、恶意包检测、来源风险、版本策略、许可证合规
- **自定义规则引擎** — 通过 YAML/JSON 文件定义自己的检测规则，无需编写代码
- **AI 智能分析** — 基于 Chinese RoBERTa 模型的恶意包检测
- **综合评分模型** — 六维加权评分（0-100），可解释、可追溯
- **多格式报告** — HTML 报告（ECharts 可视化）+ JSON 报告 + PDF 报告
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

## 报告格式

| 格式 | 说明 |
|------|------|
| **HTML** | 8 页单页应用，含雷达图、评分仪表、风险列表、SBOM 清单、许可证分析 |
| **JSON** | 结构化数据，适用于程序化消费和管道集成 |
| **PDF** | HTML→PDF 渲染，适合正式交付 |

HTML 报告包含的页面：
1. 📄 **封面** — 项目信息概览
2. 📊 **综合评分** — 雷达图 + 评分仪表 + 统计
3. ⚠️ **风险列表** — 按严重程度排序的所有发现
4. 🔍 **组件详情** — 每个组件的详细风险信息
5. 📋 **SBOM 清单** — 全量组件清单（含 CycloneDX PURL）
6. 📜 **许可证分析** — 合规/违规/未知分类
7. 📑 **附录** — 分析方法说明

## 开发

```bash
# 安装开发依赖
pip install -e ".[dev]"

# 运行测试
cd opensca_scanner && python -m pytest tests/ -q

# 运行全部测试（含引擎模块）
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
│   │   ├── cn_vuln.py  # 国内漏洞库
│   │   ├── malicious.py# 恶意包检测
│   │   ├── ai_malicious.py # AI 恶意包检测
│   │   ├── custom_rule.py  # 自定义规则
│   │   └── ...
│   ├── engines/        # 外部引擎封装
│   │   ├── trivy_engine.py    # Trivy 扫描引擎
│   │   ├── semgrep_engine.py  # Semgrep 扫描引擎
│   │   ├── depreach_engine.py # DepReach 扫描引擎
│   │   ├── osvscanner_engine.py # OSV-Scanner 扫描引擎
│   │   └── jelly_engine.py    # Jelly 扫描引擎
│   ├── aggregator/     # 结果聚合
│   │   └── result_merger.py   # 多引擎结果去重合并
│   ├── nlp/            # NLP 分析模块
│   │   ├── detector.py # 恶意包检测器
│   │   └── version_extractor.py # 版本范围提取
│   ├── scoring/        # 评分模型
│   └── report/         # 报告渲染
├── service/            # FastAPI 服务
│   ├── fastapi_app.py  # API 应用
│   ├── schemas.py      # API Schema
│   └── batch_scanner.py# 批量扫描
├── rules/              # 规则数据文件
├── templates/          # HTML 报告模板
└── tests/              # 测试用例
    ├── test_trivy_engine.py
    ├── test_semgrep_engine.py
    ├── test_depreach_engine.py
    ├── test_osvscanner_engine.py
    └── test_jelly_engine.py
```

## 许可证

Apache-2.0 License
