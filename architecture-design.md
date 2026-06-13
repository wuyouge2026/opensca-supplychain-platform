# OpenSCA 供应链安全评估引擎 — 系统架构设计与任务分解

> **文档版本**: v1.0  
> **编写人**: 高见远（Bob，架构师）  
> **编写日期**: 2025-07-18  
> **对应PRD**: 产品经理许清楚（Alice）产出 — OSS-SCA-2025-001  

---

## 1. 实现方案与框架选型

### 1.1 核心技术挑战分析

| 挑战 | 说明 | 应对策略 |
|------|------|----------|
| OpenSCA CLI 集成 | 需调用 Go 二进制并解析 JSON 输出 | 使用 `subprocess.run()` 调用 CLI，配置 STDERR/STDOUT 分离 |
| 多规则引擎编排 | 恶意包、来源风险、版本策略等规则需统一框架 | 策略模式（Strategy Pattern）：统一 `BaseRule` 接口 + 注册机制 |
| 版本范围匹配 | OpenSCA 版本范围语法（`[a,b)||(c,d)`）在 Python 中无原生支持 | 自研 `VersionRange` 解析器，支持区间/集合/并集 |
| 国内漏洞库兼容 | CNNVD/CNVD 数据格式与 OpenSCA 原生格式不同 | 转换适配层，统一为内部 `Vulnerability` 模型 |
| 综合评分模型 | 多维度加权需可解释、可调参 | 加权线性模型 + 每个维度子分输出，方便调试与定制 |
| HTML 报告渲染 | TailwindCSS + ECharts 需离线可用 | Tailwind 使用 CDN/PurgeCSS 静态构建；ECharts 使用 CDN |
| PDF 导出 | Puppeteer 需 Node.js 环境 | 可选 Docker 集成或独立 Node 服务；设计时解耦渲染器接口 |

### 1.2 技术选型决策

| 组件 | 选型 | 版本 | 选型理由 |
|------|------|------|----------|
| **运行环境** | Python | 3.10+ | PRD 指定，生态成熟，适合数据处理与文本处理 |
| **包管理** | pip + venv | — | 轻量无需额外工具链 |
| **OpenSCA 集成** | subprocess 调用 | v3.0.11 | CLI 二进制已提供，直接调用最可靠 |
| **版本解析** | 自研 `VersionRange` | — | OpenSCA 版本语法独特，无现成库支持 |
| **数据校验** | Pydantic | v2.x | 类型安全、JSON Schema 自动生成、序列化优异 |
| **规则引擎** | 自研策略模式 | — | 规则数量有限（<50条），策略模式够用，无需引入规则引擎框架 |
| **报告渲染** | Jinja2 + ECharts | Jinja2≥3.0 | 模板引擎成熟，与 TailwindCSS 配合良好 |
| **PDF 渲染** | Puppeteer (Node.js) | 最新 LTS | PRD 指定，HTML→PDF 保真度高 |
| **HTTP 服务** | FastAPI（可选） | ≥0.110 | P2，但预留接口设计 |
| **单元测试** | pytest | ≥8.0 | Python 生态标准 |
| **配置管理** | Pydantic Settings | v2.x | 类型安全的配置加载，支持 YAML/JSON/ENV |

### 1.3 关键设计决策

**决策1：同步流水线架构而非事件驱动**
- 理由：扫描评估是离线一次性任务，无实时或异步需求；同步调用大幅降低复杂度

**决策2：规则数据文件分离（JSON/YAML）而非硬编码**
- 理由：恶意包列表、许可证冲突表等需定期更新，文件独立方便维护与替换

**决策3：报告渲染器接口统一抽象**
- 理由：HTML / JSON / PDF 三种输出格式共享同一增强数据源，接口隔离使新增输出格式零成本

**决策4：评分模型初期固定权重，预留配置接口**
- 理由：MVP 阶段不需要用户自定义权重；通过 `scoring_config.yaml` 可在不改代码前提下调整权重

**决策5：Puppeteer PDF 渲染设计为可选组件**
- 理由：PDF 需要 Node.js 环境；若环境不具备，可降级为仅输出 HTML + JSON

---

## 2. 文件列表

项目根目录: `D:\Thinkpad\Desktop\新的\供应链\opensca\opensca_scanner\`

```
opensca_scanner/
│
├── pyproject.toml                  # 项目元数据与依赖声明
├── requirements.txt                # pip 依赖锁定（生成用）
├── config.yaml                     # 主配置文件（CLI路径、规则路径、评分权重等）
│
├── cli/
│   ├── __init__.py
│   ├── opensca_wrapper.py          # OpenSCA CLI 调用封装（subprocess 封装）
│   └── entry.py                    # CLI 入口点（argparse，供 pip install -e . 使用）
│
├── core/
│   ├── __init__.py
│   ├── models.py                   # Pydantic 数据模型（Vulnerability, Component, Report 等）
│   ├── parser.py                   # OpenSCA JSON 结构化解析与清洗
│   ├── version_range.py            # 版本范围解析器（OpenSCA 语法兼容）
│   ├── pipeline.py                 # 增强管线编排器（负责所有规则的顺序执行）
│   │
│   ├── rules/
│   │   ├── __init__.py
│   │   ├── base.py                 # BaseRule 抽象基类
│   │   ├── cn_vuln.py              # 国内漏洞库（CNNVD/CNVD）匹配规则
│   │   ├── malicious.py            # 恶意包检测规则
│   │   ├── source_risk.py          # 来源风险检测规则
│   │   ├── version_policy.py       # 版本策略检测规则
│   │   └── license_check.py        # 许可证识别与合规分析规则
│   │
│   ├── scoring/
│   │   ├── __init__.py
│   │   ├── calculator.py           # 综合风险评分计算器
│   │   └── weights.yaml            # 评分权重配置
│   │
│   └── report/
│       ├── __init__.py
│       ├── renderer.py             # ReportRenderer 抽象基类
│       ├── html_renderer.py        # HTML 报告渲染器（Jinja2 + TailwindCSS + ECharts）
│       ├── pdf_renderer.py         # PDF 渲染器（调用 Puppeteer）
│       └── json_renderer.py        # JSON 报告渲染器
│
├── rules/                          # 规则数据文件（纯数据，不含逻辑）
│   ├── malicious_packages.json     # 恶意包/组件黑名单
│   ├── source_risk_domains.json    # 高风险来源域名/URL 模式
│   ├── license_db.json             # 许可证数据库（SPDX ID、合规分类、全文）
│   └── cn_vuln_db.json             # 国内漏洞库数据（CNNVD/CNVD 格式转换后）
│
├── templates/                      # HTML 报告模板
│   ├── base.html                   # 基础布局模板（Header/Footer/Nav）
│   ├── cover.html                  # 封面页
│   ├── summary.html                # 综合评分页（雷达图 + 评分仪表 + 统计）
│   ├── risk_list.html              # 风险列表页
│   ├── component_detail.html       # 组件详情页
│   ├── license.html                # 许可证页
│   ├── sbom.html                   # SBOM 清单页
│   ├── appendix.html               # 附录页
│   └── assets/
│       ├── echarts.min.js          # ECharts 离线包（或 CDN 引用）
│       └── style.css               # TailwindCSS 编译产物 + 自定义样式
│
├── service/                        # 服务封装层（P2）
│   ├── __init__.py
│   ├── fastapi_app.py             # FastAPI 应用入口
│   ├── schemas.py                 # API 请求/响应 Schema
│   └── batch_scanner.py           # 多项目批量扫描器
│
├── tests/                          # 测试目录
│   ├── __init__.py
│   ├── conftest.py                 # pytest fixtures（测试数据、mock OpenSCA）
│   ├── fixtures/
│   │   ├── opensca_output.json     # OpenSCA 输出样例（用于 parser 测试）
│   │   └── sample_project/         # 模拟项目目录
│   ├── test_parser.py
│   ├── test_version_range.py
│   ├── test_rules.py
│   ├── test_scoring.py
│   ├── test_pipeline.py
│   └── test_report.py
│
├── scripts/
│   ├── build_report.sh             # 构建报告（离线渲染辅助脚本）
│   └── init_rules.sh              # 初始化规则数据（从原始数据转换）
│
└── docs/
    ├── architecture.md             # 本文档
    ├── sequence-diagram.mermaid    # 时序图（独立文件）
    ├── class-diagram.mermaid       # 类图（独立文件）
    └── user_manual.md              # 用户使用手册
```

---

## 3. 数据结构与接口（类图）

### 3.1 核心数据模型

```mermaid
classDiagram
    %% ====== 数据模型 ======
    class ScanRequest {
        +str project_path
        +str config_path
        +list~str~ output_formats
        +bool enable_cn_vuln
        +bool enable_malicious_check
        +bool enable_source_risk
        +bool enable_version_policy
        +bool enable_license_check
    }

    class OpenSCAResult {
        +str tool_name
        +str tool_version
        +datetime scan_time
        +list~Component~ components
        +list~Vulnerability~ vulnerabilities
        +dict raw_json
    }

    class Component {
        +str name
        +str vendor
        +str version
        +str language
        +list~str~ paths
        +str purl
        +str license_name
        +str license_spdx_id
        +dict raw_metadata
    }

    class Vulnerability {
        +str id
        +str cve_id
        +str cnnvd_id
        +str cnvd_id
        +str name
        +str description
        +str suggestion
        +str attack_type
        +date release_date
        +int security_level_id
        +int exploit_level_id
        +str source   ~ "opensca" | "cn_vuln" | "malicious" | "source_risk" | "version_policy" | "license"
    }

    class EnhancedComponent {
        +Component component
        +list~Vulnerability~ matched_vulnerabilities
        +list~Finding~ findings
        +float risk_score
        +str risk_level
    }

    class Finding {
        +str rule_id
        +str rule_name
        +str category    ~ "malicious" | "source_risk" | "version_policy" | "license" | "vulnerability"
        +str severity    ~ "critical" | "high" | "medium" | "low" | "info"
        +str description
        +str recommendation
        +dict extra_data
    }

    class Report {
        +str project_name
        +datetime scan_time
        +str engine_version
        +int total_components
        +int vulnerable_components
        +float overall_score
        +str overall_level
        +DimensionScores dimension_scores
        +list~EnhancedComponent~ enhanced_components
        +list~Finding~ all_findings
        +list~dict~ sbom_entries
        +str tool_name
        +str tool_version
    }

    class DimensionScores {
        +float vulnerability_density
        +float exploit_difficulty
        +float license_risk
        +float source_risk
        +float version_policy
        +float malicious_risk
    }

    %% ====== 服务类 ======
    class OpenSCAWrapper {
        +str cli_path
        +str config_path
        +int timeout
        +scan(path) OpenSCAResult
        +generate_sbom(path) dict
        +_build_command(path) list~str~
        +_parse_output(raw_json) OpenSCAResult
    }

    class OpenSCAParser {
        +parse(raw_json) OpenSCAResult
        +_clean_components(list~dict~) list~Component~
        +_clean_vulnerabilities(list~dict~) list~Vulnerability~
        +_deduplicate(list) list
        +_normalize_vendor(name) str
    }

    class BaseRule {
        <<abstract>>
        +str rule_id
        +str rule_name
        +str category
        +int priority
        +analyze(component, context) list~Finding~
    }

    class CNVulnRule {
        +str db_path
        +analyze(component, context) list~Finding~
        +_load_db() dict
        +_match_vulnerability(component, vuln_entry) Vulnerability~
    }

    class MaliciousRule {
        +str blacklist_path
        +analyze(component, context) list~Finding~
        +_load_blacklist() list~dict~
        +_fuzzy_match(name) bool
    }

    class SourceRiskRule {
        +str domain_blacklist_path
        +analyze(component, context) list~Finding~
        +_check_download_source(component) bool
    }

    class VersionPolicyRule {
        +analyze(component, context) list~Finding~
        +_is_pinned(version) bool
        +_is_prerelease(version) bool
        +_is_range_spec(spec) bool
    }

    class LicenseCheckRule {
        +str license_db_path
        +analyze(component, context) list~Finding~
        +_lookup_license(spdx_id) LicenseInfo
    }

    class Pipeline {
        +list~BaseRule~ rules
        +register_rule(rule) void
        +run(opensca_result) tuple~list~EnhancedComponent~, list~Finding~~
        +_create_context(result) dict
    }

    class ScoreCalculator {
        +dict weights
        +calculate(enhanced_components, findings) tuple~float, DimensionScores, str~
        +_calc_vulnerability_density(comps) float
        +_calc_exploit_difficulty(findings) float
        +_dimension_subscore(dimension, findings) float
        +_determine_level(score) str
    }

    class ReportRenderer {
        <<abstract>>
        +render(report, output_path) str
    }

    class HTMLRenderer {
        +str template_dir
        +str assets_dir
        +render(report, output_path) str
        +_render_cover(data) str
        +_render_summary(data) str
        +_render_risk_list(data) str
        +_render_components(data) str
        +_render_license(data) str
        +_render_sbom(data) str
        +_render_appendix(data) str
    }

    class PDFRenderer {
        +str puppeteer_path
        +str html_dir
        +render(report, output_path) str
        +_call_puppeteer(html_path, pdf_path) bool
    }

    class JSONRenderer {
        +render(report, output_path) str
    }

    %% ====== 关系 ======
    OpenSCAWrapper ..> OpenSCAResult : produces
    OpenSCAParser ..> OpenSCAResult : parses into
    OpenSCAResult *-- Component : contains
    OpenSCAResult *-- Vulnerability : contains
    
    Pipeline o-- BaseRule : orchestrates
    BaseRule <|-- CNVulnRule : extends
    BaseRule <|-- MaliciousRule : extends
    BaseRule <|-- SourceRiskRule : extends
    BaseRule <|-- VersionPolicyRule : extends
    BaseRule <|-- LicenseCheckRule : extends

    Pipeline ..> EnhancedComponent : produces
    EnhancedComponent *-- Component : wraps
    EnhancedComponent *-- Finding : contains
    EnhancedComponent *-- Vulnerability : contains

    ScoreCalculator ..> Report : contributes score
    Report *-- EnhancedComponent : contains
    Report *-- Finding : contains
    Report *-- DimensionScores : contains

    ReportRenderer <|-- HTMLRenderer : implements
    ReportRenderer <|-- PDFRenderer : implements
    ReportRenderer <|-- JSONRenderer : implements

    Report ..> ReportRenderer : consumed by
```

### 3.2 关键接口说明

| 接口 | 输入 | 输出 | 职责 |
|------|------|------|------|
| `OpenSCAWrapper.scan(path)` | 项目路径 | `OpenSCAResult` | 调用 CLI 获取原始 JSON |
| `OpenSCAParser.parse(raw_json)` | CLI 原始 JSON | `OpenSCAResult` | 清洗、去重、标准化 |
| `Pipeline.run(result)` | `OpenSCAResult` | `(enhanced_comps, findings)` | 执行所有规则增强 |
| `ScoreCalculator.calculate(comps, findings)` | 增强组件 + 发现 | `(score, dims, level)` | 计算综合评分 |
| `ReportRenderer.render(report, path)` | `Report` + 输出路径 | 文件路径 | 生成报告文件 |

---

## 4. 程序调用流程（时序图）

### 4.1 核心扫描评估流程

```mermaid
sequenceDiagram
    participant User as 用户
    participant Entry as CLI入口<br/>entry.py
    participant Wrapper as OpenSCAWrapper
    participant CLI as OpenSCA CLI<br/>(Go Binary)
    participant Parser as OpenSCAParser
    participant Pipeline as 增强管线
    participant CNRule as 国内漏洞库规则
    participant MalRule as 恶意包检测规则
    participant SrcRule as 来源风险规则
    participant VerRule as 版本策略规则
    participant LicRule as 许可证规则
    participant Scorer as ScoreCalculator
    participant Renderer as 报告渲染器

    User ->> Entry: python -m opensca_scanner scan ./project -o html,json
    Entry ->> Entry: 解析参数，加载 config.yaml
    Entry ->> Wrapper: scan(project_path)
    Wrapper ->> CLI: subprocess.run(["opensca-cli", "-path", path, "-config", cfg, "-out", "tmp.json"])
    CLI -->> Wrapper: 原始 JSON（stdout / 输出文件）
    Wrapper ->> Parser: parse(raw_json)
    Parser ->> Parser: 清洗组件列表（去重、标准化vendor/name）
    Parser ->> Parser: 清洗漏洞列表（去重、关联组件）
    Parser -->> Wrapper: OpenSCAResult(components, vulnerabilities)
    Wrapper -->> Entry: OpenSCAResult

    Entry ->> Pipeline: run(opensca_result)
    
    %% 规则批量执行
    Pipeline ->> Pipeline: 构建上下文（含所有组件map）
    
    loop 遍历每个组件
        Pipeline ->> CNRule: analyze(component, context)
        CNRule ->> CNRule: 加载国内漏洞库，版本匹配
        CNRule -->> Pipeline: list~Finding~
        
        Pipeline ->> MalRule: analyze(component, context)
        MalRule ->> MalRule: 模糊匹配黑名单
        MalRule -->> Pipeline: list~Finding~
        
        Pipeline ->> SrcRule: analyze(component, context)
        SrcRule ->> SrcRule: 检查组件来源URL/仓库
        SrcRule -->> Pipeline: list~Finding~
        
        Pipeline ->> VerRule: analyze(component, context)
        VerRule ->> VerRule: 检查版本是否固定/预发布
        VerRule -->> Pipeline: list~Finding~
        
        Pipeline ->> LicRule: analyze(component, context)
        LicRule ->> LicRule: 查询许可证数据库
        LicRule -->> Pipeline: list~Finding~
    end
    
    Pipeline -->> Entry: EnhancedComponents, Findings

    Entry ->> Scorer: calculate(enhanced_components, all_findings)
    Scorer ->> Scorer: 计算6个维度子分
    Scorer ->> Scorer: 加权聚合总评分
    Scorer ->> Scorer: 映射风险等级
    Scorer -->> Entry: (overall_score, dimension_scores, overall_level)

    Entry ->> Entry: 构建 Report 对象

    par HTML 报告
        Entry ->> Renderer: HTMLRenderer.render(report, output_path)
        Renderer ->> Renderer: Jinja2 渲染各页面
        Renderer ->> Renderer: 嵌入 ECharts 图表数据
        Renderer -->> Entry: report.html 路径
    and JSON 报告
        Entry ->> Renderer: JSONRenderer.render(report, output_path)
        Renderer -->> Entry: report.json 路径
    and PDF 报告（可选）
        Entry ->> Renderer: PDFRenderer.render(report, output_path)
        Renderer ->> Renderer: 先生成临时 HTML
        Renderer ->> Renderer: Puppeteer 打印为 PDF
        Renderer -->> Entry: report.pdf 路径
    end

    Entry -->> User: 报告生成完成提示 + 文件路径列表
```

### 4.2 国内漏洞库匹配子流程

```mermaid
sequenceDiagram
    participant CNRule as CNVulnRule
    participant DB as cn_vuln_db.json
    participant VerRange as VersionRange

    CNRule ->> DB: _load_db()
    DB -->> CNRule: list~VulnEntry~
    
    loop 每条漏洞记录
        CNRule ->> CNRule: 检查 vendor/product 是否匹配组件
        alt 厂商+组件名匹配
            CNRule ->> VerRange: contains(version_spec, component.version)
            VerRange ->> VerRange: 解析版本范围语法 [a,b)||(c,d)
            VerRange -->> CNRule: True/False
            alt 版本在影响范围内
                CNRule ->> CNRule: 构造 Vulnerability 对象
                CNRule ->> CNRule: 标注 source="cn_vuln"
                CNRule -->> CNRule: 追加到结果列表
            end
        end
    end
    
    CNRule -->> Pipeline: list~Finding~ (含 CNVD/CNNVD 引用)
```

### 4.3 批量扫描子流程（P2）

```mermaid
sequenceDiagram
    participant User as 用户
    participant Entry as CLI入口
    participant Batch as BatchScanner
    
    User ->> Entry: scan-multi projects.txt -o merged_report.html
    Entry ->> Batch: batch_scan(project_list)
    
    loop 每个项目
        Batch ->> Wrapper: scan(project_path)
        Wrapper -->> Batch: OpenSCAResult
        Batch ->> Pipeline: run(result)
        Pipeline -->> Batch: EnhancedComponents
        Batch ->> Batch: 聚合所有结果
    end
    
    Batch ->> Scorer: calculate(all_comps, all_findings)
    Scorer -->> Batch: merged score
    Batch ->> Entry: 合并后 Report
    Entry ->> Renderer: render(merged_report)
    Renderer -->> Entry: merged_report.html
    Entry -->> User: 合并报告 + 各项目子报告
```

---

## 5. 任务列表（有序、含依赖关系）

### 5.1 任务总览

| 任务ID | 任务名称 | 关联需求 | 阶段 | 预估工时 | 负责人 |
|--------|----------|----------|------|----------|--------|
| T-01 | 项目基础设施搭建 | — | 阶段一 | 1天 | 后端 |
| T-02 | OpenSCA 集成、JSON解析与国内漏洞库匹配 | R-01, R-02, R-03 | 阶段一 | 1.5周 | 后端 |
| T-03 | 风险增强规则开发 | R-09, R-10, R-11, R-12 | 阶段二 | 3周 | 后端 |
| T-04 | 风险评分模型与报告生成 | R-04, R-05, R-06, R-07 | 阶段三~四 | 4周 | 后端+前端 |
| T-05 | 服务封装与交付 | R-08, R-13, R-14, R-15, R-16 | 阶段五 | 2周 | 后端 |

### 5.2 任务详情

---

#### T-01: 项目基础设施搭建

| 字段 | 内容 |
|------|------|
| **依赖** | 无 |
| **优先级** | P0 |
| **预估工时** | 1天 |

**涉及文件：**
- `pyproject.toml` — 项目元数据、依赖声明、CLI 入口注册
- `requirements.txt` — pip 依赖锁定（自动生成）
- `config.yaml` — 主配置文件
- `cli/__init__.py` — cli 包初始化
- `cli/entry.py` — CLI 入口点（argparse 框架，仅桩函数）
- `core/__init__.py` — core 包初始化
- `core/models.py` — Pydantic 数据模型定义
- `tests/__init__.py` — 测试包初始化
- `tests/conftest.py` — pytest 公共 fixtures
- `tests/fixtures/opensca_output.json` — 测试用 OpenSCA JSON 样本
- `rules/malicious_packages.json` — 恶意包黑名单（初始数据）
- `rules/source_risk_domains.json` — 高风险源列表（初始数据）
- `rules/license_db.json` — 许可证数据库（初始数据）
- `rules/cn_vuln_db.json` — 国内漏洞库数据（初始数据）
- `.gitignore` — 忽略规则

**验收标准：**
- [x] `pip install -e .` 可成功安装
- [x] `python -m opensca_scanner --help` 输出帮助信息
- [x] Pydantic 模型可被实例化
- [x] 所有测试 fixture 文件就绪

---

#### T-02: OpenSCA 集成、JSON解析与国内漏洞库匹配

| 字段 | 内容 |
|------|------|
| **依赖** | T-01 |
| **优先级** | P0 |
| **预估工时** | 1.5周 |

**涉及文件：**
- `cli/opensca_wrapper.py` — OpenSCA CLI 调用封装
- `core/parser.py` — JSON 解析与清洗
- `core/version_range.py` — 版本范围解析器
- `core/rules/__init__.py` — 规则包初始化
- `core/rules/base.py` — BaseRule 抽象基类
- `core/rules/cn_vuln.py` — 国内漏洞库匹配规则
- `core/pipeline.py` — 增强管线编排器（初期只含 CN 漏洞规则）
- `tests/test_parser.py` — Parser 单元测试
- `tests/test_version_range.py` — 版本范围解析测试
- `tests/test_rules.py` — 规则测试（含 CN 漏洞）

**验收标准：**
- [x] 可调用 OpenSCA CLI 并获取 JSON 输出
- [x] 解析后的 `OpenSCAResult` 组件去重正确
- [x] 版本范围解析器通过全部边界用例测试
- [x] 国产漏洞库（CNNVD/CNVD）可正确匹配组件版本
- [x] 管线可跑通「CLI调用 → 解析 → 国内漏洞匹配」完整链路

---

#### T-03: 风险增强规则开发

| 字段 | 内容 |
|------|------|
| **依赖** | T-02 |
| **优先级** | P1 |
| **预估工时** | 3周 |

**涉及文件：**
- `core/rules/malicious.py` — 恶意包检测规则
- `core/rules/source_risk.py` — 来源风险检测规则
- `core/rules/version_policy.py` — 版本策略检测规则
- `core/rules/license_check.py` — 许可证识别与合规规则
- `core/pipeline.py` — 增强管线编排器（扩展注册所有规则）
- `tests/test_rules.py` — 扩展测试用例覆盖全部规则

**验收标准：**
- [x] 恶意包检测：支持精确匹配 + 模糊匹配（Levenshtein）
- [x] 来源风险检测：识别 Git 源 / URL 源 / 本地路径组件
- [x] 版本策略检测：识别未固定版本（`^1.0.0` / `~1.0`）、预发布版本
- [x] 许可证合规：基于 SPDX ID 分类为允许/限制/禁止
- [x] 所有规则通过 Pipeline 统一注册和编排
- [x] 规则优先级正确（恶意包 > 漏洞 > 版本策略 > 来源 > 许可证）

---

#### T-04: 风险评分模型与报告生成

| 字段 | 内容 |
|------|------|
| **依赖** | T-02, T-03 |
| **优先级** | P0 |
| **预估工时** | 4周 |

**涉及文件：**
- `core/scoring/__init__.py`
- `core/scoring/calculator.py` — 综合风险评分计算器
- `core/scoring/weights.yaml` — 评分权重配置文件
- `core/report/__init__.py`
- `core/report/renderer.py` — 抽象基类
- `core/report/html_renderer.py` — HTML 报告渲染
- `core/report/json_renderer.py` — JSON 报告渲染
- `core/report/pdf_renderer.py` — PDF 渲染（Puppeteer）
- `templates/base.html` — 基础布局
- `templates/cover.html` — 封面页
- `templates/summary.html` — 综合评分页
- `templates/risk_list.html` — 风险列表页
- `templates/component_detail.html` — 组件详情页
- `templates/license.html` — 许可证页
- `templates/sbom.html` — SBOM 清单页
- `templates/appendix.html` — 附录页
- `templates/assets/style.css` — TailwindCSS 样式
- `tests/test_scoring.py` — 评分测试
- `tests/test_report.py` — 报告生成测试

**验收标准：**
- [x] 评分模型输出 0-100 分数 + 等级（严重/高危/中危/低危/安全）
- [x] 6 个维度子分各自独立可追溯
- [x] HTML 报告完整包含 PRD 规定的 7 个页面
- [x] HTML 报告含 ECharts 雷达图 + 评分仪表
- [x] JSON 报告结构完整、符合接口规范
- [x] PDF 报告（若环境支持 Puppeteer）与 HTML 内容一致
- [x] SBOM 清单渲染为表格形式，含 CycloneDX 引用

---

#### T-05: 服务封装与交付

| 字段 | 内容 |
|------|------|
| **依赖** | T-04 |
| **优先级** | P0(CLI) / P1(JSON) / P2(API) |
| **预估工时** | 2周 |

**涉及文件：**
- `cli/entry.py` — CLI 入口完整实现（`scan` / `scan-multi` / `version` 子命令）
- `service/__init__.py`
- `service/fastapi_app.py` — FastAPI 应用（P2）
- `service/schemas.py` — API Schema（P2）
- `service/batch_scanner.py` — 批量扫描器（P2）
- `core/report/json_renderer.py` — JSON 报告强化（增加标准输出支持）
- `config.yaml` — 完善配置项
- `scripts/build_report.sh` — 报告构建脚本
- `scripts/init_rules.sh` — 规则初始化脚本
- `docs/user_manual.md` — 用户手册

**验收标准：**
- [x] `scan <path>` 单命令完成扫描 → 报告全流程
- [x] `--format json` 输出纯 JSON 到 stdout（管道友好）
- [x] FastAPI 服务（P2）：`GET /scan` 触发扫描，`GET /report/{id}` 获取报告
- [x] 批量扫描（P2）：接受 projects.txt 批量处理
- [x] 自定义规则（P2）：用户可在 `rules/custom/` 下添加自定义规则
- [x] 用户手册覆盖安装、配置、使用、FAQ

---

## 6. 依赖包列表

### 6.1 Python 运行时依赖

| 包名 | 版本 | 用途 |
|------|------|------|
| `pydantic` | ≥2.0, <3.0 | 数据模型定义、JSON Schema、校验 |
| `pydantic-settings` | ≥2.0 | 类型安全的配置加载（YAML/JSON/ENV） |
| `PyYAML` | ≥6.0 | YAML 配置文件解析 |
| `Jinja2` | ≥3.0 | HTML 报告模板渲染 |
| `httpx` | ≥0.27 | HTTP 请求（用于 Puppeteer 通信/API 调用） |
| `rich` | ≥13.0 | CLI 终端输出美化（进度条、颜色） |
| `typer` | ≥0.12 | CLI 命令框架（argparse 替代，更简洁） |

### 6.2 开发/测试依赖

| 包名 | 版本 | 用途 |
|------|------|------|
| `pytest` | ≥8.0 | 单元测试框架 |
| `pytest-cov` | ≥5.0 | 测试覆盖率报告 |
| `black` | ≥24.0 | 代码格式化 |
| `ruff` | ≥0.5 | 代码检查（替代 flake8 + isort） |
| `mypy` | ≥1.0 | 类型检查 |

### 6.3 前端/报告依赖（非 Python）

| 组件 | 版本 | 用途 |
|------|------|------|
| `TailwindCSS` | v3.x | HTML 报告 CSS 框架（CDN 或预编译） |
| `ECharts` | v5.x | 数据可视化图表（CDN） |
| `Puppeteer` (Node.js) | 最新 LTS | HTML → PDF 渲染（可选） |
| `Noto Sans SC` / `Inter` | — | 报告字体（CDN Google Fonts） |

### 6.4 依赖安装

```bash
# 基础安装
pip install pydantic pydantic-settings pyyaml jinja2 httpx rich typer

# 开发安装
pip install pytest pytest-cov black ruff mypy

# Node.js 依赖（仅 PDF 需要）
npm install puppeteer
```

---

## 7. 共享知识（跨文件约定）

### 7.1 编码规范

| 规范 | 要求 |
|------|------|
| **Python 版本** | 3.10+（使用 `str | None` 联合类型语法） |
| **代码风格** | Black 默认配置（行宽 88） |
| **导入顺序** | 标准库 → 第三方 → 本地模块（空行分隔） |
| **类型注解** | 所有函数参数和返回值必须标注类型 |
| **文档字符串** | 模块级、类级、public 方法必须写 docstring |
| **命名约定** | 类: `PascalCase`；函数/变量: `snake_case`；常量: `UPPER_SNAKE` |

### 7.2 数据规范

**JSON 输出统一格式**
```json
{
  "code": 0,
  "message": "success",
  "data": { ... }
}
```
- `code`: 0=成功，非0=错误码
- `message`: 成功时为 `"success"`，失败时为错误描述
- `data`: 实际数据负载

**日期格式**
- 所有日期字段使用 ISO 8601: `YYYY-MM-DD`
- 所有时间戳使用 ISO 8601: `YYYY-MM-DDTHH:mm:ssZ`

**风险等级映射**
| 等级 | 分数范围 | 颜色 |
|------|----------|------|
| `critical` | 0-39 | 深红 #8B0000 |
| `high` | 40-59 | 红色 #E74C3C |
| `medium` | 60-74 | 橙色 #F39C12 |
| `low` | 75-89 | 黄色/蓝 #3498DB |
| `safe` | 90-100 | 绿色 #27AE60 |

**漏洞严重等级映射（security_level_id → 字符串）**
| security_level_id | 等级 |
|-------------------|------|
| 1 | critical |
| 2 | high |
| 3 | medium |
| 4 | low |

### 7.3 配置规范

- 主配置文件 `config.yaml` 使用 YAML 格式
- 规则数据文件使用 JSON 格式（便于跨语言交换）
- 评分权重使用 YAML 格式（便于注释说明）

### 7.4 测试规范

- 测试覆盖率目标：核心逻辑（parser, version_range, scoring）≥ 90%
- 规则测试：每条规则至少包含正向（应检出）和负向（不应检出）用例
- OpenSCA CLI 调用使用 mock，不依赖真实 CLI 二进制

### 7.5 错误处理规范

| 层级 | 错误类型 | 处理方式 |
|------|----------|----------|
| CLI 调用 | OpenSCA 执行失败 | 捕获异常 + 清晰错误提示 + 日志写入 |
| 数据解析 | JSON 格式异常 | 部分解析 + 跳过异常记录 + 警告日志 |
| 规则匹配 | 规则数据加载失败 | 跳过该规则 + 警告 + 继续执行 |
| 报告生成 | 渲染失败 | 回退至 JSON 报告 + 错误提示 |
| FastAPI | 请求异常 | 标准化异常处理器 + 422/500 响应 |

### 7.6 日志规范

- 日志级别: `DEBUG`（开发调试）、`INFO`（扫描进度）、`WARNING`（规则跳过）、`ERROR`（不可恢复错误）
- 使用 Python `logging` 标准库，logger 名称为模块路径

---

## 8. 任务依赖关系图

```mermaid
graph TD
    T01["T-01 项目基础设施搭建"] --> T02["T-02 OpenSCA集成+解析+国内漏洞库"]
    T02 --> T03["T-03 风险增强规则开发"]
    T03 --> T04["T-04 风险评分模型+报告生成"]
    T04 --> T05["T-05 服务封装与交付"]

    style T01 fill:#27AE60,color:#fff
    style T02 fill:#3498DB,color:#fff
    style T03 fill:#F39C12,color:#fff
    style T04 fill:#E74C3C,color:#fff
    style T05 fill:#8E44AD,color:#fff
```

### 并行策略建议

由于 T-02 和 T-03 在 T-01 完成后可部分并行：

| 时间 | 后端工程师1 | 后端工程师2 | 前端工程师 |
|------|-------------|-------------|------------|
| 第1天 | T-01 基础设施 | T-01 基础设施 | — |
| 第2-11天 | T-02（CLI封装+解析+CN漏洞） | T-03（恶意包+来源+版本+许可证） | — |
| 第12-26天 | T-04（评分模型+JSON报告） | T-04（HTML模板+ECharts图表） | T-04（HTML模板配合） |
| 第27-31天 | T-05（CLI封装+API） | T-05（批量扫描+自定义规则） | T-05（PDF调试） |
| 第32-35天 | 集成测试+文档+修复 | 集成测试+文档+修复 | 集成测试 |

---

## 9. 待明确事项

| # | 问题 | 状态 | 建议 |
|---|------|------|------|
| Q-01 | 国内漏洞库（CNNVD/CNVD）的数据源如何获取？是否有可用的离线数据包或授权接口？ | 🔴 待调研 | 调研开源项目如 Vulhub 数据镜像；或联系 CNVD 获取授权 |
| Q-02 | 恶意包黑名单初始数据集如何构建？ | 🟡 部分明确 | 基于 OpenSCA db-demo.json 已有样例 + npm 恶意包报告；需补充 Python/npm/Golang 等生态数据 |
| Q-03 | 风险评分权重是否需要用户可配置？ | 🟢 已决策 | MVP 固定权重（hardcoded in weights.yaml），后续支持自定义 |
| Q-04 | 报告模板是否允许自定义 Logo/配色？ | 🟢 已决策 | MVP 固定模板，后续开放 |
| Q-05 | 部署形态：CLI 工具 + Docker 镜像？ | 🟡 部分明确 | MVP 为 CLI 工具模式；Docker 镜像交付，FastAPI 为 P2 |
| Q-06 | 许可证合规判定标准需法务确认 | 🔴 待确认 | 暂时基于 OSI 批准 + 常见限制性许可证分类 |
| Q-07 | 是否支持自建漏洞库增量更新？ | 🟢 已决策 | MVP 采用离线库 + 配置替换方式 |
| Q-08 | Puppeteer PDF 渲染需要 Node.js，部署是否接受？ | 🟡 部分明确 | Docker 一体打包可解决；或设计为可选组件，无 Node 时降级 |
| Q-09 | OpenSCA CLI 的 `-out json` 输出格式是否稳定？需确认字段名和嵌套结构 | 🔴 待验证 | 需在 T-02 中验证至少 3 个不同生态项目 |
| Q-10 | 批量扫描时报告合并策略：合并打分 vs 独立打分？ | 🟡 待定 | 建议各自独立评分，合并报告展示所有项目对比 |

---

## 10. 附录：OpenSCA CLI JSON 输出结构参考

基于 OpenSCA v3.0.11 文档与 db-demo.json 样例，预期 CLI JSON 输出结构：

```json
{
  "info": {
    "tool": "opensca-cli",
    "version": "v3.0.11",
    "time": "2025-07-18T14:30:00Z"
  },
  "depends": [
    {
      "name": "log4j-core",
      "vendor": "org.apache.logging.log4j",
      "version": "2.14.1",
      "language": "java",
      "path": ["/project/pom.xml"],
      "licenses": [{"name": "Apache-2.0"}],
      "vulnerabilities": [
        {
          "id": "XMIRROR-2021-44228",
          "cve_id": "CVE-2021-44228",
          "cnnvd_id": "CNNVD-202112-799",
          "cnvd_id": "CNVD-2021-95914",
          "name": "Apache Log4j2 远程代码执行漏洞",
          "description": "...",
          "suggestion": "...",
          "security_level_id": 1,
          "exploit_level_id": 1,
          "version": "[2.0-beta9,2.12.2)||[2.13.0,2.15.0)"
        }
      ]
    }
  ]
}
```

> 注：具体字段名以实际 CLI 输出为准，T-02 实现时需实测验证。
