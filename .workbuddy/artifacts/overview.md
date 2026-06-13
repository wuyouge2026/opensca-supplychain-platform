# opensca-scanner 增强引擎 — 全链路开发完成

## 总览

完成了 opensca-scanner 从核心模型到 CLI 全链路的完整开发，新增 **5 个规则引擎 + 评分模型 + 报告生成 + CLI 集成**，测试覆盖率达到 **145 tests 全通过**。

## 架构

```
用户输入 (project_path)
    │
    ▼
OpenSCAWrapper ──模拟/真实 CLI 调用─→ 原始 JSON
    │
    ▼
OpenSCAResultParser ──解析─→ OpenSCAResult
    │
    ▼
Pipeline (规则管线)
    ├─ CNVulnRule     (priority=10) — 国内漏洞库匹配
    ├─ MaliciousRule  (priority=20) — 恶意包黑名单
    ├─ SourceRiskRule (priority=30) — 来源风险评估
    ├─ VersionPolicyRule (priority=40) — 版本策略检查
    └─ LicenseCheckRule  (priority=50) — 许可证合规
    │
    ▼
ScoreCalculator ──六维加权评分─→ (score, dimension_scores, level)
    │
    ▼
Renderers
    ├─ HTMLRenderer ──Jinja2+ECharts─→ interactive report.html
    └─ JSONRenderer ──序列化─→ report.json
```

## 交付模块

| 模块 | 文件数 | 说明 |
|------|--------|------|
| **core/models.py** | 1 | 12 个 Pydantic 数据模型（Component/Vulnerability/Finding/EnhancedComponent/DimensionScores/Report 等） |
| **core/rules/** | 5 | 5 个规则：CNVulnRule + MaliciousRule + SourceRiskRule + VersionPolicyRule + LicenseCheckRule |
| **core/pipeline.py** | 1 | Pipeline 规则编排器，含 `create_default_pipeline()` |
| **core/scoring/** | 3 | ScoreCalculator + weights.yaml 六维评分（漏洞密度/可利用性/恶意风险/许可证风险/来源/版本策略） |
| **core/report/** | 3 | ReportRenderer 抽象基类 + HTMLRenderer (Jinja2+Tailwind+ECharts) + JSONRenderer |
| **templates/** | 11 | 7 个页面模板（封面/综合评分/风险列表/组件详情/许可证/SBOM/附录）+ 样式 + 内联脚本 |
| **cli/** | 4 | entry.py (Typer CLI) + opensca_wrapper.py + parser.py + scan_engine.py |
| **data/** | 3 | cn_vuln_db.json + malicious_packages.json + source_risk_domains.json |
| **tests/** | 6 | 145 个测试用例，覆盖全链路每个模块 |

## 关键设计决策

1. **优先级体系**: CN_VULN(10) < MALICIOUS(20) < SOURCE_RISK(30) < VERSION_POLICY(40) < LICENSE_CHECK(50)
2. **评分模型**: 0-100，**越高越安全**；6 个维度加权求和
3. **等级映射**: critical<40 ≤ high<60 ≤ medium<75 ≤ low<90 ≤ safe≤100
4. **报告渲染**: 单页 HTML 应用（TailwindCSS + ECharts CDN），7 个导航页面含交互图表
5. **规则可按需启禁**: CLI 提供 `--enable/--no-enable` 开关

## 测试覆盖

| 测试文件 | 用例数 | 覆盖范围 |
|----------|--------|----------|
| test_models.py | 原有 | 数据模型序列化/反序列化 |
| test_rules.py | 47 | 5 个规则的全部边界（精准匹配/模糊匹配/域名匹配/版本模式/许可证分类） |
| test_scoring.py | 10 | 评分计算器 6 个维度全场景 |
| test_report.py | 8 | JSON/HTML 渲染器输出和结构 |
| test_cli.py | 12 | Parser/ScanEngine/CLI 命令 |
| test_integration.py | 5 | 端到端全链路验证 |

## 下一步建议

1. **PDF 报告**: 基于 HTMLRenderer 利用 wkhtmltopdf 或 weasyprint 导出 PDF
2. **真实 OpenSCA CLI 集成**: 部署 opensca-cli 后切换 `mock=False` 使用真实扫描
3. **CI/CD 集成**: 封装为 GitHub Action / GitLab CI 插件
4. **报告发送**: 集成邮件/钉钉/企业微信推送
5. **漏洞库自动更新**: 定时抓取 CNNVD/CNVD 增量更新
