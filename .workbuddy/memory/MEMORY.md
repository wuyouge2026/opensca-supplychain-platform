# opensca-scanner 增强引擎项目笔记

## 项目架构
- `opensca_scanner/` — 主包
  - `core/models.py` — 12 个 Pydantic 数据模型
  - `core/pipeline.py` — Pipeline 规则编排器 + create_default_pipeline()
  - `core/rules/` — 5 个规则模块（CNVuln/Malicious/SourceRisk/VersionPolicy/LicenseCheck）+ custom_rule + ai_malicious
  - `core/nlp/` — NLP 模块（detector + version_extractor）
  - `core/scoring/` — ScoreCalculator + weights.yaml（六维加权评分）
  - `core/report/` — ReportRenderer + HTMLRenderer + JSONRenderer
  - `core/engines/` — 外部工具引擎封装（trivy_engine + semgrep_engine + depreach_engine + osvscanner_engine + jelly_engine）
  - `core/aggregator/` — 结果聚合与去重（result_merger，支持 Trivy/Semgrep/DepReach/OSV-Scanner/Jelly 转 Finding）
  - `cli/` — entry.py (Typer CLI) + opensca_wrapper.py + parser.py + scan_engine.py
  - `service/` — FastAPI 服务（fastapi_app + schemas + batch_scanner）
  - `templates/` — 8 页 HTML 报告模板
  - `web/` — Vite + React + MUI 纯中文 Web 管理界面

## 关键设计
- 规则优先级：CN_VULN(10) < MALICIOUS(20) < AI_MALICIOUS(25) < SOURCE_RISK(30) < VERSION_POLICY(40) < LICENSE_CHECK(50)
- 评分：0-100，**越高越安全**；等级映射：critical<40 ≤ high<60 ≤ medium<75 ≤ low<90 ≤ safe≤100
- 6 个评分维度：vulnerability_density(25%) / exploit_difficulty(20%) / malicious_risk(20%) / license_risk(15%) / source_risk(10%) / version_policy(10%)
- 报告使用 Jinja2 + TailwindCSS + ECharts (CDN)，单页 8 页导航（含 SBOM 清单 + 许可证分析）
- SBOM 清单页（七）：全量组件表格，含 CycloneDX PURL 引用，按组件名排序
- 许可证分析页（八）：合规/违规/未知状态，违规详情 + 常见许可证风险等级图例
- CLI 使用 Typer，支持 --enable/--no-enable 开关各规则，支持 --json-stdout 管道输出，支持 --custom-rules 自定义规则目录，支持 --ai/--no-ai --ai-model-path --ai-threshold NLP 分析，支持 serve / scan-multi 子命令
- 自定义规则（P2）：通过 YAML/JSON 文件定义，支持 5 种匹配类型 × 5 种匹配模式，支持模板变量 {{name}}/{{version}}/{{vendor}}/{{language}}
- AI 恶意包检测（P2）：基于 chinese-roberta-wwm-ext 模型的恶意包分类，priority=25；模型未 fine-tune 时自动跳过
- FastAPI 服务（P2）：GET /health, POST /scan, GET /scan/{id}, GET /scan（后台异步扫描）
- 批量扫描（P2）：scan-multi 命令，支持文本/JSON 项目列表，输出合并报告 batch_summary.json
- Trivy 集成（P2）：trivy_engine CLI 封装 + result_merger 去重合并，通过 --trivy-path 控制
- Semgrep 集成（P2）：semgrep_engine SAST CLI 封装，支持自定义规则配置，通过 --semgrep-path/--semgrep-config 控制；有 CVE 的发现归 vulnerability，其余归 code_quality
- DepReach 集成（P2）：depreach_engine Python 模块导入模式（非 subprocess），调用 depreach.run() 提取 SCA + 可达性分析；可达性信息存入 extra_data 并标记 [REACHABLE]，通过 --depreach-path 控制
- OSV-Scanner 集成（P2）：osvscanner_engine Go 二进制 subprocess 调用，使用 --output-file 临时文件读取；支持 call analysis（is_called 标记 [CALLED]/[NOT_CALLED]），返回码 1 表示发现漏洞，通过 --osvscanner-path 控制
- Jelly 集成（P2）：jelly_engine Node.js 二进制 subprocess 调用，使用 --matches-file 临时文件读取漏洞模式匹配结果；需要 --jelly-vulns 指定漏洞模式文件；支持 --ignore-dependencies 加速，通过 --jelly-path/--jelly-vulns 控制

## 扫描流程
扫描引擎执行顺序：Trivy（依赖漏洞）→ Semgrep（SAST 代码分析）→ DepReach（SCA + 可达性）→ OSV-Scanner（OSV 数据库 + 调用分析）→ Jelly（调用图 + 漏洞模式匹配）→ 评分计算

## SBOM 合规（P0 已完成）
- **CycloneDX 扩展**：`core/report/sbom/cyclonedx_ext.py`
  - `_compute_component_hash()` — 基于 name+version+purl+vendor+language 计算 SHA256，加入 hashes 字段
  - `build_dependency_graph()` — 从 raw_json 提取原始依赖，生成 dependencies 字段
  - `sign_sbom()` — JWS（cryptography）和 PGP（gpg）签名，无私钥标记 UNSIGNED
- **CLI**：`--sbom-sign-key` 参数控制签名密钥路径
- **测试**：`tests/test_sbom_compliance.py` — 20 个测试（哈希/结构/依赖/签名）

## 测试
- 全量 424 passed / 13 failed + 22 errors（pre-existing，与本次修改无关）
- 测试覆盖：models / rules(5) / scoring / report / CLI / integration / custom_rules / nlp_ai / version_extractor / service / batch_scanner / engines(trivy + semgrep + depreach + osv-scanner + jelly) / aggregator
- 脚本：install.sh / build.sh / test.sh
- Web UI：Vite + React + MUI，4 个纯中文页面（总览/扫描/历史/设置），`npm run build` 构建成功

## 开发方式
- 按模块逐步迭代（T-01 到 T-05）
- 每个功能实现后运行完整测试套件验证
- 使用 Agent(software-engineer) 做实现，自己负责规划+验收
