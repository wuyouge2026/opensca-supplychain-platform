# OpenSCA 项目记忆

## 项目概况
- **项目**: OpenSCA 供应链安全评估引擎
- **语言**: Python 3.13+ (后端) / React + MUI + ECharts (前端)
- **核心模块**: OpenSCA CLI 集成 → 解析 → Pipeline 规则引擎 → 评分 → 报告
- **测试框架**: pytest (586 passing) / Vitest (22 passing)
- **构建**: Vite (前端) + pip (后端)
- **CI**: GitHub Actions (Ruff lint → MyPy type-check → pytest → Vitest → Playwright E2E)

## CI/测试基础设施
- **pytest**: `pyproject.toml` 配置 `--basetemp=.pytest_tmp` 解决 Windows temp 权限问题
- **Ruff**: 零错误通过（auto-fix 266+ 问题 + 手动修复关键 bug）
- **MyPy**: 已配置，忽略 `tests/*` 错误
- **Vitest**: 22 个测试（utils 20 + Login 2）
- **GitHub Actions**: 统一 CI workflow（python lint/test + frontend test/build + E2E）

## 关键修复
- **fastapi_app.py 函数重定义**: 底部 6 个重复函数（list_tenants, list_workspaces, cancel_scan, retry_scan, update_finding_status, upload_sbom）无声覆盖了带认证的版本 → 已删除重复代码
- **license_compatibility.py 死代码**: `for f in findings:` 循环内一行未赋值 tuple 创建 → 已删除
- **scan_engine.py 未使用变量**: `for ec in enhanced_components:` 中 `pass` 循环 → 改为 `for _ in`

## 前端优化
- **Route-level code splitting**: `React.lazy()` + `Suspense` 分割 20+ 个页面
- **Vendor code splitting**: `manualChunks` 分离 react/mui/echarts/data
- **关键路径**: Dashboard 和 Login 保持 eager-loaded
- **构建产物**: 页面 chunks 2-9KB, vendor chunks 160KB-693KB

## 模块依赖关系

### Docker + DB 迁移 (P0)
- Dockerfile 已有多阶段构建（前端+后端+运行）
- Helm chart 已存在（deployment/Service/Ingress）
- **缺失**: docker-compose.yml, PostgreSQL 配置
- 当前 FastAPI 使用 JSON 文件持久化扫描结果（`scan_results.json`）
- 认证使用硬编码用户数据库
- 需迁移: fastapi_app.py 的 scan_results 存储, auth.py 的用户管理

### Web UI 状态 (P0)
- 所有新页面组件已创建（AssetInventory, SBOMCenter, RiskFindings, PolicyConfig, ReportCenter 等）
- App.jsx 已有全部路由，区分新路由 + 旧路由
- Dashboard 已有 6 KPI 卡片 + 4 ECharts 图表
- Layout 导航需要重构
- 新页面使用 Mock 数据，尚未接入后端 API

### LLM 功能 (P0)
- `core/nlp/llm_extractor.py` 代码完整，支持 DeepSeek/OpenAI
- 通过环境变量 `LLM_API_KEY` 或构造参数配置
- 内置 SQLite 缓存
- `scan_engine.py` 中已集成（enable_llm + llm_api_key 参数）
- 在扫描管线中作为正则提取失败的回退方案
- 测试 100% 通过

### SBOM 合规 P0 补全
- **组件哈希（SHA256）**: 已实现 `_compute_component_hash` ✅
- **依赖关系边列表**: 已实现 `build_dependency_graph` ✅  
- **数字签名**: 已实现 `sign_sbom`（JWS/PGP） ✅
- CycloneDX SBOM 生成已经包含 hashes 和 dependencies 字段
- 测试全部通过（`test_sbom_compliance.py` 和 `test_gb_sbom.py`）
- scan_engine.py 在 `--format cyclonedx` 时生成 SBOM

## 代码克隆/片段检测 (#1) ✅ 2026-06-14
- 创建 `core/engines/scancode_engine.py` — CodeCloneEngine 三级降级检测：
  - Phase 1: scancode-toolkit（Docker，高精度）
  - Phase 2: MinHash 指纹匹配（纯 Python，中等精度）
  - Phase 3: 许可证头文件正则匹配（轻量，低精度）
- 创建 `core/engines/fingerprint_db.json` — 20 个已知开源组件 MinHash 指纹库
- ResultMerger 新增 `merge_to_findings_code_clone()` 方法，category="code_clone"
- 集成到 scan_engine.py、CLI entry.py、schemas.py、fastapi_app.py
- 测试: 15 个新测试全部通过，642 core 测试无回归

## 模块依赖关系

```
后端核心 (models/pipeline/scoring/rules/report/sbom)
  └→ 独立, 不依赖于 DB/Web
  └→ SBOM 模块只依赖 models + report/renderer
  
FastAPI 服务 (fastapi_app/auth/batch)
  └→ 依赖: scan_engine / models / schemas
  └→ 存储: JSON 文件 → 需迁移到 PostgreSQL
  
Web 前端
  └→ 通过 API client 调用后端
  └→ 完全独立, 可独立开发/测试
  
外部引擎 (Trivy/Semgrep/DepReach/OSV/Jelly/DAST)
  └→ 可选依赖, 不影响核心链
  └→ 通过 scan_engine 参数控制
```
