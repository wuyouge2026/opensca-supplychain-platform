# 供应链安全风险评估软件项目当前状态

> ## ⚠️ 2026-11-15 现状快照（**本节为最新事实**）
>
> 下方「2026-06-14」的正文保留作追溯用途：其中的数字（如"708 后端测试"）、能力清单和已知限制
> **均已过期**，请以本节与代码为准。环境搭建见 [development-environment.md](./development-environment.md)。
>
> ### 回归基线（2026-11-15）
>
> | 子系统 | 规模 | 回归结果 |
> |---|---|---|
> | Python 扫描服务 | 304 文件 / 约 6.9 万行 | **1799 passed / 0 failed / 4 skipped** |
> | Java 业务中台（spring-api） | 31 Controller / Flyway V1–V22 | **224 passed / 0 failed / 1 skipped**（纯单测） |
> | React 前端（web） | 约 50 页面 | **251 passed / 0 failed** |
>
> 4 个 Python skip 均为环境性：3 个缺 torch（`fine-tune` extra 未装）、1 个 Windows `os.access` 平台特性。
>
> ### 相对 2026-06-14 的关键变化
>
> **扫描引擎与检测链路**
> - 引擎编排统一到 `core/engine_stages.run_stages`（**并行 scan + 按注册顺序串行 merge**）；`scan_engine.run()` 里 400+ 行内联引擎块已移除，"并行"不再是注释里的说法。
> - 组件来源前置：依赖文档（CycloneDX）→ 组件清单注入 **发生在规则之前**；许可证字段补全同样前置。修掉了"规则 0 产出"那类顺序缺陷。
> - VEX 消费（CycloneDX/OpenVEX）：`--vex-document` / `vex_document` 参数，声明"不受影响/已修复"的发现标记为误报。
> - `misconfig`（IaC/镜像配置）阶段可显式开启 `--misconfig-check`（默认关）。
> - 扫描期执行 `mvn compile` 默认**关闭**（需 `OPENSCA_ALLOW_MAVEN_COMPILE=1`）。
> - LLM 外发改为 **fail-closed**：默认只允许 `OPENSCA_ALLOWED_OUTBOUND_HOSTS` 内主机，或显式 `OPENSCA_LLM_EGRESS=allow`。
> - 按仓库扫描打通：`ScannerTaskCreateRequest.repo_url/repo_branch` + `ScannerRuntime._clone_repo_input`（缺输入明确报错，不扫空目录）。
>
> **评分与报告**
> - 维度分从"六维（其中一维恒 0）"改为**七维**：`exploit`（利用优先级）按 KEV > EPSS > 严重程度计算；雷达图同步 7 轴。
> - 组合分/组件分系数从硬编码移入 `core/scoring/weights.yaml`（`project_score` / `component_score` / `dimension_weights`）。
> - JSON 报告新增 `detector_status`（含 `dataReadiness` / `degradations` / `licenseStats`），并做 JSON 安全化——"没查"与"没问题"在交付物里可区分。
>
> **服务与数据**
> - 扫描状态/进度统一：新增 `service/scan_status.py`，主管线补齐 `progress`/`stage`，取消不再被 worker 的 `completed` 覆盖。
> - PostgreSQL 侧引入版本化迁移（`service/db_migrations.py` + `schema_migrations` 表，基线 v1 / 补列 v2 含回滚）。
> - Flyway V1–V22 **全部**有对应 `db/rollback/*.rollback.sql`（此前 V1/V2/V16–V22 缺失）。
> - 内部凭据声明的角色受白名单约束，可用 `OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR=0` 关闭提权；身份带 `auth_source=internal-token`。
> - 客户维度（V20–V22）、检查表评估、综合/客户报告均已落地。
>
> **部署与前端**
> - rulehub 端口收回回环（`127.0.0.1:8300`），凭据改为 **fail-closed**（漏配 `RULEHUB_ADMIN_TOKEN` / `RULEHUB_READER_TOKEN` 即拒绝启动）。
> - 前端：删除 3 个无路由死页；扫描提交失败不再"假装成功跳转"而是显式报错；CSV 导出失败可见；DT 控制台外链改由 `VITE_DTRACK_URL` 注入（不再硬编码 localhost）。
>
> **质量门禁（CI）**
> - `ci.yml` 的 python / frontend / java 三个作业已接上：ruff + pytest（覆盖率 ≥68%）、ESLint + `tsc --noEmit` + vitest 覆盖率阈值、mvn 单测 + **断言 Testcontainers 集成测试未被 skip**。
> - 本地等价命令见 [development-environment.md](./development-environment.md#4-ci-门禁githubworkflowsciyml)。
>
> **安全守卫**
> - `test_tenant_isolation_guard.py` 曾因硬编码旧机器路径而**空跑变绿**（一行 Java 都没检查）。已改为仓库相对路径，并新增"扫不到源码就失败"的用例；随后据此修掉 `AssetService` 两个相关子查询的跨租户计数问题（含参数顺序）。
>
> ### 仍存在的已知限制（2026-11-15）
>
> | 限制 | 说明 |
> |---|---|
> | IAST / Fuzzing | 仍未接真实工具链（Contrast/Pinpoint/AFL++）：有报告则解析，无报告时退化为内置启发式并**标注 heuristic + 记录降级原因**（不再谎称"已做运行时分析"） |
> | Java 测试层级 | 已有 Testcontainers 集成测试（真 MySQL + 真 Flyway，覆盖跨租户计数），但**无 Docker 的机器上自动 skip**；日常仍以 224 个纯单测为主 |
> | 前端质量门禁 | 已接入 ESLint 9（flat config）+ `tsc --noEmit` + 覆盖率阈值（50/42/40/52），`npm run verify` 一键跑；存量违规用 suppressions 基线抑制、新增即失败 |
> | 信创适配 | ARM64 构建配置已核对（多架构镜像 + TARGETARCH 分支 + CI 双平台），**缺国产 OS 真机验证**；安装脚本 2026-11-15 修掉 4 个致命缺陷，详见 [xinchuang-arm64-readiness.md](./xinchuang-arm64-readiness.md) |
> | AI 模型 | 需 GPU + 数据集微调后才实际生效；未微调时如实上报"不可用" |
> | misconfig 前端开关 | ~~界面未暴露~~ → 已完成：表单 → Java `ScanFlags` → `ScannerTaskRequest` → Python 全链路打通（跨语言一致性守卫会拦新开关漏接） |
>
> ---
>
> 以下为 2026-06-14 历史内容（**仅供追溯**）：

---

# 供应链安全风险评估软件项目当前状态（历史版本，2026-06-14）

> 更新日期：2026-06-14  
> 当前定位：从 OpenSCA 扫描器升级为"供应链安全风险评估项目交付系统"  
> 本文用于后续开发跟踪，覆盖当前架构、已完成功能、接口边界、测试状态与下一阶段重点。

---

## 1. 当前结论

项目已具备供应链安全风险评估软件的核心底座：扫描引擎、规则管线、外部检测引擎、报告、SBOM、合规检查、Web/API、认证、数据库适配和项目交付闭环均已形成可运行版本。

本轮深化后（含 Task #6-#16 技术开发方案补齐），系统新增了 AI 误报识别、固件分析、漏洞影响范围追溯、Webhook 自动扫描、私有仓库扫描、加密算法合规检测、AI 自动修复建议、多源情报采集、Celery 分布式任务队列、CI/CD 与监控、质量保障体系等 11 项能力。当前系统已从"基础平台雏形"进入"可支撑正式评估项目"的阶段。

---

## 2. 软件架构

```text
Web React + MUI
  -> API client / Bearer Token
FastAPI Service
  -> Auth/JWT/RBAC Scope
  -> Project/Tenant/Workspace APIs
  -> Scan Queue Worker
  -> Asset/SBOM/Finding/Report/Evidence APIs
Storage Adapter
  -> FileStorage(scan_results.json)
  -> PostgresStorage(DATABASE_URL)
ScanEngine
  -> OpenSCA Wrapper/Parser
  -> Pipeline Rules
  -> External Engines
  -> ResultMerger
  -> Scoring/Report/SBOM
```

### 核心模块

| 模块 | 当前状态 | 说明 |
|------|----------|------|
| 扫描引擎 | 可用 | OpenSCA 解析、规则管线、评分、报告生成 |
| 外部检测 | 已扩展 | Trivy/Semgrep/DepReach/OSV/Jelly/DAST/IAST/Fuzzing/Secret/Provenance |
| AI 能力 | 已具备 | 误报识别、修复建议、LLM 版本抽取、NLP 检测 |
| 固件分析 | 已具备 | 魔数检测 + binwalk 解包 + ELF 字符串指纹 |
| 漏洞追溯 | 已具备 | 跨项目组件→漏洞索引构建 |
| Webhook | 已具备 | GitLab/GitHub 事件解析 + HMAC 签名验证 |
| 私有仓库 | 已具备 | Nexus REST API + Artifactory AQL |
| 加密合规 | 已具备 | 11 条规则覆盖 MD5/DES/SHA1/RC4/ECB/弱 RSA 等 |
| 情报采集 | 已具备 | NVD API 2.0 + GitHub Advisory + OSV |
| 项目交付 | 已具备底座 | 项目、资产、供应商、SBOM、风险、复核、复测、证据包 |
| 多租户隔离 | 已具备底座 | tenant_id/workspace_id/project_id 贯穿 API、存储和扫描归档 |
| 认证授权 | 已具备底座 | JWT、PBKDF2、强制认证开关、scope 字段、项目成员 |
| 存储 | 双模式 | JSON 文件开发回退 + PostgreSQL 生产适配 |
| 任务队列 | 已具备 | Celery + Redis broker + Beat 定时调度 |
| 监控 | 已具备 | Prometheus + Grafana + ELK |
| CI/CD | 已具备 | GitHub Actions 完整流水线 |
| 前端 | 页面已成型 | Dashboard、资产、SBOM、风险、策略、报告等页面已有 |

---

## 3. 当前已完成能力

### 3.1 P0/P1 深化

| 能力 | 状态 | 已完成内容 |
|------|------|------------|
| 多租户/多项目隔离 | 已完成底座 | Tenant/Workspace API、项目 scope、列表过滤、写入校验 |
| 项目成员授权 | 已完成底座 | `/projects/{id}/members` 支持成员角色与权限记录 |
| 扫描归档上下文 | 已完成 | 扫描、资产、风险、SBOM、审计均写入 tenant/workspace/project |
| SBOM 对比 | 已完成 | `/sbom/compare?base=&target=` 输出 added/removed/changed/license_changed |
| 证据包导出 | 已完成 | `/projects/{id}/evidence/export` 输出 ZIP，含项目、扫描、风险、资产、SBOM、审计 |
| 风险复测 | 已完成 | `/findings/{id}/retest` 写入 retests、状态历史和审计 |
| 前端 API client | 已同步 | 新增租户、工作区、成员、SBOM 对比、证据包、复测调用 |
| 数据库脚本 | 已同步 | `scripts/init-db.sql` 增加租户、工作区、成员、复测、scope 字段 |

### 3.2 P2 限定范围

| 检测能力 | 状态 | 当前实现 |
|----------|------|----------|
| IAST | 已完成骨架 | 支持外部 JSON 报告接入；内置运行时调试配置检查 |
| Fuzzing | 已完成骨架 | 支持外部 JSON 报告接入；内置 fuzz target/语料缺失检查 |
| Secret 检测 | 已完成轻量引擎 | 正则检测 AWS key、私钥、GitHub token、通用 API key |
| Provenance 检查 | 已完成轻量引擎 | 检测 SLSA/in-toto/cosign 来源证明和 subject 绑定 |

---

## 4. 主要 API 状态

| 类别 | 端点 | 状态 |
|------|------|------|
| 认证 | `/auth/login`, `/auth/me` | 可用 |
| 租户 | `GET/POST /tenants` | 新增 |
| 工作区 | `GET/POST /workspaces` | 新增 |
| 项目 | `GET/POST/DELETE /projects` | 已增强 |
| 项目成员 | `GET/POST /projects/{id}/members` | 新增 |
| 证据包 | `GET /projects/{id}/evidence/export` | 新增 |
| 扫描 | `/scan`, `/scan/{id}`, cancel/retry | 已增强 |
| 资产 | `/assets` | 已增强 scope |
| 供应商 | `/suppliers` | 已增强 scope |
| SBOM | `/sbom`, `/sbom/{project}`, `/sbom/compare` | 已增强 |
| 风险 | `/findings`, status, review, retest | 已增强 |
| 报告 | `/reports`, `/reports/{id}/download` | 已增强 scope |
| AI 误报 | `/ai/false-positive`, `/ai/false-positive/batch` | 新增 |
| AI 修复 | `/fix/suggest`, `/fix/suggest/batch` | 新增 |
| 固件分析 | `/firmware/upload`, `/firmware/{task_id}` | 新增 |
| 漏洞追溯 | `/impact/vulnerability/{id}`, `/impact/component/{name}`, `/impact/project/{id}` | 新增 |
| Webhook | `/webhooks/register`, `/webhooks/gitlab`, `/webhooks/github` | 新增 |
| 私有仓库 | `/registry/scan`, `/registry/{task_id}` | 新增 |
| 加密合规 | `/crypto/scan`, `/crypto/result/{task_id}` | 新增 |
| 情报采集 | `/intel/collect`, `/intel/query/{cve_id}`, `/intel/status` | 新增 |

---

## 5. 数据模型新增字段

新增通用隔离字段：

- `tenant_id`
- `workspace_id`
- `project_id`

覆盖对象：

- 扫描任务
- 项目
- 资产
- 供应商
- SBOM 记录
- 风险发现
- 审计日志

新增业务表/存储集合：

- `tenants`
- `workspaces`
- `project_members`
- `finding_retests`

---

## 6. 当前测试与验证

新增/更新测试：

- `opensca_scanner/tests/test_service.py`
  - ScanRequest 新参数
  - 租户/工作区/项目成员 scope
  - SBOM 对比
  - 证据包 ZIP 导出
  - 风险复测
- `opensca_scanner/tests/test_extended_engines.py`
  - Secret/Provenance 引擎
  - IAST/Fuzzing 内置模式
  - ResultMerger 转换
- `tests/test_false_positive_detector.py` (9 个测试)
  - 规则启发式 + LogisticRegression 误报识别
- `tests/test_vulnerability_impact.py` (11 个测试)
  - 漏洞影响范围追溯
- `tests/test_webhook_handler.py` (15 个测试)
  - GitLab/GitHub Webhook 解析 + HMAC 验证
- `tests/test_private_registry.py` (23 个测试)
  - Nexus/Artifactory 私有仓库扫描
- `tests/test_crypto_detector.py` (22 个测试)
  - 11 条加密合规检测规则
- `tests/test_fix_suggestion.py` (17 个测试)
  - AI 修复建议 + 规则模板回退
- `tests/test_intel_collector.py` (17 个测试)
  - NVD/GitHub/OSV 情报采集
- `tests/test_integration.py` (9 个测试)
  - 多模块联动集成测试

总测试数量：708 后端 + 22 前端 = 730

待执行验证：

```bash
python -m py_compile opensca_scanner/opensca_scanner/service/schemas.py opensca_scanner/opensca_scanner/service/auth.py opensca_scanner/opensca_scanner/service/db.py opensca_scanner/opensca_scanner/service/fastapi_app.py opensca_scanner/opensca_scanner/cli/scan_engine.py
python -m pytest opensca_scanner/tests/test_service.py opensca_scanner/tests/test_extended_engines.py -q
npm run build
```

---

## 7. 已知限制

| 限制 | 影响 | 下一步 |
|------|------|--------|
| 权限矩阵仍偏轻量 | 项目成员已记录，但细粒度权限未覆盖全部动作 | 设计权限矩阵和前端管理页 |
| IAST/Fuzzing 为骨架 | 可接报告和做轻量检查，未接真实工具链 | 接 Contrast/Pinpoint/AFL++/libFuzzer |
| 证据包为 ZIP JSON | 可审计，但正式交付材料还需 DOCX/模板化 | 补 DOCX 报告和整改清单 |
| 前端 UI 未完整接新能力 | client 已有，新页面/按钮仍需补 | 补租户、成员、对比、证据包、复测 UI |
| 固件分析依赖 binwalk | 需系统安装 binwalk 工具 | Docker 镜像内预装 |
| AI 功能需 API Key | 误报/修复建议需 LLM API | 提供配置界面或环境变量 |

---

## 8. 下一阶段建议

### P0

1. 持久任务队列：Redis/Celery/RQ、运行中取消、并发上限、进度事件。
2. 登录页与权限矩阵：项目管理员、复核员、只读成员、租户管理员。
3. 复核工作台 UI：批量确认、误报、接受风险、整改派发、复测关闭。

### P1

1. DOCX/Word 正式报告：项目摘要、整改清单、复测结论、证据附件索引。
2. SBOM 文件上传与对比 UI：版本选择、差异表、许可证变化提示。
3. 供应商画像：供应商风险、黑名单策略、资质附件和组件关联。

### P2 限定后续

1. IAST 外部工具真实适配。
2. Fuzzing 容器化 PoC 与崩溃复现归档。
3. Secret/Provenance 规则增强和误报抑制。
