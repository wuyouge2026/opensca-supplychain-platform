# 决策：依赖清单取数主路径 与 能力口径边界（2026-09-25）

**状态**：已采纳（本文件即为对外口径的依据）
**背景**：与市面成熟产品的差距评估里，P0-3（SCA 主引擎）与 P1-12（DAST/IAST/模糊测试）都存在"**能力已实现但不可用 / 未接入**"的口径风险。这份决策把口径一次定清楚，避免"宣称与实现不一致"在采购环节被一票否决。

---

## 决定 1：依赖清单以 **trivy CycloneDX 依赖文档**为主路径

**现状问题**：核心 OpenSCA CLI 未接入真实二进制（容器内仅 7,463 B shim + Windows 二进制），扫描降级项如实报 `mock=true`；而"依赖类规则 0 产出"曾长期存在。

**决定**：把"**trivy `fs --format cyclonedx` 的依赖文档**"作为组件清单的**正式主路径**，不再把它当作对 OpenSCA CLI 的临时替代。

**理由**：
1. **已现场验证可用**：`scan_task 58` 同一靶子下，依赖清单在**规则之前**注入组件（日志：`依赖清单预注入组件：2 个（规则前）`），依赖类规则从 0 产出变为 `SOURCE_RISK ×2 / LICENSE_CHECK ×1 / LIFECYCLE-EOL ×1 / LIFECYCLE-ALPHA ×1`；
2. 依赖文档是**依赖清单本身**，与"目标是否有已知 CVE""上游是否限流"**无关**——比"从漏洞结果反推组件"更可靠；
3. trivy 已支持多生态锁文件解析，且其漏洞库可**随 libpack 离线分发**（本轮已实现"本地库优先"，`online` 下也不再依赖 `mirror.gcr.io` 可达）；
4. 不引入新的交付阻塞：接真实 OpenSCA CLI 属**外部交付问题（二进制授权/构建）**，不应继续阻塞产品可用性。

**配套约束**：
- 对外表述统一为：**"SCA 依赖解析由 trivy 负责（CycloneDX 依赖文档），OpenSCA CLI 为可选增强"**；
- 若后续接入真实 OpenSCA CLI，它作为**额外组件来源**合并（`backfill` 幂等，天然支持多来源），**不改变主路径**；
- 依赖类规则的产出前提是"组件清单非空"，因此**组件注入必须保持在 `pipeline.run` 之前**（已有顺序测试守护：`TestDependencyComponentInjection`）。

---

## 决定 2：DAST / IAST / 模糊测试的**能力边界**（对外口径）

**现状**：`core/engines/` 内 `dast_engine`（nuclei/ZAP，支持本地二进制与 Docker 双模式）、`iast_engine`（需 `tool_path` + `report_path`）、`fuzzing_engine`（需工具与语料）**均已实现**，但**平台侧无对应开关/接入通道**，实测 0 产出。

**决定**：
1. **不得**对外宣称"开箱即用的 DAST/IAST/模糊测试"；
2. 正确表述为：**"平台已内置引擎适配层，需接入外部工具（nuclei/ZAP 二进制或镜像、IAST 探针产物、模糊测试工具与语料）后方可使用"**；
3. DAST 为**下一步优先接入项**（引擎已具备二进制/镜像双模式，成本 8–15 人日）；IAST 与模糊测试需先定义探针回传契约与沙箱隔离策略。

---

## 决定 3：trivy 漏洞库**本地优先**（已实现）

**判据从"是否离线模式"改为"本地有没有库"**：`runtime_mode.trivy_cache_dir()` 在 `online` 下也会返回含 `db/trivy.db` 的 libpack `trivy/`，`TrivyEngine._prefer_local_db()` 据此追加 `--skip-db-update`。

**理由**：实测内网下 `mirror.gcr.io` 不可达会让 trivy 因"下载漏洞库失败"整条 FATAL、**完全没有输出**，而 libpack 里已有可用库却未被使用。原则：**模式判定 ≠ 数据可用性**。

**代价与边界**：需要更新漏洞库时，替换 libpack 包（或清空缓存目录）即可，不依赖扫描过程联网。

---

## 决定 4：数据就绪必须**显式可见**（已实现）

`report.detector_status.dataReadiness` 上报每个规则数据文件的「存在/体积/mtime」，未就绪时告警；**不做成 Finding**（会进评分与去重，把"引擎没数据"伪装成"项目有风险"）；**不让规则层感知 `is_offline()`**（online 但内网不通同样没数据）。

---

## 影响与后续

| 项 | 影响 |
|---|---|
| 对外材料/销售话术 | 需按决定 1/2 修订：SCA 主路径 = trivy；DAST/IAST/fuzzing 标注"需外部接入" |
| 后续接入真实 OpenSCA CLI | 不再作为 P0 阻塞项，降级为"可选增强" |
| 待补的工程项 | DAST 平台开关与镜像通道（P1-12）、SPDX SBOM 导出、EPSS/KEV 优先级、CI 原生集成 |

---

## 决定 5：SCM 接入的能力边界（2026-09-25 补充）

**背景**：差距清单里 P0-1（CI 集成）与 P1-6（自动修复 PR）都要 SCM 交互能力，此前口径模糊（"有 webhook"与"能操作 SCM"是两回事）。这里一次说清。

### 已具备（均在扫描器侧，含护栏）

| 能力 | 证据 |
|---|---|
| GitLab/GitHub 事件接收 | `POST /webhooks/gitlab`、`/webhooks/github`，**fail-closed 验签**（GitLab token / GitHub HMAC），未配密钥即 401、禁用即 403 |
| 真实 `git clone` | `clone_repo()`：`git clone --depth 1 --branch <branch>`，300s 超时 + 可读失败原因 |
| 出站 SSRF 护栏 + **内网白名单** | 默认只允许公网地址；内网 GitLab 需把主机名加进 `OPENSCA_ALLOWED_OUTBOUND_HOSTS`（`.env.example` 与 `docker-compose.yml` 已含该变量） |
| **Webhook 配置持久化（本次修复）** | 配置写入存储层 `configs` 区（FileStorage 落 JSON、PostgresStorage 落表），重启/多副本不丢；此前是进程内 dict，重启即丢且验签 fail-closed → 事件静默 401 |
| **私有仓库凭据（本次新增）** | `OPENSCA_SCM_TOKEN` / `OPENSCA_SCM_USERNAME`；令牌经 `GIT_CONFIG_*` 环境变量注入 `http.extraHeader`，**不进 argv、不落日志**；非 https 一律拒绝注入；`GIT_TERMINAL_PROMPT=0` + `credential.helper=` 置空 |

### 仍不具备（对外不得宣称）

- **无 SCM REST API 客户端** → 不能创建 PR/MR、不能发内联评论、不能回写 Check Run / Commit Status（这是 P0-1 深化与 P1-6 的共同前置）
- **无安装态授权**（GitHub App / GitLab OAuth）；凭据是**服务级单一令牌**，非按仓库粒度
- **自动修复 PR 未启用**：选型为开源 **Renovate**（仓库内已有 `scripts/set-renovate-token.ps1` 与 `RENOVATE_TOKEN` 约定，矩阵记为 "Renovate pending"），尚未完成"升级 → PR → 自动复测"闭环

### 一句话口径

**"能被 CI 事件触发扫描，并支持内网/私有仓库"** —— 但**尚不能反向操作 SCM**（无 PR/门禁回写）。

---

## 决定 6：Renovate 闭环（P1-6）的真实断点与可选路径（2026-09-25）

### 现状核查（均已核实，不是推测）

| 环节 | 状态 | 证据 |
|---|---|---|
| Renovate 策略 | ✅ **已成熟** | `renovate.json`：`vulnerabilityAlerts`（随时提 PR、priority 10、security 标签）、patch/minor 合并成组、major 逐个评审、`lockFileMaintenance` 月维护、`prHourlyLimit=2`/`prConcurrentLimit=5`、schedule 周一 6 点前 |
| Token 与运行脚本 | ✅ 已具备 | `scripts/set-renovate-token.ps1`：`Read-Host -AsSecureString` 读 PAT、只改 `.env` 的 `RENOVATE_TOKEN` 行、支持 `-Clear` 与 `-DryRun`（`--dry-run=lookup`） |
| 触发器 | ✅ 已打通 | PR/MR 事件已被解析（GitHub `pull_request`、GitLab `Merge Request Hook` → `source_branch`），会 clone 该分支并创建扫描 |
| 扫描身份 | ✅ 已具备 | webhook 扫描记录含 `webhook_info{repo_url, branch, commit_id, commit_message}`、`source="webhook"` |
| **结果回流平台** | ❌ **断点** | webhook 处理器只调扫描器内部的 `_enqueue_scan()`，**从不回调 Java**；因此 CI 触发扫描的 findings **不进平台库** → 风险中心/报告/门禁/复测全都看不到 |
| 自动修复判定 | ❌ 依赖上一条 | 复测是**手动** `createRetestTask(sourceTaskId)`；无"同仓库同分支连续扫描"的自动比对 |

### 结论：闭环断在"平台不感知 CI 触发的扫描"，而不是断在 Renovate

所以 **P1-6 的剩余工作 = 让 CI 触发的扫描进入平台主链路**，Renovate 只负责把 PR 开出来。

### 两条可选路径

| 路径 | 做法 | 代价 / 取舍 |
|---|---|---|
| **A（推荐）** | 新增"按仓库扫描"契约：Java `POST /api/scans` 接受 `repoUrl` + `branch`（平台不需要拿到代码，由扫描器 clone），扫描器执行后**照常回调 Java**（复用既有 `callback` 链路）→ findings 落库、报告、门禁、复测联动全部复用 | 需一次跨服务契约变更 + Java 侧字段与落库；收益是"CI 结果进平台、PR 可门禁、升级后自动复测"一次到位 |
| **B（小改但价值有限）** | 仅在扫描器侧把 webhook 扫描与同 repo+branch 的历史扫描比对，直接给出"已修复/仍存在"结论 | 无跨服务改动，但**平台页面看不到**，无法参与风险中心与报告——只适合作为 CI 日志级的校验 |

**当前决定**：先不做未经确认的跨服务契约变更；路径 A 待产品/接口确认后实施（需明确：仓库扫描的租户归属、并发与配额、以及 PR 分支扫描是否计入项目风险统计）。

### 口径（对外）

- 可以说：**"CI / 代码仓库事件能触发扫描（含内网与私有仓库）；Renovate 策略已就绪"**
- 不可说：**"升级 PR 合并后自动判定修复闭环"** —— 结果尚未回流平台，复测仍需手动发起

---

## 决定 7：仓库扫描的治理口径（建议默认值，待确认）

**背景**：路径 A 让平台能下发"按仓库扫描"（CI/PR 触发），并已跑通"扫描 → 落库 → 自动复测"。但放量前必须定三件事，否则 CI 常态触发会带来数据与配额问题。以下为**建议默认值**（标注 `待确认`），确认后即按此实施，无需再改代码结构。

| # | 口径 | 建议默认 | 理由 | 状态 |
|---|---|---|---|---|
| 1 | **租户归属** | 由发起方显式指定 `projectId`（CI 用服务账号 + 该项目）；**未指定则拒绝**，不落到默认租户 | 扫描结果会进风险中心与报告，归属错了等于把 A 团队的漏洞算到 B 团队；`CreateRepoScanRequest.repoUrl` 必填、`projectId` 建议同样必填 | 待确认 |
| 2 | **并发配额** | 每项目同时运行的仓库扫描 ≤ 2；平台级并发沿用 `MAX_CONCURRENT_WEBHOOK_SCANS`（现默认 5） | CI 在多人推送时会瞬时打满扫描器；先给保守值，按实测调 | 待确认 |
| 3 | **PR 分支是否计入项目风险统计** | **默认不计入**（`branch != 默认分支` 的扫描结果标记为"预览"，只出报告与门禁，不进风险中心汇总） | PR 分支是"待合并状态"，混进项目风险分会让指标随 PR 开闭抖动；复测联动仍可用（按 repo+branch 匹配） | 待确认 |
| 4 | 自动复测的适用范围 | 仅仓库扫描（同 repo + 同 branch 的上一次 COMPLETED 扫描），手动上传扫描不参与 | 手动扫描没有稳定的仓库身份，自动复测会张冠李戴（已实现并实测） | ✅ 已实现 |
| 5 | 扫描失败/降级是否阻断 PR 门禁 | 扫描 **FAILED** 或存在**降级项**时，门禁按"不通过"处理（宁可拦住，也不给假绿） | 与"0 条≠没风险"同一原则；CI 模板已输出降级项，需在门禁逻辑里一并判定 | 待确认 |

### 落地方式（确认后）

- 口径 1/2/5 均可只在**平台侧**实现（计划与准入判定），不触碰扫描器契约；
- 口径 3 需要一处"预览扫描"标记 + 风险中心查询过滤（约 1–2 人日）；
- 口径 4 已完成（`FindingService.bindRetestsToScan` + `ScanService.autoBindRetestsForRepoScan`）。

---

## Renovate 启用清单（A1，需你提供 PAT）

| 步 | 命令/动作 | 说明 |
|---|---|---|
| 1 | `pwsh -File scripts/set-renovate-token.ps1` | 交互式读入 PAT（不回显、只改 `.env` 的 `RENOVATE_TOKEN` 行）；GitHub 用 `github_pat_*` 或 `ghp_*`；**GitLab 自建**需改为对应 token 并调整 Renovate 侧 `platform` 配置 |
| 2 | `pwsh -File scripts/set-renovate-token.ps1 -DryRun` | 空跑校验（`--dry-run=lookup`：只查询、不建 PR），确认策略与权限正确 |
| 3 | 正式运行 Renovate（容器/定时任务） | 首次会按 `renovate.json` 拉取依赖并**开升级 PR**；本机需能拉 Renovate 镜像（或内网镜像） |
| 4 | 平台侧验证闭环 | Renovate 的升级 PR 落到仓库 → 若已配置 PR webhook，平台会自动扫描该分支；合并到默认分支后再扫一次即触发**自动复测**（finding 自动置 FIXED / 仍存在） |
| 5 | 门禁（可选） | 若要"升级 PR 未过安全门禁则不许合并"，需接 PR 内联注释 / Commit Status（见差距清单 B1，尚未实现） |

**当前状态**：策略文件与 token 脚本已就绪（`renovate.json` 含 vulnerabilityAlerts 随时提 PR、patch/minor 合并、major 逐个、锁文件月维护）；**只差第 1–3 步的凭据与联网**。

---

### 决定 7 实施状态（2026-09-25 落地）

| 口径 | 实施位置 | 状态 |
|---|---|---|
| 1 租户归属：必须指定 `projectId` | `ScanService.createRepoTask` 入口校验（缺失即 400） | ✅ 已实现 + 用例 |
| 2 并发配额：每项目仓库扫描 ≤ 2 | `ScanService.requireRepoScanQuota`（只统计 `dispatch_json.repoUrl` 非空且状态 QUEUED/RUNNING；超限 **429** + 可读消息） | ✅ 已实现 + 用例 |
| 3 PR 分支不计入风险统计 | 请求新增 `preview`（由 CI 按事件类型传，平台不猜默认分支）；`ScanService.markPreviewIfNeeded` 写入 `dispatch_json.preview`；`FindingService` 的**列表与统计**默认排除预览（`PREVIEW_EXCLUDE_SQL`），**显式按 scanTaskId 查看某次扫描时不过滤** | ✅ 已实现（列表/统计；UI 角标待补） |
| 4 自动复测仅限仓库扫描 | `FindingService.bindRetestsToScan` + `ScanService.autoBindRetestsForRepoScan` | ✅ 早已实现（端到端验证过） |
| 5 FAILED / 降级 → 门禁不通过 | `ci/gitlab-ci.opensca.yml` + `ci/github-actions.opensca.yml`：有降级项即 exit 1，可用 `OPENSCA_ALLOW_DEGRADED=true` 显式放行；`FAIL_LEVEL=None` 视为整体放弃门禁、不拦 | ✅ 已实现 |

**未做的补充（记录为后续）**：
- 风险列表 UI 上的「预览」角标与筛选开关（当前只有后端过滤；按 scanTaskId 查看扫描详情时仍可见全部发现）；
- 口径 2 的配额值目前是常量（`MAX_REPO_SCANS_PER_PROJECT = 2`），若需按项目配置再抽到配置项。
