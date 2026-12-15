# 全流程供应链安全风险评估服务——能力判定

日期：2026-12-15
依据：4 份并行只读审计（后端主链路 / 扫描器引擎 / 前端覆盖 / 生产可用性）+ 本轮实测复核
分支：`83144469`（master，工作区干净）

---

## 一、直接结论

| 交付形态 | 判定 | 依据 |
|---|---|---|
| **单客户内网独立部署，以「项目」为评估单元** | ✅ **可以支撑** | 扫描→发现→复核→复测→整改草稿→报告全链路已实测跑通，见第三节 |
| 以「客户」为整体评估单元（客户级汇总报告） | ❌ **当前不可用** | 客户级检查表作业 `autofill`/`report` 必 500（NPE，已实证复现） |
| 多租户 SaaS 对外营业 | ❌ **不可行** | 管理面无租户维度、审计缺认证事件、无 SLA/DPA/LICENSE、HTTP 明文 |
| 可信的「已修复」结论 | ⚠️ **有条件** | 复测无引擎覆盖度闸门，引擎静默跳过会误判 FIXED |

一句话：**它现在是一套能跑通的项目级评估工具，还不是一套可对外交付的客户级评估服务。**

---

## 二、逐环节能力矩阵

| 环节 | 状态 | 关键缺口（证据） |
|---|---|---|
| 客户 → 项目 | ⚠️ 可用但残缺 | 客户 CRUD 齐；项目**只有 GET/POST，无 PUT/DELETE**（`ProjectController.java:24-38`）→ 不能改绑客户、不能删除；`code` 跨租户全局唯一 |
| 项目 → 资产 | ❌ 语义不符 | `asset` 存的是**组件**（name/version/purl/license），无类型/关键度/负责人/`tenant_id`；`finding.asset_id` **92.7% 为空**（10,824/11,677）；资产漏洞数按「同租户同名」串算（同一 log4j-core 显示 63，真实 17/11/35） |
| 技术评估 | ✅ 已实测 | 76 次 COMPLETED 扫描、11,677 条发现、VEX/复测两种结论都有真实数据；缺：临时扫描详情 404、回调无终态守卫、`sbom_record` 非幂等 |
| 管理评估 | ❌ 项目级可用 / 客户级必崩 | 客户级 `project_id=NULL` → `Long→long` 拆箱 **NPE/500**（`ChecklistAssessmentService.java:804`，已实测）；`list()` INNER JOIN 隐藏 CUSTOMER 作业（`:211`）；**无提交/复核/锁定/重开**；`checklist_evidence` **0 行** |
| 整改与防护 | ❌ 无实体 | 只有 AI 草稿（个人所有、零回写）+ finding 状态；报告「风险登记/处置计划/优先级」是 `未填写` 占位；看板 `compliance_rate` 把 CONFIRMED 算作完成 |
| 报告 | ✅ 单项目 / ❌ 客户级 | 标准(json279/html55/pdf2)、综合、检查表都能出；客户级报告因管理评估 500 永远降级为纯技术汇总 |

---

## 三、已实测跑通的（这些不是"代码存在"，是本轮真跑过）

- 上传制品扫描 → 发现入库 → 复核 → **复测判定 FIXED**（finding 2506，任务 114/116）
- **仓库扫描全链路**：clone → 扫描 → 落库 → 同仓库同分支自动复测 → 判定 FIXED（项目 63，5 次扫描，审计 `RETEST_RESOLVED`）
- **标准报告 PDF 真实产出**：219,831 bytes，`%PDF-1.4`（新镜像零手工步骤）
- 等保 71 控制项 / 211 测评项，4 套基线可切，1 万条发现下合规检查 201ms
- 统一风险评分 + 历史快照（V29）、客户只读门户（V28）、服务端分页/统计
- Copilot 21 个只读工具 + 7 个写动作（提案→确认→审计 `source:copilot`）
- 前端 64 文件 / 516 用例、后端 751 run / 0 failures、扫描器 2019 用例 / 145 文件
- **数据规模**：1 万条 finding 下分页/统计/评分/合规全部 < 350ms，深分页无劣化

---

## 四、阻断级缺陷（上真客户前必须清）

### B1. 客户级管理评估必 500（已实证复现）
```
POST /api/checklist/assessments/10/autofill  → 500
POST /api/checklist/assessments/10/report    → 500
 java.lang.NullPointerException: Cannot invoke "java.lang.Long.longValue()"
   at ChecklistAssessmentService.assembleEnginePayload(ChecklistAssessmentService.java:804)
对照：项目级作业 7 同一接口 → 200（自动回填 9 条）
```
根因：`EnginePayload` 声明 `long projectId`（`:774`）、`ChecklistEngineClient.autofill(long ...)`（`:130`），而 `AssessmentRow.projectId()` 是可空 `Long`。**这是「客户维度」整条链断掉的根因**，且是 1 处类型修正的量级。

### B2. 资产链无数据基础
资产=组件而非信息系统，92.7% 风险未关联资产，资产页漏洞数按名跨项目聚合。**「围绕资产做评估」这一步目前名不副实**——做不了资产级风险排序与重要性加权。

### B3. 整改闭环无实体
没有整改计划/责任人/期限/措施记录/验证。「整改了多少」只能靠 finding 状态反推，且看板口径把 CONFIRMED（已确认漏洞）算成合规完成。

### B4. 扫描生命周期无兜底
`ScanTaskReaper` 在 `afc84ac3` 被删后未恢复（`V17:9`、`CopilotTools.java:684` 仍宣称存在，库里还留着它写的 5,076 分钟超时文案）。回调单次无重试、重复回调可清空 `report_object_keys_json`、`pollScannerStatus` 是死代码。**扫描卡住只能人工介入**。

### B5. 管理评估无生命周期 + 无证据材料
`submitted_at/reviewed_at/locked_at` 从不写入，4/4 作业停在 DRAFT；`checklist_evidence` 0 行 → 佐证材料无处上传。**「管理评估」无法留下评审痕迹**。

### B6. 复测可能误判 FIXED
`resolveRetestsForScan`（`FindingService.java:507-542`）只做「新扫描里有没有同一问题」，**不校验该引擎这次是否真的跑了**。叠加扫描器侧 3 个开关永远 0 条（见下），引擎静默跳过 ⇒ 整类发现被判 FIXED。
（细分：`sameIssue` 匹配键本身是稳的——密钥类有 `ruleId`，87 条空 ruleId 的标题由组件名+固定后缀构成、不含临时路径，本轮已核对。）

### B7. 前端三处断链（管理员在 UI 上走不通）
| 断点 | 证据 |
|---|---|
| 检查表作业**无法绑扫描** → 报告按钮永久禁用 | `bindChecklistScan` 定义于 `client.js:525`，页面/组件调用 **0 次**；`AssessmentDetail.jsx:173` `canGenerate={Boolean(assessment?.scans?.length)}` |
| **资产只能"扫出来"，不能建档** | `AssetCenter.jsx` 仅 `fetchAssets`；`upsertAsset/deleteAsset` 无人调用；后端 `AssetController.java:36-52` + `asset:edit` 齐备 |
| **`BatchScan` 是假页面** | `BatchScan.jsx:81-87` 用 `setTimeout` + `Math.random()` 造分数/组件数/发现数，**零 API 调用**，却被 `ScanCenter.jsx` 作为 Tab 暴露 |
| `/reviews/:reviewId` 死路由 | 唯一带「发起复测」的复核页无任何入口（`ReviewCenter.jsx:96,113` 都跳 `/risks`） |
| 仓库地址扫描仅 API | `POST /api/scans/repo` 前端无封装（本轮 E2E 全靠脚本） |

### B8. 扫描器「能开但永远 0 条」的三个开关
| flag | 实测 |
|---|---|
| `versionPolicy` | 默认开启、规则表**实库 0 条**、锁文件场景前置不成立 |
| `containerCheck` | 只在 `component.paths` 找 Dockerfile → 16 次开启、**0 条** |
| `activityCheck` | `activity-snapshot.json` **缺失** + GITHUB_TOKEN 空 → 16 次开启、**0 条** |

另有：`cnVuln` 内置库仅 **7 条**（却对外呈现 CN 漏洞检测能力）、`secretScan` 仅 **4 条正则**、`provenanceCheck` 只查文件名存在性（恒发一条 medium）、`codeClone` 749 条里 563 条是 YAML 许可头误报、SPDX 导出是死代码。

### B9. 生产交付面（按风险排序）
| 项 | 等级 | 说明 |
|---|---|---|
| 管理面无租户维度 | **阻断（架构性）** | `UserAdminService.list()` 无 `tenant` 过滤（`:56-61`）、`UPDATE sys_user ... WHERE id=?`（`:345`）；当前仅 2 租户且第二租户 0 用户，**尚未可被利用**，但一开第二租户管理员即成跨租户接管通道 |
| 备份已停 | **阻断** | 12-15 备份 `exit 1: not enough space`、留下 1.59GB 截断包；计划任务按你要求已 Disabled；MinIO 5.6GB 客户源码无可恢复副本、无恢复演练 |
| 审计不足 | 高 | 无登录/失败登录、无「发起扫描」、下载不审计；有运行时总开关；90 天 `DELETE` 搬冷表；无 `tenant_id`、无导出 |
| 明文 HTTP | 高 | `nginx.conf:17-26` TLS 全注释，仅 80 端口 |
| 无 LICENSE / SLA / DPA / 保留期 | 高 | README 声称 Apache-2.0 但仓库无 LICENSE 文件 |
| LLM 默认外发 | 高 | 默认 `api.deepseek.com` 且 `llm_anonymize_paths=false`（客户源码路径可能外发） |
| JWT 无吊销 | 中 | 无 logout、不复查 `enabled`、24h 有效 |
| 无监控 | 中 | `/actuator/prometheus` 404、无监控容器、无资源限制/日志轮转 |

---

## 五、修复优先级（建议按此顺序，每项都有明确验收）

| 优先级 | 项 | 量级 |
|---|---|---|
| **P0-1** | B1 客户级 `Long→long` 拆箱（含 `EnginePayload`、`autofill`、`generateReport` 全线） | 小，1 处类型 + 空值分支 + 测试 |
| **P0-2** | B7 绑扫描 UI + 资产建档 UI + 删除 `BatchScan` 假页面 | 中，纯前端 |
| **P0-3** | B6 复测引擎覆盖度闸门（扫描器回报每引擎是否真跑；未跑则该类不断言 FIXED） | 中，跨前后端 |
| **P0-4** | B4 `ScanTaskReaper` 恢复（卡住任务超时判失败 + 复测收口） | 中，后端 |
| **P1-1** | B2 资产模型：补 `asset_type/criticality/owner/tenant_id`、扫描回填 `asset_id`、资产页按项目聚合 | 大，需迁移 |
| **P1-2** | B3 整改实体（计划/责任人/期限/措施/验证）+ 修正看板口径 | 大，需迁移 |
| **P1-3** | B5 管理评估生命周期（提交/复核/锁定）+ 证据上传 | 中 |
| **P1-4** | B8 三个空转开关：要么补齐数据源，要么在 UI 明确标注「需配置」 | 中 |
| **P2** | B9 生产面：备份恢复策略与演练、审计补认证事件、TLS、LICENSE/DPA、监控 | 中 |
| **P2** | 管理面租户化（真正多租户营业前必须） | 大 |

---

## 六、附：四份原始审计

- [业务主链路后端](2026-12-15-audit-backend-flow.md)
- [扫描器引擎](2026-12-15-audit-scanner.md)
- [前端覆盖](2026-12-15-audit-frontend.md)
- [生产可用性](2026-12-15-audit-production.md)
