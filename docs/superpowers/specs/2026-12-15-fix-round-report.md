# 逐项修复报告（P0-1 → P2）

日期：2026-12-15
起点：`2ad109f2`（全流程能力判定）→ 终点：`3b0c41a2`
范围：按《全流程能力判定》建议顺序修复 P0 四项 + P1 四项 + P2 生产面

---

## 状态总览

| # | 项 | 提交 | 现场验证 |
|---|---|---|---|
| P0-1 | 客户级检查表 NPE（Long→long 拆箱） | `f73eacdc` | ✅ 作业 10 `autofill` 500→**200**（回填 5 条） |
| P0-1b | 客户级报告聚合（跨客户项目） | `bbb680a6` | ✅ 作业 10 `report` **200**（reportId=646，docx 41,202B） |
| P0-2 | 前端断链：绑扫描 UI/资产建档/删 BatchScan/复核入口 | `6c5e0598` | ✅ dist 含新文案，BatchScan 已删 |
| P0-3 | 复测引擎覆盖闸门 | `14391d79` + `6b04884f` | ✅ 扫描 123 summary 含 `engine_coverage`；复测 16 判 `STILL_PRESENT` |
| P0-4 | 恢复 ScanTaskReaper | `b3b554c2` | ✅ 探针：扫描 125→FAILED、复测 17→FAILED/UNKNOWN、finding 2835 还原 OPEN |
| P1-1 | 资产模型补字段 + 聚合修正（V31） | `70c07d15`/`14c84232`/`a122226f`/`e3ebdd93` | ✅ V31 已应用；资产 178 显示 4 = 实际关联 4（不再跨项目串算） |
| P1-2 | 整改实体 + 看板口径（V32） | `1dd891f0` + `9d1dc4e7` | ✅ 看板 compliance_rate=4.0/fix_rate=3.0（CONFIRMED 已排除）；整改创建 200/非法策略 400 |
| P1-3 | 管理评估生命周期 + 证据上传（V33） | `10d7c3df` | ✅ SUBMITTED 写入 409、review/reopen 状态机、证据上传→列表→下载全通 |
| P1-4 | 三个空转开关诚实回报 + UI 覆盖展示 | `16bd2231` + `734ca650` | ✅ 未运行阶段带具体中文原因；扫描结果页新增「引擎覆盖」 |
| P2-A | 审计补认证事件 + prometheus + LICENSE | `25e414a5` | ✅ `/actuator/prometheus` 200；`AUTH_LOGIN_SUCCESS/FAILED` 入库 |
| P2-B | 备份加固 + TLS/恢复/监控 runbook | `7a0fa5ad` | ⚠️ 脚本内容校验通过；真实恢复/TLS 运行未验（受环境约束） |
| P2-B2 | nginx 屏蔽 `/actuator/**` | `c63f5abb` | ✅ 前门 404 / 直连 200 |
| P2-C | 管理面租户化 | `3b0c41a2` | ✅ 用户列表 7 条全部租户 1；跨租户 404（单测 9 例） |

**门禁**：后端 **869 run / 0 failures / 4 skipped**；前端 **68 文件 / 549 用例**；扫描器 **2021 passed / 1 skipped**。
迁移 **V31/V32/V33 已应用**（含回滚文件）。全部容器 healthy。`本地=远端=3b0c41a2`。

---

## 关键修复的实证

### P0-1 客户级评估复活（阻断 → 可用）
```
POST /api/checklist/assessments/10/autofill  500 → 200（"filled":5, "skippedCount":4）
POST /api/checklist/assessments/10/report    500 → 200（reportId=646, docx 41,202 bytes）
对照：项目级作业 7 两个接口保持 200/200（无回归）
```
根因链：`EnginePayload.projectId` 原始类型 `long` ← `AssessmentRow.projectId()` 可空 → 拆箱 NPE（`ChecklistAssessmentService:804`）；修完拆箱后报告缺 5 个根键（`t6/vulns/risk_distribution/top_risks/evidence`），因为客户级没有项目扫描；随后实现**客户级聚合**（客户下每个项目最新一次 COMPLETED 扫描，三重 tenant 限定）并补空态占位。

### P0-4 reaper 现场收口（造探针验证）
```
探针：scan_task 125 (RUNNING, updated_at=2h前) + finding_retest 17 (RUNNING) + finding 2835=RETESTING
180s 后：
  scan_task 125 → FAILED（"扫描任务长时间无进展（超过 30 分钟），已自动标记失败…"）
  finding_retest 17 → FAILED / UNKNOWN，comment 追加 "[扫描任务超时，已自动判定失败]"
  finding 2835 → OPEN（从 RETESTING 还原）
  审计：SCAN_TIMEOUT_REAP + RETEST_TIMEOUT_REAP 两条齐全
```

### P0-3 复测闸门
- 扫描器回报：`summary.engine_coverage` 每阶段 `{stage, ran, findings, error}`（任务 123 实测含未启用阶段 `ran:false, error:"未启用"`）
- 闸门：发现仍在 → `STILL_PRESENT`；发现消失但引擎未运行/无覆盖/无归属 → `INCONCLUSIVE`（还原 previous_status + 审计）；只有归属引擎 `ran=true` 且无 error 才判 `FIXED`
- 现场：复测 16 → `DONE STILL_PRESENT`（provenance 引擎 ran=true 且发现仍在，正常路径）
- `INCONCLUSIVE` 路径由 17 条单测覆盖（现场难造「引擎未运行且发现消失」组合）

### P1-1 资产聚合修正
```sql
-- 之前：把租户内同名组件的漏洞全算给每个资产
WHERE f.component_name = a.name AND f.project_id IN (该租户全部项目)
-- 之后：只算真正属于该资产的（主键 asset_id，兼容历史未关联按项目+名）
WHERE (f.asset_id = a.id OR (f.asset_id IS NULL AND f.project_id = a.project_id AND f.component_name = a.name))
  AND f.project_id IN (租户项目)
```
实测：资产 178 `vulns=4`，`finding WHERE asset_id=178` 也是 4。

### P1-2 看板口径
`compliance_rate` 从「FIXED/CONFIRMED/FALSE_POSITIVE/WONT_FIX」改为仅「FIXED/FALSE_POSITIVE/WONT_FIX」（大小写不敏感），新增 `fix_rate`；修复后看板 `compliance_rate=4.0, fix_rate=3.0`。顺带修了 Copilot `reviewStatus` 把只剩 CONFIRMED 说成已处置的口径。

### P1-3 生命周期与证据
```
DRAFT --submit--> SUBMITTED --review--> REVIEWED --lock--> LOCKED；REVIEWED/LOCKED --reopen--> DRAFT
实测：DRAFT 直接 lock → 409（"允许: SUBMITTED"）
      SUBMITTED 写应答/autofill → 409（"仅 DRAFT 可编辑；如需修改请先重开为 DRAFT"）
      review 200（rowVersion 2）→ reopen 200（rowVersion 3）→ autofill 200
      证据：上传 200（对象键 checklist-evidence/1/7/…txt）、列表 1 条、下载 42 bytes 与原件一致
```
新增权限 `checklist:manage`（V33，ADMIN/USER 授予）。

### P1-4 空转开关诚实化
- `activityCheck` 无快照/无 token → `ran=false` + 具体原因；`GITHUB_TOKEN` 设置后启用 API
- `containerCheck` 无 Dockerfile → `ran=false` + 原因
- `versionPolicy` 规则加载即 `ran=true`，0 命中加 note（不破坏 Spring 覆盖模型）
- 前端扫描结果页新增「引擎覆盖」卡（已运行 N 条 / 未启用 / 未运行 + 原因）

---

## 新增能力（面向「全流程服务」）

| 能力 | 落点 |
|---|---|
| 整改计划实体（策略/责任人/期限/状态机/验证备注/逾期统计） | `remediation_plan`（V32）、`/api/remediation-plans`、前端「整改计划」页 |
| 管理评估生命周期 + 证据文件上传/下载（20MB、SHA-256、MinIO） | `checklist_assessment` 状态机、`/api/checklist/assessments/{id}/evidence*` |
| 资产类型/关键度/负责人 | `asset`（V31）、`/api/assets`、资产中心 UI |
| 审计事件：登录成功/失败、扫描创建、报告下载 | `AuditService` + `AuthService`/`ScanService`/`ReportService` |
| 监控指标出口 | `/actuator/prometheus`（前门 nginx 404，Prometheus 内网直连） |
| 交付文档 | `LICENSE`（Apache-2.0）、`docs/ops/{backup-restore,tls,delivery-readiness}.md` |

---

## 仍未解决（诚实清单）

**扫描器内容质量（需数据源/工具，非本轮范围）**
- `cnVuln` 内置库仅 7 条（demo）；`secretScan` 仅 4 条正则；`provenanceCheck` 只查文件名存在性；`codeClone` 563/749 条是 YAML 许可头误报；SPDX 导出为死代码；离线 semgrep 规则未接入

**评估交付**
- 报告里「风险登记/处置计划/优先级」仍是 `未填写` 占位，未接 `remediation_plan`（API 已备）
- 客户级 facts 仍是全扫描并集（V20 口径）；`t7.sbom_format` 客户级仍为「—」

**平台/运营**
- 审计：无 `tenant_id`、归档 `DELETE` 未加固；权限矩阵/系统配置/模型工具仍平台级（任一 ADMIN 可全局操作）；缺租户/工作区管理 API；JWT 租户/角色为登录时快照
- 备份：按用户要求 **Daily-Backup 仍为 Disabled**；脚本已加固但真实恢复与 TLS 未演练；备份在同盘明文、无异地
- 前端：资产筛选未加、整改计划 finding/asset 选择器省略、无检查表解绑（后端无该接口）
- 数据：`perf-scale-10k`（项目 64，1 万条）仍在库中，待确认清理

---

## 复现/验证命令

```powershell
# 客户级评估
POST /api/checklist/assessments/10/autofill   # 200
POST /api/checklist/assessments/10/report     # 200

# 复测闸门入口（引擎覆盖）
GET  /api/scans/123                           # summary.engine_coverage

# 整改计划
GET  /api/remediation-plans?projectId=50
POST /api/remediation-plans/{id}/status

# 生命周期
POST /api/checklist/assessments/7/submit
POST /api/checklist/assessments/7/review
POST /api/checklist/assessments/7/reopen

# 监控（直连 / 前门）
http://127.0.0.1:9000/actuator/prometheus     # 200
http://127.0.0.1/actuator/prometheus          # 404
```
