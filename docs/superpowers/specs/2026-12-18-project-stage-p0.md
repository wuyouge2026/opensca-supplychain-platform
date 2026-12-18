# ProjectStage 编排层 P0（2026-12-18）

来源：`docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md` §三 P0 ——
「ProjectStage 编排层：`project_stage` 表 + 建项目自动实例化七阶段（状态/负责人/门禁结论）+
项目详情『评估阶段』时间线视图」。本切片只做**骨架**：实体 + 自动实例化 + 状态模型 + 读 API +
时间线视图；阶段门禁自动判定（准入/准出数据驱动）与项目状态六态流转是 P1，明确不在本切片。

## 一、数据模型（V37）

`spring-api/src/main/resources/db/migration/V37__project_stage.sql`，回滚
`db/rollback/V37__project_stage.rollback.sql`（手工执行）。

| 列 | 口径 |
|---|---|
| id BIGINT PK AUTO_INCREMENT | |
| tenant_id BIGINT NOT NULL | 租户直落列，列表/推进按它过滤（V32 整改计划口径） |
| project_id BIGINT NOT NULL | uk_stage 的一半；**不建 project 外键**（V29/V31/V32 风格：阶段实例是过程留痕，项目删除后仍可审计，归属正确性由服务层按 tenant_id+project_id 校验） |
| stage_no INT NOT NULL | 1..7 固定顺序 |
| stage_key VARCHAR(32) NOT NULL | 7 个固定键：`asset_intake` / `auto_scan` / `dep_governance` / `sbom_transparency` / `risk_grading` / `closed_loop` / `trusted_verify` |
| stage_name VARCHAR(100) NOT NULL | 中文名，实例化时服务层写入（资产接入/自动化检测/依赖治理/SBOM 透明化/风险定级/闭环处置/可信验证） |
| status VARCHAR(16) NOT NULL DEFAULT 'PENDING' | P0 四态：PENDING / IN_PROGRESS / COMPLETED / BLOCKED。门禁结论列与六态流转（草稿/进行中/待整改/待验证/已闭环/已归档）是 P1 字段，本迁移不建 |
| owner VARCHAR(120) NULL | 阶段负责人 |
| note VARCHAR(500) NULL | 阶段备注 |
| started_at / completed_at TIMESTAMP NULL | 服务层写：started_at 只在首次进入 IN_PROGRESS 写；completed_at 只在 COMPLETED 写 |
| created_at / updated_at | 行时间戳 |

索引：`UNIQUE KEY uk_stage (project_id, stage_no)`（一项目一阶段恰一行，幂等兜底）、
`KEY idx_stage_tenant (tenant_id)`、`KEY idx_stage_project (project_id)`。

## 二、实例化

- **建项目自动实例化**：`ProjectService.createProject` 在插入项目行后调用
  `ProjectStageService.ensureStages(projectId)`。7 行一条参数化批量 INSERT；阶段 1 自动开始
  （IN_PROGRESS + started_at=now），其余 PENDING。审计 `PROJECT_STAGE_INSTANTIATED`。
- **失败不阻断建项目**：`instantiateStagesQuietly` 吞 RuntimeException 记 warn——阶段编排是
  过程增强，不是项目存在的准入条件；失败的后果只是新项目暂时看不到时间线，列表端点会惰性补齐。
- **存量项目惰性补齐**：`GET /projects/{id}/stages` 在 0 行时先 `ensureStages` 再读回——
  V37 之前创建的项目首次打开时间线即补齐，无需数据回填脚本。
- **幂等**：先 COUNT（tenant+project），>0 直接返回；并发撞 `uk_stage` 以已存在行为准。

## 三、读 API 与状态推进

### GET `/api/projects/{projectId}/stages`

```json
{
  "projectId": 42,
  "projectName": "演示项目",
  "items": [
    { "stageNo": 1, "stageKey": "asset_intake", "stageName": "资产接入",
      "status": "IN_PROGRESS", "owner": null, "note": null,
      "startedAt": "...", "completedAt": null,
      "dataSummary": { "assetCount": 3 } }
  ]
}
```

- 租户隔离：tenant_id 直滤，跨租户按不存在 404（与 RemediationPlanService 同口径）。
- 读取不要求动作权限（与 GET /projects 同一面）；推进要求 `project:edit`（V23 既有权限点，不新增权限串）。

### POST `/api/projects/{projectId}/stages/{stageNo}/status`（project:edit）

请求 `{status, owner?, note?}`。P0 最小状态机：

```
PENDING → IN_PROGRESS → COMPLETED（终态）
任意非终态 → BLOCKED
BLOCKED → IN_PROGRESS（打回/解除受阻）
不允许回 PENDING；COMPLETED 不可再变更；同状态重复推进 409
```

- **顺序门禁骨架**：COMPLETED 要求前序 stage_no 全部 COMPLETED，否则
  `StateConflictException`（409，用户可读文案说明还差几个前序）。数据驱动的
  准入/准出判定（阶段 2 准出=扫描 COMPLETED、阶段 3 准出=高危可达性结论明确……）是 P1。
- 非法状态名 → `IllegalArgumentException`（400，前置校验不查库）。
- 时间戳：started_at 首次 IN_PROGRESS 写（BLOCKED→IN_PROGRESS 且从未开始也算首次）；
  completed_at 只在 COMPLETED 写；完成不抹掉既有 started_at。
- owner/note：传值（非空白）则覆盖并校验长度（120/500），空白/null 保留原值。
- 审计：每次推进 `PROJECT_STAGE_STATUS_CHANGED`，detail 记 projectId/stageNo/stageKey/
  fromStatus/toStatus/owner/note。
- 条件 UPDATE 按 tenant_id+project_id+stage_no 定位；0 行更新不产生静默成功
  （404/409 先行判定）。

## 四、dataSummary（每阶段一条轻查询，防御式）

设计原则：**时间线的价值在于「永远能打开」**——任何一条来源查询失败/空数据都折叠为 null
或空摘要，绝不 500；单阶段失败只把该阶段摘要落 null（记 warn 日志），其余阶段照常。

| 阶段 | 查询来源 | dataSummary 字段 | 空数据口径 |
|---|---|---|---|
| 1 asset_intake | `asset` 项目资产计数 | `assetCount` | 0 |
| 2 auto_scan | `scan_task` 最近一条（id DESC LIMIT 1）+ `finding` 计数 | `latestScanTaskId` / `latestScanStatus` / `findingCount` | 扫描 null/null；发现 0 |
| 3 dep_governance | `finding.source='depreach'`（V18 生成列，raw_json.extra_data.source；DepReach 引擎写该值） | `reachabilityFindingCount` | 0 |
| 4 sbom_transparency | `sbom_record` 项目计数 | `sbomCount` | 0 |
| 5 risk_grading | `report` 经 `scan_task.project_id` 归属链（报告表无 project_id 列，B2 口径）：最近 id + 总数 | `latestReportId` / `reportCount` | null / 0 |
| 6 closed_loop | `remediation_plan` 按 status 聚合（OPEN/IN_PROGRESS=整改中，DONE/VERIFIED/CLOSED=已完成）+ `finding_retest` 经 finding 归属项目计数 | `planOpenCount` / `planDoneCount` / `retestCount` | 0 |
| 7 trusted_verify | **无来源可查**（如实降级口径） | `artifactSha256: null` / `artifactSha256Available: false` / `note` | 平台目前没有「上传制品 SHA-256 留档」存储列（checklist_evidence.checksum 是证据文件的，不是制品的），P0 不建哈希，返回 null 并注明；**不伪造哈希**。哈希留档是后续切片；密码学验签（cosign/SLSA L3）按路线图 §五明确不做 |

## 五、前端

- `web/src/api/stages.js`：`fetchProjectStages(projectId)` / `advanceProjectStage(projectId, stageNo, body)`，
  与 api/score.js 同口径（服务端中文消息提到 err.message、保留 status）。
- `web/src/pages/ProjectStageTimeline.jsx`：MUI Timeline（与 RiskDetail 复核时间线同一组件族），
  每阶段：`N. 阶段名` + 状态 chip（待开始/进行中/已完成/受阻 = default/primary/success/error）+
  负责人 chip + 起止时间 + dataSummary 一行（如「资产 3 · 发现 12 · 上次扫描 COMPLETED」）+ 备注。
  阶段 7 无哈希时展示如实降级文案。
- 权限：`usePermissions().has('project:edit')`（fail-closed）控制推进控件；COMPLETED 无按钮；
  PENDING/BLOCKED→开始/解除受阻；IN_PROGRESS→标记完成/标记受阻（owner/note 经对话框留痕）。
  409 顺序冲突以 warning Alert 展示服务端可读文案，页面主体不受影响。
- `ProjectDetail.jsx`：新增「评估阶段」卡片（risk-score 卡与 Tabs 卡之间），
  `data-testid="project-stage-card"`，独立加载失败只降级为卡内 Alert。
- testids：`project-stage-card` / `project-stage-timeline` / `project-stage-item-{n}` /
  `project-stage-status-chip` / `project-stage-summary-{n}` / `project-stage-owner-{n}` /
  `project-stage-start-{n}` / `project-stage-complete-{n}` / `project-stage-block-{n}` /
  `project-stage-loading` / `project-stage-error` / `project-stage-notice`。

## 六、明确不在本切片（P1+）

1. **阶段门禁自动判定**：准入/准出用现有数据判定（阶段 2 准出=扫描 COMPLETED；阶段 3 准出=
   高危可达性结论明确；阶段 5 准出=高风险有处置计划；阶段 7 准出=制品哈希校验完成）——
   未满足不得流转；回环（复测）自动回写触发原因。P0 只有顺序门禁骨架。
2. **项目状态六态流转**：草稿/进行中/待整改/待验证/已闭环/已归档（当前 project.status 仍单值 ACTIVE）。
3. **门禁结论字段/六态列**：V37 未建，届时走 V38+。
4. **制品 SHA-256 哈希计算与留档**：上传时计算、报告与阶段证据展示是后续切片；P0 阶段 7
   如实返回 null。
5. 回环自动流转（复测重扫回写阶段状态）也是 P1。

## 七、测试与验证输出

后端（`mvn -B -ntp test`，JAVA_HOME=jdk-21.0.13.1+2）：

- `ProjectStageMigrationTest` 5/5（V37 列/索引/无外键声明/回滚提示）。
- `ProjectStageInstantiationTest` 7/7（7 行批量 INSERT、阶段 1 自动开始、幂等不重插不重复审计、
  createProject 钩子、实例化失败不阻断建项目）。
- `ProjectStageServiceTest` 22/22（列表租户 404、存量惰性补齐、状态机主路径/受阻/打回/
  乱序 409/终态 409/回退 409/非法名 400、审计 from/to/stageNo、dataSummary 七阶段各自映射 +
  阶段 7 null 注明 + 单阶段失败不拖垮列表）。
- 全量：1161 基线 + 34 新增；结果见下（跑完回填）。

前端（`npx vitest run`，717 基线）：

- `ProjectStageTimeline.test.jsx` 6/6（7 阶段渲染、状态 chip 四色、dataSummary 行、
  对话框推进调用 API 并刷新、409 可读错误、无权限不渲染推进控件、加载失败 Alert）。
- `ProjectRiskScore.test.jsx` 8/8（回归：ProjectDetail 挂阶段卡后原断言不破）。
- 全量 80 文件 723+ 用例；`vite build` 通过；结果见下（跑完回填）。
