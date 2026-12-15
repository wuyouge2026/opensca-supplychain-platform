# 处置闭环 + 自动修复 + 客户门户 + 统一评分：实施与验证报告

日期：2026-12-15
来源：`2026-12-15-gap-analysis.md` §2.3 / §2.4

---

## 1. 处置闭环（§2.3）—— 根因是功能被误删，已恢复并端到端验证

### 根因（不是"数据没走通"，是代码回归）

- `afc84ac3`（「客户维度重构 P2/P3 + 进度条」对齐 feature 分支）一次删掉 **5312 行 / 54 个文件**，
  其中包括整套**复测执行**与**仓库扫描**能力。
- 删除前实现存在于 `26d21d94`；`docs/decisions/retest-execution-2026-09-24.md` 描述的
  `createRetestTask` / `resolveRetestsForScan` / `failRetestsForScan` 在 HEAD 全仓搜不到。
- 后果：`POST /api/findings/{id}/retest` 只插一条 `CREATED` 记录把 finding 置 `RETESTING`，
  **没有任何消费者**——风险会永远停在「复测中」。
- 同时被删的还有：仓库扫描 `POST /api/scans/repo`（决定 7 路径 A）、`dispatch_json` 持久化、
  CI 仓库扫描自动登记复测（`bindRetestsToScan` / `autoBindRetestsForRepoScan`）、上传配额、
  `ScanTaskReaper`、OIDC、Redis 限流器等（后几项本次按需未恢复，见恢复报告）。

### 恢复内容（`0ca63d66`）

- `FindingService`：`submitRetest`（重复发起拒绝 / `previous_status` 留存 / 派发成功才 RETESTING，
  失败还原原状态）、`resolveRetestsForScan`（按同组件 + 同 rule_id（无则同标题）比对，**不比版本**）、
  `failRetestsForScan`、`bindRetestsToScan`、`sameIssue`
- `ScanService`：`createRetestTask`（复用原任务引擎配置/仓库参数）、`persistDispatchConfig`
  （每次派发写 `dispatch_json`，不含密钥）、`applyCallback` 事务提交后收口
  （COMPLETED → 仓库扫描先自动登记复测再 resolve；FAILED/CANCELLED → 失败收口）、
  `autoBindRetestsForRepoScan`、`createRepoTask`（repoUrl + projectId 必填、每项目 ≤2 配额、
  `preview` 标记）
- `ScanController`：`POST /api/scans/repo`（`@RequirePermission("scan:create")`）
- `ScannerClient`：repo / dast / iast / fuzzing / scanScope 字段透传
- 预览过滤：`FindingService.listFindings` 在 `scanTaskId == null` 时排除 `dispatch_json.preview=true`
  的扫描发现（显式按 scanTaskId 查看某次扫描时不过滤）
- 测试恢复/新增：`FindingServiceRetestTest`、`FindingRetestResolutionTest`、`FindingAutoRetestBindTest`、
  `ScanServiceRepoScanGuardTest`、`ScanServiceUploadQuotaTest`、`ScanServiceDispatchConfigTest`、
  `ScanServiceRetestCallbackTest`

### 真实端到端验证（2026-12-15，已部署后实测）

对扫描 #107（项目 50，zip 仍在 MinIO）的一个 OPEN finding **2506** 发起真实复测：

```
POST /api/findings/2506/retest → 200
  finding.status = RETESTING
  finding_retest #13 = {status: RUNNING, scanTaskId: 114}
扫描任务 #114：QUEUED → RUNNING → COMPLETED（40s）
GET /api/findings/2506：
  finding.status = OPEN
  finding_retest #13 = {status: DONE, result: STILL_PRESENT,
    comment: "复测完成：任务 #114 仍检出该问题，状态还原为 OPEN"}
```

- 复测任务 #114 的 `scan_task.dispatch_json` 已写入（复用原任务 detectors 等配置）
- 仓库扫描校验实测：缺 `projectId` → 400「仓库扫描必须指定 projectId（结果要归属到具体项目）」；
  缺 `repoUrl` → 400「repoUrl 不能为空」
- 单元测试：后端全量 **652 run / 0 failures / 4 skipped**

> 注：`previousStatus` / `finishedAt` 在 `FindingDto.RetestDto` 中当前未暴露（DB 列已写入）；
> 复测结论 `result` 已暴露。

---

## 2. 自动修复（§2.4）

现状分两层：

| 层 | 状态 |
|---|---|
| Renovate 策略/容器/Token 脚本 | 早已就绪：`renovate.json`、`docker-compose.renovate.yml`、`scripts/set-renovate-token.ps1`；**外部条件**：需要 `RENOVATE_TOKEN`（PAT）与能运行 Renovate、可达仓库的网络环境 |
| 平台侧闭环 | **本次恢复**：`POST /api/scans/repo`（CI/PR 触发的仓库扫描进入平台主链路）+ 同仓库同分支连续扫描自动复测（升级 PR 合并后自动判定 FIXED / STILL_PRESENT） |

本次新增：
- `ci/github-actions.opensca-pr.yml`：PR 事件调用 `POST /api/scans/repo`（`preview:true`）的 GitHub Actions 模板
  （轮询 + 门禁，与既有 zip 上传模板同一取舍）
- `ci/README.md`：补「按仓库扫描」接口契约（`projectId`/`repoUrl` 必填、每项目 ≤2 配额、
  `preview` 不入风险统计、同 repo+branch 自动复测）与 Renovate 闭环步骤
- `toolCapabilities.jsx` / `toolInventory.js`：Renovate 条目的说明更新为「平台侧已接通，
  补 RENOVATE_TOKEN 后运行」
- **未完成（外部条件）**：实际运行 Renovate 开 PR、PR 内联注释 / Check Run 原生门禁（仍未实现）

---

## 3. 客户门户（§2.4「多租户客户视角 / 客户自助」）

详见 `2026-12-15-customer-portal-report.md` 与提交 `e3d26219`：

- 迁移 **V28**：`sys_user.customer_id`（列+索引+外键）、角色 `CUSTOMER`、权限 `portal:view`（只授给 CUSTOMER）
- 端点（全部 `@RequirePermission("portal:view")`，客户范围只从会话用户的 `sys_user.customer_id` 解析）：
  `GET /api/portal/overview`、`/projects`、`/projects/{id}/findings`、`/reports`、`/reports/{id}/download`
- 隔离：`AuthInterceptor.isPortalRestricted` —— CUSTOMER（且非 ADMIN）只允许 `/api/auth/**` 与 `/api/portal/**`
- 前端：独立最小壳 `/portal`（不经过 Layout/CustomerGate，不触发 `/customers`），登录后门户用户落到 `/portal`
- 创建门户账号：管理员 `POST /api/system/users`，`{"roles":["CUSTOMER"], "customerId": <客户id>, ...}`

### 实测（部署后）

```
管理员创建 CUSTOMER 用户（id=31，绑定客户 3「国家能源局」）→ 登录成功
GET /api/portal/overview   → 200 {customerName:"国家能源局", projectCount:3, openFindings:{total:894,...}}
GET /api/portal/projects   → 200 [项目 62,61,60...]
GET /api/portal/reports    → 200 [报告 564, 563...]
GET /api/portal/reports/564/download → 200
GET /api/projects          → 403「客户门户账号仅可访问客户门户」
GET /api/findings?projectId=30 → 403
GET /api/customers         → 403
GET /api/audit             → 403
GET /api/portal/projects/59/findings（别的客户项目）→ 404
（验证后已禁用测试账号）
```

> overview 的 `openFindings.total` 含 `info` 级（841 条），四个严重度分桶只统计 critical/high/medium/low，
> 因此 total ≠ 四桶之和 —— 口径如此，非缺陷（报告里会注明）。

---

## 4. 统一评分模型（§2.4）

详见 `2026-12-15-unified-risk-score-report.md` 与提交 `efa0f4ab`：

- 新包 `com.opensca.api.score`，`GET /api/projects/{projectId}/risk-score`（租户作用域）
- 方向统一为 **0-100 越高越危险**：技术 = 未关闭 findings（critical 25/high 10/medium 3/low 1 封顶 100）；
  管理 = `100 - score_rate`（只取项目级最新 summary）；统一 = 两维都有时 `0.6*技术 + 0.4*管理`，单维直接采用
- 前端 `ProjectDetail.jsx` 顶部评分卡（统一分/等级/依据/两维分解，含 loading/error/无数据态）

### 实测（部署后）

```
GET /api/projects/50/risk-score → 200
  score=80.00 level=较高风险 basis=BOTH
  technical={score:100, critical:25,high:97,medium:321,low:75,resolved:4,total:522}
  management={score:50, scoreRate:50, assessmentId:8, conclusion:"不达标"}
GET /api/projects/30/risk-score → 200
  score=100.00 level=高风险 basis=TECHNICAL_ONLY management=null
```

---

## 5. 门禁汇总

| 项 | 结果 |
|---|---|
| 后端 | **652 run / 0 failures / 4 skipped** |
| 前端 | **487 passed / 63 files**；typecheck / eslint / build 全绿 |
| 迁移 | V28 已应用 |
| 容器 | spring-api 重建后 healthy；web dist 已构建（挂载） |

## 6. 仍需注意

1. 复测 E2E 只验证了 `STILL_PRESENT` 路径（仍未修复）；`FIXED` 路径由单元测试覆盖（需构造了无该发现的复测）
2. 仓库扫描 E2E 只验证了参数校验（未对真实仓库 clone 跑通，扫描器侧需可访问仓库且在 SSRF 白名单）
3. 外部条件未变：`RENOVATE_TOKEN` / Renovate 运行环境；PR 内联注释 / Check Run 门禁仍未实现
4. 用户管理页面尚未加客户绑定控件（API 已支持）；权限矩阵页仍只维护 ADMIN/USER
5. 恢复时未恢复：OIDC、Redis 限流器、ScanTaskReaper、历史分页/统计（旧功能，不在本次四项需求内）
