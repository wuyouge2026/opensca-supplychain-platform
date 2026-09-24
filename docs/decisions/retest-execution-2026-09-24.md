# 「发起复测」执行化设计（2026-09-24）

> 背景：此前 `POST /api/findings/{id}/retest` 只做两件事——往 `finding_retest` 插一条 `CREATED`
> 记录、把 finding 置为 `RETESTING`。全仓没有任何消费者，风险会永久停在「复测中」。
> 本设计把它改成：**复用原扫描任务的引擎配置派发一次新扫描 → 扫描完成后自动与基线比对 → 自动更新状态**。

## 1. 数据模型（V16__finding_retest_execution.sql）

| 列 | 表 | 用途 |
|---|---|---|
| `result` | `finding_retest` | 复测结论：`FIXED` / `STILL_PRESENT`；NULL = 未出结论 |
| `previous_status` | `finding_retest` | 发起复测前的 finding 状态 |
| `finished_at` | `finding_retest` | 结论落库时间（人工复测走 `/review` 时为 NULL） |
| `dispatch_json` | `scan_task` | 本次实际派发给 scanner 的**引擎开关 + 报告模板**（不含密钥） |

**为什么必须留 `previous_status`**：复测发现「仍然存在」时要把人工判定还回去。直接写 `OPEN`
会把「已确认漏洞」「已标记误报」这类人工结论抹掉——那是不可恢复的信息损失。

**为什么必须留 `dispatch_json`**：引擎开关以前只存在于 `ScannerTaskRequest`，库里只有 `formats`。
若复测按默认开关重扫，原任务开了 `secretScan`、复测关掉，就会出现「没检出 → 误判已修复」的假阴性。
`llm_api_key` / endpoint / 模型路径**不入库**，每次派发时从全局 AI 配置重新解析。

## 2. 编排流程

```
POST /api/findings/{id}/retest
  └─ FindingService.submitRetest
       1) 基线 = 请求里的 scanTaskId（未传 → finding.scan_task_id）
       2) 先落记录（防止“点了没反应”）：
          INSERT finding_retest(finding_id, status='CREATED', comment, previous_status)
       3) 有基线 → ScanService.createRetestTask(baseline)
            · 复用 baseline 的 input_object_key / source_object_name / 项目 / 引擎开关
            · 新 businessTaskId=scan_<uuid16>，新 output_prefix，派发后状态 QUEUED
            · 基线未结束 / 无输入制品 → 拒绝并给出可读原因
          无基线 → 只登记人工复测，备注写明“需人工复测”
       4) 回写记录：scan_task_id=新任务, status=RUNNING|FAILED, comment 说明依据
       5) finding.status = RUNNING 时才是 RETESTING；失败/人工登记一律还原 previous_status
       6) 审计 RETEST_FINDING（含 retestTaskId 与 baselineTaskId）

扫描完成（ScannerCallbackController → ScanService.applyCallback）
       COMPLETED → ingestFindings(新任务) → FindingService.resolveRetestsForScan(新任务)
           · 待处理 = finding_retest WHERE scan_task_id=新任务 AND status IN (CREATED, RUNNING)
           · 逐条比对 → 写 result/status='DONE'/comment/finished_at，并更新 finding.status
           · 审计 RETEST_RESOLVED
       FAILED / CANCELLED → FindingService.failRetestsForScan(...)
           · status='FAILED' + 还原 previous_status，**不让 finding 永远停在复测中**
           · 审计 RETEST_FAILED
```

两处收口都包在独立 try/catch 里：比对失败不能影响扫描结果入库，也不该让回调整体报错（scanner 会重试）。

## 3. 判定口径：什么叫「这条问题还在」

匹配条件（`FindingService.sameIssue`）：

- 组件名相等（忽略大小写）；
- 且命中同一条规则/漏洞：两边 `rule_id` 都非空时比 `rule_id`，否则退回**标题相等**。

**刻意不比版本**：升级后版本变了但同一漏洞仍可能命中（例：nanoid 3.3.12 → 4.0.0 仍落在
受影响区间，标题仍是 “before 5.1.6”）。把版本算进身份，这种情况会被误判成“已修复”——
这是复测最危险的假阴性方向。

结论：

| 情形 | retest.result | finding.status |
|---|---|---|
| 新扫描里找不到该问题 | `FIXED` | `FIXED` |
| 仍然找得到 | `STILL_PRESENT` | 还原 `previous_status`（缺失/历史行 → `OPEN`） |
| 基线 finding 已被删除 | 不写结论 | 保留记录等人工处理 |

## 3. 判定口径：什么叫「这条问题还在」

匹配条件（`FindingService.sameIssue`）：

- 组件名相等（忽略大小写）；
- 且命中同一条规则/漏洞：两边 `rule_id` 都非空时比 `rule_id`，否则退回**标题相等**。
  `rule_id` 不是独立列，在 `raw_json` 里（`raw_json ->> '$.rule_id'`）。

**为什么 rule_id 优先（实测逼出来的）**：Semgrep 这类引擎的标题尾部带**容器内临时路径**
（`/tmp/opensca-scan-XXXX/project/.../Dockerfile:19`），随机段每轮都变。只比标题时，
同一个问题会被判成“已修复”：本轮真实数据验证时 finding 547 被错误置为 FIXED，
而新扫描里的 finding 891 就是同组件、同 `rule_id`
（`dockerfile.security.missing-user-entrypoint.missing-user-entrypoint`）的同一问题，
只有标题尾部的临时路径不同。改用 rule_id 后复测结论变为 `STILL_PRESENT`，状态还原为 `OPEN`。

**刻意不比版本**：升级后版本变了但同一漏洞仍可能命中（例：nanoid 3.3.12 → 4.0.0 仍落在
受影响区间，标题仍是 “before 5.1.6”）。把版本算进身份，这种情况会被误判成“已修复”——
这也是复测最危险的假阴性方向。

## 3.1 收口必须跑在事务提交之后（事故教训）

比对与扫描结果入库曾经共用同一个事务，就地 `try/catch` 挡不住 Spring 的 rollback-only 标记：
现场第一次验证时，比对 SQL 写了一个不存在的列名，结果是**回调 500、整批 325 条发现全部回滚**，
只有日志里一行 `复测比对失败`。现在改用 `TransactionSynchronizationManager.registerSynchronization`
在 `afterCommit` 里执行（无事务时直接执行）：

- 比对在**自己的事务**里跑，任何异常只会让复测状态停在原处，不会拖垮扫描结果入库；
- 也比对得到“本次刚提交”的 findings（`REQUIRES_NEW` 在提交前跑会因隔离级别看不到它们）。


没有 `dispatch_json` → 按**全部检测器开启**重扫，并在复测备注里写明
「原任务未记录引擎开关，按全部检测器重扫」。理由：多余的检测器只会多出无关发现，不影响本条问题的
判定，但能保证「没检出」不是因为漏开了引擎——对「已修复」这个结论取保守方向。

## 5. 前端

`RiskDetail` / `RetestDetail` 的复测记录显示 `result || status`：结论没出来时显示生命周期状态
（`CREATED` / `RUNNING` / `FAILED`），出来之后直接显示 `FIXED` / `STILL_PRESENT`。

## 6. 本轮不做（明确边界）

- **不做跨引擎重跑之外的“复测策略”**（如只跑原任务命中的那几个引擎以省时间）：当前按原任务配置整跑一次，
  慢但口径最简单；若要提速，应先有“按 finding 反向定位引擎”的映射。
- **不做前端进度条/自动刷新**：复测进度在扫描历史/扫描详情里可见，风险详情页需要手动刷新才能看到结论。
- **不自动关闭 finding**：`FIXED` 只是状态，是否对外关闭/出报告仍走复核与报告流程。
