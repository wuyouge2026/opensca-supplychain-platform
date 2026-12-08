# 平台缺陷巡检报告（2026-12-08）

巡检方式：容器与健康检查、日志、接口冒烟、数据库一致性 SQL、代码静态扫描、配置与安全面检查。
所有结论均附可复现证据；标注"已验证正常"的项也记录在册，避免下次重复怀疑。

## 0. 修复状态（2026-12-08 当日处理）

| 编号 | 问题 | 状态 |
|---|---|---|
| P1-1 | 风险清单与报告不一致（入库去重 + 查询过滤两层缺陷） | ✅ 已修复并端到端验证 |
| P1-2 | 建任务缺 `flags` 抛 NPE、返回 200、泄露内部类名 | ✅ 已修复并验证 |
| P1-3 | 登录无防爆破 | ✅ 已加限流（429）并验证 |
| P2-1 | restart 策略漂移 | ✅ 现场修复（10/10 均 `unless-stopped`） |
| P3-1 | web 无健康检查 | ✅ 已补（现为 healthy） |
| P3-2 | `rule_id` 未写入 | ✅ 入库时写入 |
| P3-4 | 4 组前端死接口 | ✅ 已删除（`/policy*`、`/tenants`、`/workspaces`） |
| P3-5 | 种子任务污染列表 | ✅ 已清理（任务 1/2 及其发现） |
| P2-2 / P2-3 / P2-4 / P3-3 / P3-6 | 分页、情报陈旧、磁盘、静默吞异常、activity 快照 | ⏳ 待排期（见文末） |

## 0.1 结论速览

| 级别 | 数量 | 说明 |
|---|---|---|
| P1（正确性 / 安全） | 3 | 风险清单与报告不一致、建任务 500 级缺陷、登录无防爆破 |
| P2（可靠性 / 运维） | 4 | restart 策略漂移、任务列表无分页、情报库陈旧、磁盘将满 |
| P3（卫生 / 可观测） | 7 | 健康检查缺失、死接口、静默吞异常等 |

---

## P1-1 风险清单与报告数量严重不一致（跨任务误去重）

**现象**（可复现）：

```
GET /api/scans/103          → summary.total_findings = 59
GET /api/findings?scanTaskId=103 → 0 条
```

全库口径：**69 个扫描的报告累计声称 5776 条发现，`finding` 表只有 1433 条（25%）**；
44 个任务的"报告数 ≠ 库内行数"。

**根因**：`FindingService.ingestFindings()` 的去重键是
`project_id <=> ? AND component_name=? AND component_version=? AND title=?`——
**按项目去重、不按任务**。而临时扫描（未挂项目）的 `project_id` 全是 `NULL`，
`<=> NULL` 会命中**其它任务**已入库的同名风险，于是新任务的所有发现都被判为"重复"跳过：

| 任务 | 报告发现数 | 库内行数 | 说明 |
|---|---|---|---|
| 90 | 2364 | 655 | 首个大批量扫描，部分入库 |
| 101 | 61 | 0 | 全部被判重复 |
| 102 | 59 | 24 | 只有 24 条 info 是新面孔 |
| 103 | 59 | 0 | 全部被判重复 |

**影响**：扫描详情页"风险清单"为空、风险中心数据与报告对不上、复扫无法体现"本次新发现"。

**这是两层缺陷**（都已修复）：

1. **入库层**：去重键按 `project_id`，NULL 项目的临时扫描互相误判重复 → 全部跳过。
   修复：有项目时按项目去重、命中则**改挂到最新任务**；无项目时按 `scan_task_id` 隔离。
   同时把此前从不写入的 `finding.rule_id` 补上。
2. **查询层**：`listFindings` 一律叠加
   `f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)`，
   临时扫描的 `project_id` 是 NULL，该子句恒假 → **即使入库成功也查不出来**。
   实测任务 107 日志"新增 14 条"、接口返回 0 条。修复：按任务查询时以
   `scan_task.tenant_id` 鉴权，不再叠加项目子句；不按任务查时保持原项目过滤（隔离不放松）。

**验证**：任务 107（小包，lodash 4.17.20）修复后 摘要 14 条 / 清单 14 条一致；
`GET /api/findings?scanTaskId=107` 返回 14 条，且跨租户查他人任务返回 404。

**修复方向**（原始记录，供追溯）：
- A. 保持"项目级去重"，命中重复时**把该行改挂到最新任务**（`scan_task_id` + `updated_at` 更新），
  任务页因此有数据，风险中心仍不重复； ← 已采用
- B. 改为"任务级入库"（去重键加 `scan_task_id`），风险中心按项目再做聚合视图。

## P1-2 建扫描任务缺 `flags` 时抛空指针，却返回 HTTP 200

**现象**：`POST /api/scans`（JSON）不带 `flags` 字段：

```
HTTP/1.1 200
{"id":105, ..., "status":"FAILED",
 "errorMessage":"Cannot invoke \"com.opensca.api.scan.ScanController$ScanFlags.cnVuln()\" because \"flags\" is null"}
```

**根因**：`ScanService.createAndDispatch()` 直接解引用 `flags.cnVuln()...`
（`ScanService.java:565-582`），空值抛 NPE；外层 `catch (Exception)` 把它转成 FAILED 任务，
并把 `ex.getMessage()`（含内部类名）写进用户可见的 `error_message`。

**影响**：接口契约不清（`flags` 实际必填却无校验）、返回码错误（应为 400）、
内部类名泄露、脏数据（一条 FAILED 任务）。multipart 端点同样受影响。

**修复方向**：`flags == null` 时按"全部开启"兜底（`flags` 引入前就是写死 true），
并对兜底 catch 的错误信息做脱敏（只留人类可读原因，堆栈进日志）。

## P1-3 登录接口无频次限制，且 Web 端口对全网卡开放

**现象**：连续 12 次错误密码，全部 `401`，**无 429、无延迟、无锁定**：

```
 1..12: 401
```

同时 `opensca-web` 端口映射为 `0.0.0.0:80->80`（其余服务均只绑 `127.0.0.1`），
且为 HTTP 明文（无 HSTS）。平台内是供应链资产与漏洞数据，admin 口令一旦被撞开影响面大。

**修复（已实施）**：新增 `LoginThrottle`（滑动窗口 + 账号锁定），接入 `AuthService.login`：
窗口内 5 次失败 → 后续请求 429；连续 10 次失败 → 锁定 15 分钟；登录成功即清零。
新增 `TooManyRequestsException` → 全局映射 429。

**验证**：连续错误密码第 1~5 次 `401`，第 6 次起 `429`；重启后端（清空内存计数）后正常登录。

**已知权衡**：计数按账号（不是 IP），因此攻击者可以用错误密码把 admin 锁 15 分钟——
这是"防爆破"与"可被 DoS"之间的取舍。15 分钟后自动解锁、且不影响已签发的 token，
影响可控；若要彻底消除，应改为"IP + 账号"双维度并配合指数退避（待排期）。

**端口暴露**：`0.0.0.0:80` 是"平台要给终端用户访问"的既有部署形态，本次未改动；
建议部署侧前置 TLS 或限制来源网段（属部署决策，不在代码里改）。

---

## P2-1 容器 restart 策略与 compose 声明漂移（已现场修复）

**现象**：`docker-compose.yml` 对 10 个服务都写了 `restart: unless-stopped`，但实际：

```
opensca-api/ui  unless-stopped     opensca-web/redis/mysql/rulehub/minio  →  no
```

**后果**：宿主重启后只有 api/worker/beat/spring-api 自动恢复，**数据层与 UI 全挂**；
`opensca-worker` 因连不上 `redis:6379` 连续 **27 次**健康检查失败（`Name or service not known`），
`training-worker` 同理 26 次。

**已处理**：`docker compose up -d --force-recreate` 后 10 个容器均为 `unless-stopped`，
全部 healthy。**待办**：查清为何漂移（多半是容器由旧配置创建、后续 `up` 未重建依赖），
并在部署文档里写明"升级后需 `--force-recreate` 校验策略"。

## P2-2 任务列表接口无分页

`ScanController.list()` 返回 `List<ScanTaskDto>`，`GET /api/scans` 全表返回
（当前 74 条即 212 KB，含 summary JSON）。任务量上千后首屏会明显变慢，且前端一次性渲染。

## P2-3 威胁情报库陈旧

| 文件 | 条目 | 拉取时间 |
|---|---|---|
| `malicious_packages.json` | 239,958 | **2026-11-05（33 天前）** |
| `cn_vuln_db.json` | **7** | — |
| `eol-db.json` | 7,058 | — |
| `activity-snapshot.json` | **缺失** | — |

恶意包库一个月未更新意味着新投毒包检测不到；`cn_vuln_db` 只有 7 条，基本等于没数据。
（`activity-snapshot` 只在开启 `enableActivityCheck` 时有影响，默认关闭，因此列为 P3 风险。）

## P2-4 磁盘余量告急

```
C:  176.9 GB 已用 / 23.3 GB 可用
D:  269.8 GB 已用 /  6.3 GB 可用
Docker: images 20.1 GB, 卷 18.6 GB, build cache 25.8 GB（可回收 5.6 GB）
```

D 盘 6.3 GB，一次大包扫描（临时解压 1.3 GB × 并发）加镜像构建就可能写满。

---

## P3 类（卫生 / 可观测）

| # | 问题 | 证据 | 状态 |
|---|---|---|---|
| 1 | `opensca-web` 无 healthcheck | `docker inspect` → 无 Healthcheck；容器挂了不会被发现 | ✅ 已补（现 healthy） |
| 2 | `finding.rule_id` 有 87/1433 行为空 | 入库 INSERT 从不写该列（schema 有该列与索引） | ✅ 已写 |
| 3 | 10 处 `except Exception: pass` 静默吞异常 | dast×2 / fuzzing / iast / osv-scanner / scancode / activity×2 / source_risk / fastapi_app | ⏳ 待排期 |
| 4 | 4 组前端接口后端不存在 | `/api/policy*`、`/api/tenants`、`/api/workspaces` 均 404，且无页面使用 → 死代码 | ✅ 已删除 |
| 5 | 种子任务污染列表 | `seed-bt-t1/t2`（2026-09-16 插入、空输入、COMPLETED）出现在任务列表 | ✅ 已清理 |
| 6 | `activity-snapshot.json` 缺失 | 开启 activity 检查后该规则会静默 0 产出 | ⏳ 待排期（默认关闭，影响面小） |
| 7 | 部分 finding 标题是多行 Markdown 原文 | OSV-Scanner 用 description 当标题（如 lodash 原型污染的 "### Impact…"），列表页显示成一大段 | ⏳ 待排期（展示层清洗即可） |

---

## 待排期项（本次未做）

1. **P2-2 任务列表分页**：`GET /api/scans` 全表返回（74 条即 212 KB）。
2. **P2-3 情报库刷新**：恶意包库停在 2026-11-05；`cn_vuln_db` 仅 7 条。
3. **P2-4 磁盘**：D 盘剩 6.3 GB，建议 `docker builder prune` 回收 5.6 GB 并清理旧镜像。
4. **P3-3 静默吞异常**：建议至少补 `logger.debug`，避免"规则 0 产出"无迹可查。
5. **P3-6 activity 快照**：启用 `enableActivityCheck` 前需先跑一次 refresh 产出快照。
6. **P3-7 标题清洗**：入库时取 description 首行/首 200 字，避免多行 Markdown 进标题列。
7. **限流增强**：改"IP + 账号"双维度 + 指数退避，消除"锁死 admin"的 DoS 面。

---

## 已验证正常（避免重复怀疑）

- **中文编码**：`projectName` 中英混排完整往返（早前出现的 `?????` 是测试客户端未指定 charset）；
- **对象存储**：`opensca-artifacts` 桶策略为 `private`；
- **Web 安全头**：`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、CSP、`Referrer-Policy: no-referrer` 齐全；
- **鉴权**：`OPENSCA_REQUIRE_AUTH=true`；admin 口令 15 位、JWT secret 64 位、internal token 43 位；
- **数据库索引**：`finding`（task/project/severity/status/vex）、`scan_task`（status+updated_at）等热点列均有索引；
- **前端产物**：dist 无 sourcemap 泄漏；typecheck / eslint / vitest 全绿；
- **卡死任务看门狗**：存在（>30 分钟无进展自动 mark FAILED，历史任务 73/53/37 均为该规则处理）；
- **构建与测试**：Python 1846 passed、Java 227 run/0 fail、引擎版本门禁全绿。
