# OpenSCA 供应链安全评估平台 —— 功能与性能测试缺陷清单

测试时间：2026-09-24（本地环境，8 容器 healthy：spring-api:8080 / api:8000 / web:80 / mysql:3307 / redis / minio / worker / beat / training-worker）
测试方式：真实 HTTP 调用 + 数据库核对 + headless 浏览器渲染 + 限流感知压测（无 mock）
证据目录：`work/test/`（`functional-results.json`、`sweep-results.json`、`ui-sweep-results.json`、`perf-results.json`、`modules-inventory.md`）

严重级别：高=影响核心链路正确性/可交付性；中=明显功能或安全缺口；低=一致性、体验、扩展性。

---

## D1（高）扫描任务静默中断后永久停留 QUEUED，无失败标记、无回收

**现象**
- `scan_task id=37`：`status=QUEUED, progress=5`，`created_at=2026-09-21 09:45:21`，`updated_at` 同刻，`error_message=NULL`，`dispatch_json=NULL` —— 已停留 **5464 分钟（3.8 天）**。
- `scan_task id=53`（本次测试由复测触发）：`created_at=2026-09-24 20:48:57`，引擎在 20:49:04 启动（扫描器日志 `正在执行 Trivy 扫描...`），此后**再无任何引擎日志**，系统 CPU 回落至 0.1~0.3%；DB 仍为 `status=QUEUED, progress=5, error_message=NULL, updated_at=20:48:57`，至今未变。

**复现**
```powershell
# 触发复测（会创建 scan_task）
POST http://127.0.0.1:8080/api/findings/1497/retest   body={"scanTaskId":52,"comment":"复测"}
# 观察：finding_retest.status=RUNNING，scan_task.status=QUEUED，引擎日志停止后状态永不推进
docker logs --since 30m opensca-api | Select-String '正在执行|FATAL|ERROR'
```
```sql
SELECT id,status,progress,error_message,created_at,updated_at,TIMESTAMPDIFF(MINUTE,created_at,NOW()) AS age_min
FROM opensca.scan_task WHERE status NOT IN ('COMPLETED','FAILED','CANCELLED');
-- 结果：37 QUEUED 5464 分钟；53 QUEUED …
```

**影响**
- 前端只能显示"排队中/5%"，用户无法区分「正在扫描」与「已经死了」。
- 发起复测的 finding 永久停在 `RETESTING`（本次 finding 1497 至今 `RETESTING`），风险处置链路卡死。
- 陈旧任务永不清理，统计口径（扫描成功率、平均耗时）被污染。

**根因初判（代码事实）**
- 扫描执行在 FastAPI 的 BackgroundTasks 内（`opensca-api` 容器），**无持久任务队列**；进程中断/异常即丢失执行上下文。
- 状态推进完全依赖扫描器回调（`ScannerCallbackController`）；回调缺失时 DB 无兜底。
- 无超时回收机制：全仓 `@Scheduled` 仅有 `CopilotConversationPurgeJob`（`OpenScaSpringApiApplication` 启用了 `@EnableScheduling`），未见 stale/requeue/redispatch 逻辑；Celery beat 容器存在但扫描恢复未见周期任务。

**修复方向**：任务表增加心跳与超时回收（>N 分钟非终态 → FAILED + error_message + 落审计）；或把派发改为持久队列（Redis Stream/Celery）并对中断任务重派。

---

## D2（中）限流可被伪造 `X-Forwarded-For` 绕过（限流形同虚设）

**证据（实测）**
```
[A] 固定 XFF 10.30.30.1 连续请求：首次 429 出现在第 101 次（阈值 100/60s）
[A] 该桶打满后立刻改用 10.30.30.2 … 10.30.30.6 → 五个请求全部非 429（返回 401，即已通过限流层）
[A] /api/scans 桶：首次 429 出现在第 11 次（阈值 10/60s）
```
**代码事实**
- `spring-api/.../config/RateLimitFilter.java:71-78`：`getClientIp()` 取 `X-Forwarded-For` 的**第一个**值作为分桶键。
- `docker/nginx.conf:67`：`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` —— 客户端自带的 XFF 会被**前置到最左**，因此客户端完全控制分桶键。

**影响**
- 攻击者轮换伪造 XFF 即可无限访问（`/api/scans` 的 10/min 桶同样可绕），限流对自动化攻击无效。
- 反方向也可用：伪造受害者 IP 把其配额打满，形成定向拒绝服务。

**修复方向**：只信任可信代理链（按已知代理跳数从右往左取真实客户端 IP，或改为 `$remote_addr` + 专用内部头）；把限流下沉到网关并结合账号维度。

---

## D3（中）登录接口无限流，可在线暴力破解

**证据**
- `RateLimitFilter.java:46`：`if (path.startsWith("/api/health") || path.startsWith("/api/auth/")) { chain.doFilter(...); return; }` —— 认证路径**显式跳过**限流。
- 实测：错误口令 `POST /api/auth/login` 稳定返回 401（F-AUTH-03），连续失败无锁定、无退避、无 429。

**影响**：管理员口令可被在线爆破/撞库；结合本平台为安全类产品，属高敏感面。

**修复方向**：登录失败计数 + 指数退避/临时锁定 + 失败审计告警；对 `X-Real-IP` 建立独立更严的限流桶。

---

## D4（中）微调模型未生效：`ai_enabled=false` 且模型路径指向基础模型

**证据**
```
GET /api/system/ai-config →
{"ai_enabled": false, "ai_model_path": "/models/chinese-roberta-wwm-ext", "ai_threshold": 0.8, "llm_enabled": true, ...}
GET /api/system/models/artifacts → 最新产物 ft_20260924075454
  metrics.threshold_sweep.best = {threshold: 0.5, f1: 0.8447, precision: 0.9577, recall: 0.7556}
POST /api/ai/findings/1275/suggestion →
{"suggestion": {"is_fp": true, "fp_probability": 0.5, "explanation": "规则评分: 0.50", "source": "rule"},
 "model_version": "rule-baseline-v1"}
```
**影响**
- 微调产物已具备判别力（F1 0.845@0.5），但运行时 `ai_enabled=false`、模型路径仍指向**基础模型**，判定走规则兜底，`fp_probability` 恒为 0.5（无信息量）。
- 用户在产品页面看到的"AI 判定"实际不是模型输出；对外宣传的智能检测能力在交付态下未生效。

**分类**：交付/配置状态缺陷（非代码逻辑缺陷）。需在「模型管理」启用并切换至最新产物，或修复"启用后自动指向最新产物"的行为。

---

## D5（中）扫描进行中状态不落库，UI 长时间显示"排队中"

**证据**
- `scan_task id=52`：`created_at=20:44:04`；扫描器日志 20:44:17–20:47:44 持续执行（Trivy/Semgrep 均在工作）；DB 在 20:44:04–20:47:45 期间**始终** `status=QUEUED, progress=5`，随后直接变为 `COMPLETED, progress=100`。
- 全库状态分布中不存在 `RUNNING`：`COMPLETED 36 / FAILED 2 / QUEUED 2`。

**影响**：进度条与状态对用户无效；与 D1 叠加时无法区分"在跑"与"已死"，排障困难。

**修复方向**：引擎按阶段上报进度（回调携带 `progress` 与 `RUNNING`），前端展示阶段名（解析依赖/漏洞扫描/许可证…）。

---

## D6（中）`COMPLETED` 任务 `progress≠100`，状态与进度缺少约束

**证据**
```sql
SELECT id,status,progress FROM opensca.scan_task WHERE status='COMPLETED' AND progress<>100;
-- 1 | COMPLETED | 0 | 2026-09-16 18:27:53
-- 2 | COMPLETED | 0 | 2026-09-16 18:27:53
```
（来自 `scripts/dev-seed.sql` 的种子数据，日期与其它种子行一致；全用例 `F-SCN-05` 因此判定 FAIL）

**影响**：UI 进度/统计口径不一致；说明状态机缺少"终态⇒progress=100"的约束。

**修复方向**：迁移脚本修正历史数据 + 完成写入路径强制 `progress=100`（或加 CHECK/应用层校验）。

---

## D7（低-中）孤儿扫描结果不可见：`project_id` 为空的 finding 不进任何视图

**证据**
```sql
SELECT s.id, s.project_id, COUNT(f.id) FROM opensca.scan_task s JOIN opensca.finding f ON f.scan_task_id=s.id
WHERE f.project_id IS NULL GROUP BY s.id, s.project_id;
-- 28 | NULL | 1 ；40 | NULL | 1
```
- API 与 DB 差集核对：`GET /api/findings` 返回 **509** 条，DB **512** 条，差集 `{2, 486, 524}`。
  - `2`：`project_id=2 / tenant_id=2` → 被**租户隔离**正确过滤（这是正向结论）。
  - `486`、`524`：`project_id IS NULL` → 孤儿，任何项目视图都看不到。

**影响**：用户上传文件直接扫描（`ScanController` 的 `projectId` 可空）产生的风险成为"数据黑洞"，报告与界面均无入口。

**修复方向**：无项目扫描归入显式"未归属"视图，或强制绑定项目。

---

## D8（低）漏洞清单接口无分页，全量返回

**证据**
- `FindingController.list`（`spring-api/.../finding/FindingController.java:32-37`）仅接受 `projectId/severity/status/scanTaskId`，**无 page/size**。
- 实测 `?page=1&size=20` 与 `?page=1&size=1000` 返回条数相同；全量 509 条耗时 573ms。
- 渲染成本：`/risks` 页面 DOM 1.46MB、`/reviews` 1.14MB（headless 实测）。

**影响**：数据量增长后列表首屏体积与渲染时间线性恶化（前端已做客户端分页，服务端无保护）。

**修复方向**：服务端分页（或 keyset）+ 上限；前端改服务端分页。

---

## D9（低）Java 项目依赖解析失败仍标记成功（结果可能不完整）

**证据**（扫描器日志，scan#52 期间）
```
FATAL Error remote Maven repository returned 429 Too Many Requests for
https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-starter-parent/3.3.5/... Retry-After: 1633
WARNING opensca_scanner.core.engines.trivy_engine - trivy 依赖关系输出为空
```
随后 `scan_task 52` 仍为 `COMPLETED`。

**影响**：Java 生态依赖解析依赖公网 Maven（容器无本地缓存），被限流后**静默降级**，风险报告可能漏报依赖且无任何提示。

**修复方向**：镜像预置 Maven/Gradle 缓存或私服代理；降级时在 `summary` 与报告中标注"依赖解析降级"。

---

## D10（低）扫描证据泄漏容器临时路径

**证据**：finding 标题/证据含 `/tmp/opensca-scan-w1wjethe/project/nginx.conf:64`、`/tmp/opensca-scan-5y14o5tq/project/Dockerfile` 等容器内临时路径，直接呈现于列表与详情。

**影响**：暴露服务端内部路径结构（信息泄漏，利于攻击者推断部署），对外报告不专业。

**修复方向**：写入 finding 前归一化为仓库相对路径。

---

## 观察项（非缺陷，但需知悉）

- **正向**：内部端点无凭据 401（`/api/internal/models/*`、`/api/internal/scanner/*`）；跨租户数据被隔离（finding 2 被过滤）；错误口令 401；伪造 token 401；空复核状态 400；重复复测 400 且提示可读（"该风险已有进行中的复测（任务 #53），请等它结束后再发起"）。
- 扫描器容器日志：`未配置任何用户（OPENSCA_USERS 为空），/auth/login 将始终失败` —— 该服务用户登录未启用（内部调用走内部凭据），当前为 fail-closed，风险可控但配置不完整。
- `/api/findings` 的 `page/size` 等未知参数被静默忽略（无 400 也无提示），建议对未知参数做显式校验或文档化。

---

# 修复状态（第二轮：缺陷完善，2026-09-24）

> 验证口径分三档：**运行时已验证**（真实服务上观测到行为变化）＞ **编译/单测已验证**（`mvn -o compile` + `mvn -o test` 243 项、`pytest` 1246 项全绿）＞ 待办。
> Java 侧改动因本机 Docker 无法拉取构建基础镜像（`public.ecr.aws` DNS 解析失败）而**未能部署**，运行期验证待部署后补跑（脚本：`scripts/qa/verify_fixes.py`）。

| 缺陷 | 修复内容 | 代码位置 | 验证 |
|---|---|---|---|
| **D1** | 新增扫描任务回收器：`@Scheduled` 每 2 分钟扫描一次，对超过阈值（默认 30 分钟）无更新的 `CREATED/QUEUED/RUNNING` 任务判为 `FAILED` 并写入可读 `error_message`；同一事务内关闭卡住的 `finding_retest`（`FAILED`+`result=UNKNOWN`+`finished_at`）并把 finding 从 `RETESTING` 回滚到 `previous_status`；每次回收落审计。判定依据 `updated_at`，配合 D5 的心跳可避免误杀正常长扫描 | `api/scan/ScanTaskReaper.java`（新增）<br>`V17__scan_task_consistency.sql` | 编译通过 + 单测全绿；数据层等价 SQL 已执行（历史 `COMPLETED` 进度不一致 2 → 0）。**运行期待部署** |
| **D2** | 重写客户端 IP 解析：仅当直连对端是可信代理（回环/私网/显式配置）时才采信代理头，优先级 `X-Real-IP`（nginx 用 `$remote_addr` 覆写，客户端不可控）＞ `X-Forwarded-For` **最右一跳** ＞ 直连地址；对端不可信时完全忽略代理头。阈值可配置 `opensca.rate-limit.*`，429 响应带 `Retry-After` | `api/config/RateLimitFilter.java` | 编译通过 + 单测全绿。**运行期待部署** |
| **D3** | 登录不再豁免限流：单列更严的桶（默认 10 次/分钟），仅 `/api/health` 保留豁免（运维探针） | 同上 | 同上 |
| **D4** | 运行期配置修复（已即时生效）：`POST /api/system/models/artifacts/{version}/activate` 激活最新微调产物 → `ai_model_path=/app/data/models/ft_20260924075454`；`PUT /api/system/ai-config` 置 `ai_enabled=true` | 运行期配置（无代码改动） | **运行时已验证**：`ai-config` 显示 `ai_enabled=true` 且路径指向 `ft_20260924075454` |
| **D11（新发现）** | 「风险详情 → AI 建议」接口与实际训练好的模型**不是同一条链路**：`create_detector()` 恒用 `core/nlp/models/fp_detector.pkl`，完全不读平台 AI 配置，因此永远返回规则兜底 `fp_probability=0.5`（`model_version=rule-baseline-v1`）。属未训练的误报检测器缺失，非「模型未生效」。建议：训练/接入误报模型，或在界面显式标注「规则兜底」而非展示为 AI 结论 | `service/routers/internal_ai.py:28`、`service/routers/ai.py:22`、`core/nlp/false_positive_detector.py:365` | 运行时证据：激活前后该接口始终 `source=rule` |
| **D5** | 扫描器在任务开始时**立即上报一次 `RUNNING`**，并按间隔（默认 20s，进度 10→90）持续心跳；回调负载新增 `progress`；Java 侧接受上报进度（夹在 1–99），终态强制 100 | `service/routers/scanner.py`<br>`api/scan/ScanService.java`、`ScannerCallbackController.java` | **运行时已验证**：修复后复测任务扫描期间为 `RUNNING`（修复前全程 `QUEUED/5`）。精确进度值需 Java 部署后生效 |
| **D6** | V17 迁移幂等修复：`COMPLETED` 且 `progress<>100` → 100；补齐 `scan_task.tenant_id`；清理 7 天以上陈旧非终态任务；幂等创建 `(status, updated_at)` 索引。完成写入路径同样强制 100 | `V17__scan_task_consistency.sql`、`ScanService.applyCallback` | **运行时已验证（数据层）**：不一致任务数 2 → 0 |
| **D7** | 列表与详情查询由「本租户项目」放宽为「本租户项目 **OR** 本租户扫描任务」，未归属（`project_id` 为空）发现可被同租户看见；两处保持一致，避免「列表有、点不开」 | `api/finding/FindingService.java` | 编译 + 单测全绿（同步更新 `FindingServiceRetestTest` 桩）。**运行期待部署** |
| **D8** | 列表接口支持 `page`/`size`（上限 500）并返回 `X-Total-Count`；未传 `size` 时保持全量旧行为，兼容既有调用方 | `FindingController.java`、`FindingService.java` | 编译 + 单测全绿。**运行期待部署** |
| **D9** | 未改代码。建议：Trivy 依赖解析为空时在 `summary` 标 `degraded`+原因，镜像预置 Maven/Gradle 缓存或私服代理 | — | 待办（已在第 9 节列为后续项） |
| **D10** | 新增 `evidence_paths.public_path()`：把 `/tmp/opensca-scan-*/project/...` 等扫描临时目录前缀剥离为仓库相对路径；Semgrep 类发现链路的标题、描述与 `extra_data.file_path` 统一走该函数 | `core/evidence_paths.py`（新增）<br>`core/aggregator/result_merger.py` | **运行时已验证**：4/4 归一化用例通过（容器已重启加载新代码） |
| **附带修复** | ①`listFindings` 循环内对局部变量重新赋值，`reviews`/`retests` 永远不会写回列表（列表接口这两字段恒为空）；②`pollScannerStatus` 按位置传参而两侧 record 字段顺序不同，导致 `error` 被当作 `summary`、`summary` 被当作 `error` 写入 | `FindingService.java`、`ScanService.java` | 编译 + 单测全绿 |

## 部署与复验步骤（待网络/镜像条件具备）

```bash
cd opensca
docker compose build spring-api && docker compose up -d spring-api   # 部署 D1/D2/D3/D5(精确进度)/D6/D7/D8
pwsh scripts/qa/with-env.ps1 scripts/qa/verify_fixes.py               # 期望全部 PASS
```

部署后需重点复验：
1. **D2**：耗尽本机限流桶后换伪造 `X-Forwarded-For`，应仍然收到 429；
2. **D7**：`GET /api/findings` 返回条数应与库内同租户计数一致（含未归属发现）；
3. **D8**：`?size=5` 只返回 5 条且带 `X-Total-Count`；
4. **D1**：手动调用 `ScanTaskReaper.reapStaleTasks()`（或等一个调度周期），历史 `QUEUED` 任务应变为 `FAILED` 且带可读原因。

---

# 第三轮：剩余三项收尾（D9 / 容器部署 / D11）

| 项 | 处置 | 代码位置 | 验证 |
|---|---|---|---|
| **D9** 依赖解析失败静默降级 | 新增进程内降级收集器 `scan_degradations`；Trivy 依赖解析在「进程异常 / 输出为空 / 无法解析」三处登记降级项，其中含 429 时给出「被上游仓库限流，建议配置私服或预置依赖缓存」的可读原因；扫描结束时随 `report.detector_status["degradations"]` 上报给平台/报告/前端 | `core/scan_degradations.py`（新增）、`core/engines/trivy_engine.py`、`cli/scan_engine.py` | 单测 1246 全绿；去重与快照已单测验证（容器已重启加载） |
| **容器镜像部署** | 本机 Docker 无法解析 `public.ecr.aws`（DNS 失败），`docker compose build` 拉不到 maven/temurin 基础镜像。改为以**本地已有镜像**为基础构建部署镜像（`Dockerfile.deploy`，仅替换 `/app/app.jar`，运行契约不变），再 `docker compose up -d --force-recreate spring-api` 重建容器；扫描器容器直接 `docker restart`（源码为挂载） | `spring-api/Dockerfile.deploy`（新增）<br>脚本：`scripts/qa/deploy-containers.ps1` | **容器 8080 上复验 7/7 通过**：D2 伪造 XFF 仍 429、D7 孤儿可见（525/526）、D8 分页 + `X-Total-Count=525`、D6 进度一致、D1 无陈旧任务、D4 配置生效 |
| **D11** AI 建议走未训练检测器 | ①Java 把平台 AI 配置（`ai_enabled`/`ai_model_path`/`ai_threshold`）随负载下发给扫描服务；②扫描服务按配置解析检测器（30s TTL 缓存，不再在导入期固定），加载失败/未配置时**显式返回 `degraded=true` + 可读 `reason`**，不再把恒定的 0.5 当作 AI 结论；③`model_version` 改为回报实际模型路径 | `api/ai/AiService.java`、`service/routers/internal_ai.py`、`core/nlp/false_positive_detector.py` | **运行时已验证**（容器 8080）：`HTTP 200`，`degraded=true`，`reason="误报检测模型加载失败，已退回规则兜底：[Errno 21] Is a directory: '/app/data/models/ft_20260924075454'"` —— 证实误报检测与恶意包模型不是同一条链路，需另行训练/接入误报模型 |

**部署注意**：`Dockerfile.deploy` 的构建上下文必须是**仓库根**（`docker build -f spring-api/Dockerfile.deploy -t opensca-spring-api:latest .`），否则 `spring-api/.dockerignore` 会排除 `target/`。网络/镜像源恢复后请改回标准路径 `docker compose build spring-api`，并删除该离线兜底文件。

**回归**：`mvn -o test` 243 项全绿；`pytest` 1246 通过 / 4 跳过；容器复验 `verify_fixes.py` 7/7 通过。

---

# 第四轮：前端 /risks 切换服务端分页（D8 收口）

| 项 | 处置 | 位置 | 验证 |
|---|---|---|---|
| 列表服务端分页 | `/risks` 由"一次拉全量 + 前端切片"改为按页请求（`page`/`size`），总数取 `X-Total-Count`；有本地过滤条件（关键词/引擎/VEX/状态）时退回"取一批（上限 500）+ 页内过滤与分页"，避免再退化成全量传输 | `web/src/api/client.js`（新增 `fetchFindingsPage`）、`web/src/pages/RiskCenter.jsx`（新增 `TablePagination`） | 前端单测 26 文件 / 187 用例全绿 |
| 统计卡口径 | 分页后前端只有当前页，用它算"极危/高危…"会失真 → 新增后端 `GET /api/findings/stats`（与列表同租户、同过滤条件，一次 GROUP BY），统计卡改读该接口 | `FindingService#stats`、`FindingController#stats`、`client.js#fetchFindingStats` | **运行时已验证**：`HTTP 200 total=525`，`bySeverity={critical:37, high:119, medium:339, low:28, info:2}` 与数据库同口径一致 |
| 导出 | 服务端分页下导出必须拉全量，否则 CSV 缺数据 → 导出前显式拉一次全量 | `RiskCenter.jsx#handleExport` | 前端单测覆盖 |
| 测试桩 | `RiskCenter.test.jsx` 的 mock 补齐 `fetchFindingsPage`/`fetchFindingStats`，断言由 `fetchFindings` 改为 `fetchFindingsPage` | `web/src/test/RiskCenter.test.jsx` | 187/187 通过 |

**效果**：`/risks` 首屏 DOM 由 **1.46MB → 203KB**，表格固定 50 行（+表头），重复渲染与全量传输问题消除。原始证据：headless 渲染 `DOM 字节=203113 表格行数=51 含分页控件=True`。

**遗留建议**：`status` 维度仍为前端过滤（值域是本地别名，服务端存的是枚举），后续可做值域映射后一并下沉服务端；有本地过滤时那 500 条上限也应随服务端参数补齐而取消。

---

# 第五轮：D11 训练接入（含数据充分性门禁）+ 断言修正

| 项 | 处置 | 位置 | 验证 |
|---|---|---|---|
| 训练接入流水线 | 新增 `fp_model_pipeline.py`：从平台库导出人工标注（复核 `FALSE_POSITIVE`→误报 / `CONFIRMED`→真实；复测 `FIXED`/`STILL_PRESENT`→真实）→ 统计 → 分层留出集训练评估 → **门禁：样本 ≥200 且留出集 F1 ≥0.60 才写模型**，否则拒绝启用并说明缺口 | `scripts/qa/fp_model_pipeline.py` | 实跑：**现有标注 23 条（真实 17 / 误报 6；来源 review 20 + retest 3），距门禁还差 177 条 → 未启用**（拒绝上线无判别力模型） |
| 检测器解析修正 | 误报模型（pickle）与恶意包模型（transformer 目录）不是同一类：解析顺序改为 `ai_config.fp_model_path` → 内置默认路径（`core/nlp/models/fp_detector.pkl`），不再误用 `ai_model_path` | `core/nlp/false_positive_detector.py#create_detector_from_config` | 运行时：未接入时 reason=「未接入误报检测模型（平台未下发 fp_model_path，内置默认路径也无模型文件），以下结果由规则兜底给出（不代表 AI 判定）」 |
| 链路冒烟（用完即撤） | 容器内用同镜像依赖训练（23 条样本，acc=0.783）→ 落盘到默认路径 → 调接口 → 撤回 | `scripts/qa/smoke-d11.ps1`、`smoke-d11-b.ps1`、`export_samples.py`、`smoke_once.py` | **双向证据**：模型就位 → `degraded=False`、`model_version` 回传实际路径（证明加载并使用了训练产物）；撤回 → `degraded=True` + 上述原因 |
| 断言修正 | `check_d8.py` 中 `X-Total-Count`（字符串）与 `stats.total`（数字）直接比较导致误报 FAIL，改为统一转 int | `scripts/qa/check_d8.py` | 逻辑修正，值一致（525 = 525） |

**如实说明**：冒烟所用模型仅 23 条样本，接口返回的 `source` 仍为 `rule`——说明 `predict()` 的 ML 分支在这条样本上未定夺，**不能据此宣称「AI 判定已生效」**。正式启用需按门禁补齐标注（≥200 条）并执行 `python scripts/qa/fp_model_pipeline.py --train`，届时再复核 `source=ml` 与留出集 F1。

**后续（数据侧，非代码）**：在平台内对风险持续做人工复核/复测即可累积标注；达到门禁后训练产物默认写入检测器默认路径，重启扫描器容器即生效。

---

# 第六轮：引擎与工具总览「四处对不上」四条全部修复

页面那节（`四处对不上的地方（N 条待办）`）来自 `inventoryIssues()`（`web/src/constants/toolInventory.js`），跨「工具清单 / 结果分块 / 后端引擎 / 导航入口」比对。修复前实跑 **warn 0 / info 1**，修复后 **warn 0 / info 0**（页面显示“四处清单已完全对齐。”）。

| # | 问题 | 修复 | 位置 | 验证 |
|---|---|---|---|---|
| 1（高） | 核心 SCA「页面写 ready、实际走 demo 数据」：容器内 `/opt/opensca/bin/opensca-cli` 是 7KB 的 `#!/bin/sh` 占位 shim，`mock = not bool(cli_path)` 且平台派发不带 `cli_path` → 必然 mock | ① 允许 `OPENSCA_CLI_PATH` 注入真实 CLI；② **mock/CLI 缺失/占位 shim 三种路径都登记降级**（复用 D9 的 `scan_degradations`，随报告出给用户，不再静默）；③ `/capabilities` 新增 `engines[{name,path,present,real,sizeBytes}]` 做运行时推导；④ 清单元 Schima `status: 'pending'` + note 写明补齐方式 | `fastapi_app.py`、`cli/opensca_wrapper.py`、`service/routers/scanner.py`、`service/scanner_models.py`、`web/src/constants/toolInventory.js` | 实测 `capabilities.engines`：**opensca-cli present=true real=false size=7463**；trivy/semgrep/osv-scanner/jelly/guarddog `real=true`；降级登记单测通过 |
| 2（中） | 去重合并产生的组合来源 `osv-scanner+trivy`（库内 56 条）无分块 → 结果页裸块，且静态检查看不到 | `RESULT_PANELS` 增 `{source:'osv-scanner+trivy', label:'多引擎一致命中（OSV + Trivy）'}`，并把它加进 trivy / osv-scanner 两个工具的 `emits`+`panels`（保证有人认领） | `web/src/constants/toolInventory.js` | 分块 19 → 20；新增用例断言“分块存在且有人认领” |
| 3（中） | 那条待办本身是**声明不实**：`emits: cn/source/version/license/malicious/PyPI/npm/Maven` 在库里从未出现（实测分布：code-clone 177 / osv-scanner 152 / trivy 77 / osv-scanner+trivy 56 / semgrep 44 / secret-builtin 17 / provenance 1 / (none) 2） | 改为 `ruleSources`（说明性字段，不进 `emits`），note 写明若要真做成分块需要的两步 | 同上 | `info` 由 1 → 0 |
| 4（低） | 一致性会悄悄退化 | 测试从“`issues.length > 0`”改为**断言 warn=0 + 每条待办必须有 detail + Pipeline 假待办不得回归 + 组合来源必须有分块 + 核心 SCA 不得谎报 ready** | `web/src/test/ToolInventory.test.jsx` | 前端 **189 passed**（新增 2 用例） |

**核对脚本**：`scripts/qa/inventory-issues.mjs`（打印四处明细与交叉核对，可接 CI；它能抓 #2 这类静态盲区）。
**遗留（环境/资产，非代码）**：放入真实 Linux OpenSCA CLI（或设 `OPENSCA_CLI_PATH`）后，核心 SCA 才会产出真实结果并把状态恢复为 ready；在此之前扫描结果里会带着“核心 SCA 走 demo”的降级标注。

**回归**：`pytest` 1246 passed / 4 skipped；`npm test` 26 文件 / 189 用例全绿。

---

# 第七轮：引擎启用级排查（三条待确认 + 能力矩阵）

排查方法、运行期证据与完整矩阵见 `docs/testing/engine-enable-matrix.md`（可复跑：`scripts/qa/engine-enable-sweep.ps1`，本次 `scan_task id=55`）。

**结论**：多数"看起来没有"的能力其实**已实现但 0 产出**——`core/engines/` 17 个引擎模块、`core/rules/` 13 个规则模块均在库；本次开满 13 个平台开关后实际产出仅 `semgrep 6 / zizmor 5 / code-clone 1 / secret-builtin 1`。最大杠杆是**依赖解析**：trivy/osv 拿不到依赖图时，depreach/license/version/source_risk/activity/lifecycle 等一批规则集体无输入。

**本轮新增三条待确认（均为首次观测，未修）**：

1. **`docker-entrypoint.sh` 的 `OPEN_SCA_CLI_PATH` 自动导出未落到进程**：降级明细为 `mock=true cli_path=(empty)`（走 mock 分支，说明进程内两个变量名皆空）。影响：核心 SCA 必然走 demo，即使 shim 可执行、entrypoint 有导出逻辑。
2. **评分口径异常**：scan 55 有 14 条 finding（含 2 条 high）但 `overall_score=0.0`、`overall_level="None"`；对照 scan 45 为 `Critical`。疑似仅统计 `vulnerability` 类别（本次为 IaC/CI-CD/code_quality），需确认是有意口径还是缺陷。
3. **`container_config` 有输入不产出**：`enableContainerCheck=true` + 目标含无 `USER` 的 Dockerfile（规则实现里有该条目），产出 0；同目标 Semgrep 的 `dockerfile.security.missing-user` 命中，证明文件已进入扫描范围。

**另需收敛的口径**：平台入口（Java `ScanController`）仅 13 个开关，扫描器 `ScannerTaskCreateRequest` 支持 19 项；`dast_url` / `enable_iast` / `enable_fuzzing` / `enable_llm` / `enable_summary` / `enable_compliance` 六项在 Java 侧无透传（DAST/IAST/模糊测试因此属"引擎已实现、接入通道缺失"）。
