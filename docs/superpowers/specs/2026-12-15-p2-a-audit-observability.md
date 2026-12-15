# P2-A：可审计 / 可观测 / 交付合规缺口修复

日期：2026-12-15
范围：`spring-api/` 与仓库根 `LICENSE`；未改动 `web/`、`opensca_scanner/`、`nginx.conf`、
`scripts/`、`deploy/`（运维子代理并行处理）。本文件记录应用侧决策与运维协同要求。

## 1. 审计事件（应用侧）

动作名集中在 `AuditService`，新增常量：

| 动作 | 调用位置 | actor | target_type / target_id | detail 字段 |
| --- | --- | --- | --- | --- |
| `AUTH_LOGIN_SUCCESS` | `AuthService.login`（令牌签发成功后） | 登录用户名 | `sys_user` / 用户 id | `username`、`userId` |
| `AUTH_LOGIN_FAILED` | `AuthService.login`（节流拒绝、未知用户、停用用户、密码错误） | 尝试的用户名 | `sys_user` / 已知用户 id，否则空串 | 已知用户：`username`、`userId`；未知用户/节流：仅 `username` |
| `SCAN_CREATED` | `ScanService.createAndDispatch`（四类入口：multipart、对象、仓库、复测） | 当前登录用户（`null` 由 `AuditService.resolveActor` 解析） | `scan_task` / 任务 id | `scanTaskId`、`projectId`（可空）、`source`（`upload`/`artifact`/`repo`/`retest`）、`formats` |
| `REPORT_DOWNLOADED` | `ReportService` 报告文件成功打开后（覆盖 `/api/reports/{id}/download`、客户门户下载、检查表报告下载等） | 当前登录用户 | `report` / 报告 id | `reportId`、`projectId`（可空）、`format` |

安全约束：

- **绝不记录密码或令牌**。认证事件的 detail 只含用户名与已知的 userId；单测断言 detail 不含
  `password`/`token` 键，也不含密码明文与 `Bearer`。
- **未知用户不泄露存在性**：未知账号的 `AUTH_LOGIN_FAILED` detail 只有 `username`，不含
  userId；抛给客户端的仍是同一句“用户名或密码错误”。停用用户、密码错误才带 userId。
- **审计失败不阻断登录**：`AuditService.record` 可能抛数据访问异常；`AuthService` 用
  `recordAuthEvent` 捕获 `RuntimeException` 并 WARN，登录成功/失败结果不受影响。业务写操作
  仍沿用原有口径（事务内审计失败回滚）。
- 扫描创建在所有四类创建入口统一记录；派发失败（任务行已落库且状态为 FAILED）也记录。
- 报告下载在 MinIO 读取成功后记录；证据 ZIP 打包内部调用 `openDownload` 时也会按份记录
  `REPORT_DOWNLOADED`（属于报告内容被读取，保留该事件）。

## 2. 审计开关决策

`AuditService.record` 原逻辑：`audit_log_enabled=false` 时只豁免
`UPDATE_SYSTEM_CONFIG`。本次改为：

- **始终记录**（不受运行时开关影响）：`AUTH_LOGIN_SUCCESS`、`AUTH_LOGIN_FAILED`、
  `UPDATE_SYSTEM_CONFIG`。
- **仍可被开关关闭**：其余普通业务审计事件。
- 保留 `system_setting.audit_log_enabled` 配置键，默认仍为开启，避免破坏既有管理界面/
  配置调用；不删除开关（删除属于破坏性配置变更）。

决策理由：关审计不能把“谁登录了”与“谁把审计关了”一起抹掉；同时保留业务审计的运行时
降级能力。该行为由 `AuditServiceTest` 固定（开关关闭时认证事件仍写库、普通事件跳过、
开关自身变更仍写库）。

## 3. 租户维度决策

本次**不新增** `audit_log.tenant_id` 列，不新增 V34 迁移，保留 actor 归因 + detail 内
已知 userId/projectId 的追溯方式。原因：

1. 归档脚本（`scripts/ops/archive-audit-log.py`，运维路径，本次未改）依赖
   `CREATE TABLE IF NOT EXISTS audit_log_archive LIKE audit_log` 与
   `INSERT INTO audit_log_archive SELECT * FROM audit_log ...`。若只给主表加列，已有冷表
   结构不会自动跟随，`SELECT *` 列数不匹配会直接让归档失败；需要运维侧同步改归档脚本
   （显式列清单或重建冷表），超出本次 `spring-api/` 范围。
2. 认证事件包含未知用户尝试，此时没有可信租户 id；写入空/猜测租户会制造错误归因。
3. 既有审计查询、归档表与前端均未消费 tenant_id；引入空值列收益有限而回归面较大。

后续若要做，应作为独立迁移（V34 + rollback）：加可空 `tenant_id`、按 actor 关联
`sys_user.tenant_id` 回填已知行、未知行为 NULL，并同步修改归档脚本的 INSERT 列清单与
归档表结构；本次不实施。

### 归档任务设计（现状记录）

`scripts/ops/archive-audit-log.py` 的逻辑：建冷表 `audit_log_archive LIKE audit_log` →
统计 90 天前记录 → `INSERT INTO audit_log_archive SELECT * ...` 后
`DELETE FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY` → 输出主表/冷表计数。
因此审计行不是彻底消失（迁入冷表），但主表确实会 `DELETE`，且冷表为同结构可变表。
本次按要求未修改运维脚本；建议运维侧后续加固（不改删除主表语义时至少保证冷表只读/备份、
归档脚本使用显式列清单以兼容未来列变更）。tenant_id 迁移前必须先处理该归档脚本的列兼容。

## 4. 可观测性：Actuator 暴露与安全

### 配置变更

`spring-api/src/main/resources/application.yml`：

```yaml
management:
  endpoints:
    web:
      exposure:
        include: health,info,prometheus
```

`pom.xml` 已有 `spring-boot-starter-actuator` 与 `micrometer-registry-prometheus`，无需新增
依赖。`/actuator/health` 行为不变，`/api/health` 与既有健康测试不受影响。

### 安全决策

选择**同端口 8080 暴露 + 依赖既有网络边界**，不另开 management port，原因是：

- 自定义 `AuthInterceptor` 只拦截 `/api/**`，actuator 本来就不在认证拦截范围内；改成独立
  management port 需要同步修改编排/抓取目标，且现有 Prometheus 配置已按 `spring-api:8080`
  对齐（运维子代理已更新 `deploy/monitoring/prometheus.yml`）。
- 当前部署拓扑下 actuator 不公网可达：`nginx.conf` 只反向代理 `/api/`、`/s3/` 与静态资源，
  没有代理 `/actuator`；`docker-compose.yml` 中 spring-api 仅发布
  `127.0.0.1:9000:8080`（回环），Prometheus 在上述容器网络内直接抓取
  `spring-api:8080/actuator/prometheus`。

**对运维/网关的明确要求（nginx 由运维子代理处理）**：公网入口 nginx 必须显式拒绝
`/actuator/**`（例如 `location ^~ /actuator/ { return 404; }`，只保留内网 Prometheus 直连
后端容器抓取）；不要将 `/actuator` 加入任何公网 location 代理；保持宿主机端口仅绑定
`127.0.0.1`。若未来直接暴露 Spring 应用端口，则必须改为独立 management port/网络 ACL
或增加认证。上述要求已写入本报告供并行运维任务落地与验收。

### 部署后验证命令

```powershell
# 1) 应用侧指标出口（宿主机回环映射 9000 → 容器 8080）
curl.exe -fsS http://127.0.0.1:9000/actuator/prometheus | Select-Object -First 20
# 期望：HTTP 200，text/plain;version=0.0.4，包含 # HELP/# TYPE 与 jvm_/http_server_requests_ 指标

# 2) 确认仅暴露预期端点（不应出现 env/beans/heapdump 等）
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:9000/actuator/env
# 期望：404

# 3) 公网入口（经 nginx）不应能读取 actuator
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1/actuator/prometheus
# 期望：404（或 nginx 显式拒绝的 403），绝不能是 200 的 Prometheus 文本
```

## 5. LICENSE

新增仓库根 `LICENSE`，为 Apache License 2.0 完整官方文本（含 APPENDIX），版权行：
`Copyright (c) 2026 OpenSCA Supply Chain`。`README.md` 的 Apache-2.0 徽章链接 `LICENSE`
现可解析。

## 6. 测试

新增/更新的纯 JUnit 5 + Mockito + AssertJ 测试（无 Spring 上下文）：

- `AuthServiceTest`：登录成功 `AUTH_LOGIN_SUCCESS`（含 actor/username/userId 且无密码令牌）；
  密码错误 `AUTH_LOGIN_FAILED`（无密码/令牌）；未知用户仅记录尝试用户名且错误消息一致；
  审计抛异常时登录仍成功。
- `AuditServiceTest`：审计开关关闭时认证成功/失败仍记录；普通业务事件跳过；审计开关自身
  变更仍记录；开关开启时普通事件记录。
- `ScanServiceDispatchConfigTest`：`createObjectTask`/`createRepoTask` 记录 `SCAN_CREATED`
  （scanTaskId/projectId/source/formats）。
- `ReportServiceDownloadAuditTest`：报告下载记录 `REPORT_DOWNLOADED`
  （reportId/projectId/format，projectId 可为空）。
- `ActuatorExposureConfigTest`：断言 classpath `application.yml` 的 exposure include 含
  `prometheus`。

运行结果：

```text
mvn -B -ntp test
Tests run: 860, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS
```

基线为 847 run / 0 failures / 4 skipped；本次新增 13 个测试，全量通过。
