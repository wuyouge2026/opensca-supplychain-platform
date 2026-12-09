# OpenSCA 平台状态总览（2026-12-09）

> 本文档由 2026-12-09 全面巡检刷新；后续以 git log 与本文同步更新为准。

## 当前版本基线

- 代码：master @ 6f597fcd（P0 数据完整性修复）+
  0cb32f82（P1 登录节流 Redis 化）
- 前端测试：293 passed；后端测试：264 passed
- 平台：10 容器 compose（web/spring-api/api/worker/beat/training-worker/
  redis/mysql/minio/rulehub），全部 healthy

## 已交付的关键能力（按时间）

| 日期 | 内容 | 提交 |
|---|---|---|
| 12-04 | 引擎版本门禁脚本 | scripts/verify-engine-versions.py |
| 12-08 上午 | 阶段A视觉移植 / 阶段B组件抽取 / 阶段C i18n 基础设施 | 7796663b / 27dcc2c7 / 70c4123e |
| 12-08 下午 | 导航扁平化→按评估业务流 8 组重排 | 87443db6 / 347ea47f |
| 12-08 下午 | 扫描创建接入客户上下文（R1-R3） | fa501002 |
| 12-08 下午 | 事后归档 R4（attach-project 接口+详情页入口） | d8894b9f |
| 12-08 下午 | 批量归档 16 个 NULL 任务，客户聚合链打通 | （SQL 数据修正） |
| 12-08 下午 | MySQL 每日备份（02:30，保留 14 份） | 136232a5 |
| 12-09 上午 | P0：19 个无主项目归位 + 项目创建客户必填 | 6f597fcd |
| 12-09 上午 | P1：LoginThrottle 迁 Redis + 备份连续失败告警 | 0cb32f82 |
| 12-09 中午 | 引擎巡检周任务 + audit_log 归档月任务 | （本文提交） |

## 数据现状

- 客户 2 个：国家能源局（3 项目 / 895 finding）、冒烟客户-示例（19 项目 / 780 finding）
- 无主项目 / 无主任务 / 无主 finding：全部 0（客户聚合链完整）
- audit_log：1131 行，90 天归档任务已配置（2027-01-01 首跑）

## 运维任务（Windows 计划任务）

| 任务名 | 周期 | 目的 |
|---|---|---|
| OpenSCA-MySQL-Backup | 每日 02:30 | mysqldump → zip，保留 14 份 |
| OpenSCA-Engine-Check | 每周一 08:00 | 引擎版本 pin 与源码仓库一致性校核 |
| OpenSCA-Audit-Archive | 每月 1 日 03:00 | audit_log 90 天前记录移冷表 |

日志位置：`D:\AI编程项目\供应链\backups\`（mysql/ 与 engine-checks/）。
脚本运行副本在 `C:\OpenSCA-backup\`（纯 ASCII 路径，规避 schtasks 中文编码坑）。

## 已知问题与排期（2026-12-09 巡检）

### 未解决（需外部输入或较大工作量）

1. **cn_vuln 国内漏洞库仅 71 条**——需要客户提供 CNNVD/CNVD 导出文件，
   到手后 `--merge-cnvuln` 合并（阻塞：外部数据）。
2. **GitHub CI 因账户账单失败**——需在 GitHub Billing & plans 处理（阻塞：账户）。
3. **GitHub 匿名配额耗尽**——activity-snapshot 生成需配置 GITHUB_TOKEN。
4. **i18n 接入率 1/47 页**——阶段 C 只建基础设施；全量迁移约 5-8 天，
   待英文需求出现再启动（已确认的"稳"方案）。
5. **前端 HTTP 明文**——内网部署可接受；跨网段需上反代+TLS（部署形态决策）。

### 观察项（无需立即行动）

- 8 个 FAILED 任务已完成归因盘点（引擎路径校验 2 / 超时 3 / runtime_mode
  变量 bug 2 / MinIO 对象缺失 1），错误信息完整可读，详情见
  docs/failed-task-triage-20261209.md。
- 容器内存（mysql 459MB / spring-api 368MB / 宿主 9.7GB）余量充足。
- D 盘 18.9 GB 可用（上次 0 GB 事故后稳定）。

## 环境关键信息

- Windows + Docker Desktop；数据卷 opensca_opensca-mysql（宿主磁盘持久化）
- 端口：web :80（0.0.0.0）、spring-api :9000、api :8000、mysql :3307
- 管理员密码在 opensca/.env 的 OPENSCA_ADMIN_PASSWORD
- JDK 21：D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2；Maven 3.9.16
- 自动同步任务（12:00）会半路提交进行中工作——建议禁用或改专用分支
  （已发生 3 次截胡）
