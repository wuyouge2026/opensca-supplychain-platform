# 内网单客户交付收尾批

日期：2026-12-16
范围：交付面最后三项（报告占位接线 / LLM 匿名化 / 备份演练）+ 部署验证
提交：`7bf8fb52`（报告接线）+ `866f3acd`（匿名化）+ `c9743d01`（备份演练）

---

## 一、报告「风险登记 / 处置计划 / 整改优先级」接真实数据 ✅

`remediation_plan`（V32 实体）接入检查表报告装配链（`7bf8fb52`，仅后端，无迁移）：

| 报告章节 | 数据来源 | 映射 |
|---|---|---|
| 风险登记（risks） | **未关闭**的计划（OPEN/IN_PROGRESS） | desc=标题、stage=关联发现严重度、action=措施、owner、due；状态并入 note |
| 处置计划（treatments） | **全部**计划（含已关闭） | strategy=■缓解/接受/转移/避免、action=措施+状态、owner、due |
| 整改优先级（priorities） | 未关闭计划 | 关联 critical→P0、high→P1、其余→P2 |

- 优先级：调用方 blocks > 自动装配（`containsKey` 补缺不覆盖）> 「未填写」占位（无计划时保持原兜底）
- 上限：risks 20 / treatments 20 / priorities 10；CUSTOMER 口径聚合客户下全部项目（三层租户谓词）
- **实测**：作业 7 报告 660（42,620B）——docx 内含计划标题「升级 lodash 到 4.17.21」✅、策略「缓解」✅、负责人「张三」✅
- 评估人结论列（可能性/影响/残余验证）留空不代填——语义正确

## 二、LLM 路径匿名化默认收紧 ✅（数据外泄风险关闭）

- 默认值反转：`llm_anonymize_paths` 默认 **true**（显式设过 false 的保持 false）
- 全链路对齐：Spring 视图 fallback true → `ScannerTaskRequest` 新增 `anonymize_paths` 从 aiConfig 透传（缺省 true）→ scanner 两模型默认 True（源码 + docker rootfs 同步）→ 前端表单对齐
- **实测**：`GET /system/ai-config` → `llm_anonymize_paths: true` ✅
- 效果：无显式配置时，客户源码路径/文件名不再以明文发往外部 LLM

## 三、备份恢复演练 ✅（首次真实演练，RTO 有实测值）

| 项 | 结果 |
|---|---|
| MySQL 恢复 | 恢复到临时 schema **25.4s**；43 表 = dump CREATE TABLE 数；行数差全为时点差；3 组业务行 SHA256 与现库逐字节一致；演练后已 DROP |
| MinIO 恢复 | 解包 **26.1s**，1085 文件/5.89GB；2 个 ~800MB 对象 SHA256 与生产卷（:ro 挂载比对）一致 → **5.6GB 客户源码确在备份内且可恢复** |
| 12-14 包完整性 | tar tzf exit 0，2160 条目，非截断（截断仅 12-15 包） |
| 脚本加固 | backup.sh 补 `gzip -t` + 无条件 `tar tzf` 双校验；任一失败不写 `.complete` |
| RTO 实测 | MySQL 25.4s / MinIO 26.1s（不含应用切换与校验人工时间） |
| 约束遵守 | 生产库/卷只读；演练产物已清理；`OpenSCA-Daily-Backup` 保持 Disabled（按你要求） |

## 门禁

| 项 | 结果 |
|---|---|
| 后端 | **880 run / 0 failures / 4 skipped**（869 + 11） |
| 扫描器 | **2058 passed / 1 skipped / 0 failed**（2055 + 3） |
| 部署 | api / spring-api / web 三容器 healthy，实测全过 |
| 仓库 | 已推送（远端含本轮全部提交） |

## 内网单客户交付清单（收尾后状态）

| 项 | 状态 |
|---|---|
| 全流程链路（客户→项目→资产→技术+管理评估→整改→报告） | ✅（客户级已复活） |
| 复测可信性（引擎覆盖闸门） | ✅ |
| 扫描生命周期兜底（reaper） | ✅ |
| 资产可信（聚合修正+字段） | ✅ |
| 整改实体与闭环（实体+状态机+报告接线） | ✅ |
| 管理评估生命周期+证据 | ✅ |
| 引擎诚实化（cnVuln 113k 真库 / codeClone FP-73% / 空转开关） | ✅ |
| LLM 匿名化默认 | ✅ |
| 备份可恢复（演练实证 + MinIO 确认） | ✅ 脚本已加固；**任务仍 Disabled**（恢复只需 `schtasks /change /tn "OpenSCA-Daily-Backup" /enable`，建议先补 12-14 的 `.complete` 标记或重跑一次全量备份） |
| 监控 | ✅ /actuator/prometheus（前门已挡） |
| LICENSE / 交付文档 | ✅ |
| TLS | ⚠️ 模板已备未启用（对外/跨网段前执行 `scripts/enable-tls.ps1`） |
| 多租户 SaaS 化 | ❌ 明确不在交付形态内（管理面租户化已做基础） |

**结论：内网单客户形态的交付闭环已完成。** 剩余两项运维动作（启用备份任务、启用 TLS）是开关级操作，随时可做。
