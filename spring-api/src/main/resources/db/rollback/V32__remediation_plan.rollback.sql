-- 回滚 V32：移除整改计划表与 remediation:manage 权限点（手工执行，Flyway 不会自动运行）。
--
-- 执行顺序：
--   1. 先删 role_permission 授权行（外键 fk_rp_permission 指向 permission.code）；
--   2. 再删 permission 权限点；
--   3. 最后删 remediation_plan 表。
--
-- 警告（数据丢失）：DROP TABLE remediation_plan 会删掉全部整改计划与闭环验证记录。
--   如需保留历史，请先备份：
--     CREATE TABLE remediation_plan_backup_v32 AS SELECT * FROM remediation_plan;
--
-- 正确顺序：先回退 RemediationPlanController/RemediationPlanService 等依赖本表与
--   remediation:manage 的代码并重启服务，再执行本脚本；否则服务查询会报 Unknown table。
--
-- 移除权限点后，ADMIN/USER 都不再拥有 remediation:manage；重新上线 V32 时按迁移重新授予。

DELETE FROM role_permission WHERE permission = 'remediation:manage';
DELETE FROM permission WHERE code = 'remediation:manage';
DROP TABLE IF EXISTS remediation_plan;
