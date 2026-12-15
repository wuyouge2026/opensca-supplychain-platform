-- 回滚 V33：移除 checklist:manage 权限点及其全部授权（手工执行，Flyway 不会自动运行）。
--
-- 执行顺序：
--   1. 先删 role_permission 授权行（外键 fk_rp_permission 指向 permission.code）；
--   2. 再删 permission 权限点。
--
-- 正确顺序：先回退 ChecklistAssessmentController 上的 @RequirePermission("checklist:manage")
-- 并重启服务，再执行本脚本；否则所有非 ADMIN 用户调用检查表作业写接口都会 403。
--
-- 注意：本脚本只移除权限点，不动 checklist_assessment / checklist_evidence 数据。
-- 管理评估状态与已上传证据仍保留；如需清理证据对象，请先人工导出。

DELETE FROM role_permission WHERE permission = 'checklist:manage';
DELETE FROM permission WHERE code = 'checklist:manage';
