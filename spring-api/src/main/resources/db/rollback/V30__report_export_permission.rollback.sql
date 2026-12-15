-- 回滚 V30：移除 report:export 权限点及其全部授权。
--
-- 执行顺序：先删 role_permission 授权行（外键 fk_rp_permission 指向 permission.code），
-- 再删权限点本身。
--
-- 注意：撤销授权后，没有 ADMIN 角色的用户将无法再提案/确认 Copilot 报告生成动作
-- （提案与确认都按 report:export 判权）。页面端点 POST /api/projects/{id}/reports 的
-- 历史行为不受影响——该端点未挂动作权限注解，判权不查 permission 表。
-- 人工执行，Flyway 不会自动运行。

DELETE FROM role_permission WHERE permission = 'report:export';
DELETE FROM permission WHERE code = 'report:export';
