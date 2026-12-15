-- 回滚 V28：移除客户门户角色/权限与用户客户绑定列。
--
-- 执行顺序：
--   1) 先删 CUSTOMER 的授权行与权限点（role_permission.permission 有外键指向 permission.code）；
--   2) 再删 CUSTOMER 角色关联行与角色行（sys_user_role.role_id 有外键指向 sys_role.id）；
--   3) 最后删 sys_user 的 customer_id 列（先删外键与索引，再删列）。
--
-- 注意：
--   - 若已有客户门户账号，删除 CUSTOMER 关联行后这些账号会退回 sys_user.role 兜底；
--     为了避免回滚后出现"角色仍是 CUSTOMER 但既无门户权限又被拦截器挡住"的死账号，
--     这里把 sys_user.role = 'CUSTOMER' 一并改为 'USER'（仅改旧展示列，不改其它用户）。
--     需要保留原角色的话请先备份 sys_user / sys_user_role。
--   - 本脚本删除后无法从业务数据重建 CUSTOMER 绑定，执行前先备份（scripts/backup.sh）。
--   - 人工执行，Flyway 不会自动运行。

DELETE FROM role_permission WHERE role_code = 'CUSTOMER' AND permission = 'portal:view';
DELETE FROM permission WHERE code = 'portal:view';

DELETE ur FROM sys_user_role ur
JOIN sys_role r ON r.id = ur.role_id
WHERE r.code = 'CUSTOMER';
DELETE FROM sys_role WHERE code = 'CUSTOMER';

UPDATE sys_user SET role = 'USER' WHERE role = 'CUSTOMER';

ALTER TABLE sys_user DROP FOREIGN KEY fk_sys_user_customer;
ALTER TABLE sys_user DROP INDEX idx_sys_user_customer;
ALTER TABLE sys_user DROP COLUMN customer_id;
