-- 回滚 V3__add_tenant_scope.sql
--
-- Flyway 社区版不会自动执行回滚脚本，需在发布事故时手工执行：
--   mysql -u <user> -p <db> < V3__add_tenant_scope.rollback.sql
-- 注意：执行前请确认业务代码已回滚到不依赖 tenant_id 的版本。

ALTER TABLE sys_user DROP FOREIGN KEY fk_sys_user_tenant;
ALTER TABLE supplier DROP FOREIGN KEY fk_supplier_tenant;

DROP INDEX idx_sys_user_tenant ON sys_user;
DROP INDEX idx_supplier_tenant ON supplier;

ALTER TABLE sys_user DROP COLUMN tenant_id;
ALTER TABLE supplier DROP COLUMN tenant_id;
