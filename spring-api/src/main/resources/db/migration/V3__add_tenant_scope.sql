-- V3: 多租户归属列（sys_user.tenant_id / supplier.tenant_id）
--
-- 背景：project/workspace 已有 tenant_id，但 sys_user 与 supplier 没有，
-- 导致"当前用户属于哪个租户"无法在服务端判定，业务查询也无法做租户隔离。
-- 本迁移补齐这两列，并把存量数据回填到 default 租户。
--
-- 回滚：见 src/main/resources/db/rollback/V3__add_tenant_scope.rollback.sql（手工执行）

ALTER TABLE sys_user
  ADD COLUMN tenant_id BIGINT NULL;

ALTER TABLE supplier
  ADD COLUMN tenant_id BIGINT NULL;

UPDATE sys_user
SET tenant_id = (SELECT id FROM tenant WHERE code = 'default')
WHERE tenant_id IS NULL;

UPDATE supplier
SET tenant_id = (SELECT id FROM tenant WHERE code = 'default')
WHERE tenant_id IS NULL;

CREATE INDEX idx_sys_user_tenant ON sys_user (tenant_id);
CREATE INDEX idx_supplier_tenant ON supplier (tenant_id);

ALTER TABLE sys_user
  ADD CONSTRAINT fk_sys_user_tenant FOREIGN KEY (tenant_id) REFERENCES tenant (id);

ALTER TABLE supplier
  ADD CONSTRAINT fk_supplier_tenant FOREIGN KEY (tenant_id) REFERENCES tenant (id);
