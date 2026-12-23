-- 客户上下文隔离（Phase 4i）
-- 临时扫描（project_id 为空）与二进制分析历史此前只能落租户级；补 customer_id
-- 后，所有按客户视角的查询/按 ID 访问都可以在 SQL 层强制隔离。
ALTER TABLE scan_task
  ADD COLUMN customer_id BIGINT NULL AFTER project_id,
  ADD INDEX idx_scan_task_tenant_customer (tenant_id, customer_id);

UPDATE scan_task st
JOIN project p ON p.id = st.project_id
SET st.customer_id = p.customer_id
WHERE st.customer_id IS NULL;

ALTER TABLE binary_asset
  ADD COLUMN customer_id BIGINT NULL AFTER project_id,
  ADD INDEX idx_binary_asset_tenant_customer (tenant_id, customer_id);

UPDATE binary_asset ba
JOIN project p ON p.id = ba.project_id
SET ba.customer_id = p.customer_id
WHERE ba.customer_id IS NULL;
