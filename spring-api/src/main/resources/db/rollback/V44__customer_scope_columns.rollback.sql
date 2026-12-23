-- 回滚 V44：移除扫描任务与二进制分析历史的客户归属列。
-- 人工执行，Flyway 不会自动运行。
ALTER TABLE scan_task
  DROP INDEX idx_scan_task_tenant_customer,
  DROP COLUMN customer_id;

ALTER TABLE binary_asset
  DROP INDEX idx_binary_asset_tenant_customer,
  DROP COLUMN customer_id;
