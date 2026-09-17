-- V4 回滚：移除 scan_task 的租户归属列。
-- 回滚后扫描任务可见性回到「按 project → tenant 推导」，无项目的扫描将再次不可见。
DROP INDEX idx_scan_task_tenant ON scan_task;

ALTER TABLE scan_task DROP COLUMN tenant_id;
