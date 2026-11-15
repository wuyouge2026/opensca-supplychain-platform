-- V17 的回滚：撤销一致性索引。
--
-- ⚠️ 本迁移是**数据修复**（更新 progress/tenant_id/陈旧状态），不涉及新结构，
-- 因此数据层面的改动**不可逆**——旧值没有留档。这里只能回滚它创建的结构对象。
--
-- 若确实需要回到修复前的数据状态：只能从备份恢复 scan_task/finding 表，
-- 并接受「终态任务 progress<>100」的历史不一致重新出现。

-- 索引是幂等创建的；回滚同样幂等
SET @idx_exists := (
  SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema = DATABASE() AND table_name = 'scan_task'
    AND index_name = 'idx_scan_task_status_updated');
SET @ddl := IF(@idx_exists > 0,
  'DROP INDEX idx_scan_task_status_updated ON scan_task',
  'DO 1');
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
