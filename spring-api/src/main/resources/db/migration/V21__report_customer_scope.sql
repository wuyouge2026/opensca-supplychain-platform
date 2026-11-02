-- V21: 客户整体报告的归属列
-- report 行挂客户（business_task_id = cust:{customerId}），使报告中心租户范围校验
-- 能覆盖"无管理评估（纯技术汇总降级）"的客户报告行。
ALTER TABLE report
  ADD COLUMN customer_id BIGINT NULL,
  ADD INDEX idx_report_customer (customer_id);

-- 存量回填：business_task_id = cust:{customerId} 的行按编号解析回填
UPDATE report r
  JOIN customer c ON c.id = CAST(SUBSTRING(r.business_task_id, 6) AS UNSIGNED)
  SET r.customer_id = c.id
  WHERE r.business_task_id LIKE 'cust:%' AND r.customer_id IS NULL;

-- 回滚脚本（人工执行）：
-- ALTER TABLE report DROP INDEX idx_report_customer, DROP COLUMN customer_id;
