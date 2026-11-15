-- V21 的回滚：删除报告的客户归属列。
--
-- ⚠️ 前置条件：必须先回滚 V20（customer 表），否则本列的外键语义悬空。
-- 数据丢失：报告与客户的关联丢失，报告中心按客户筛选失效（报告本身仍在）。

ALTER TABLE report
  DROP INDEX idx_report_customer,
  DROP COLUMN customer_id;
