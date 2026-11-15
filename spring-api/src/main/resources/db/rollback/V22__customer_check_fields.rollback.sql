-- V22 的回滚：删除客户检查所需的扩展字段。
--
-- ⚠️ 数据丢失：统一社会信用代码、单位性质、联系方式、地址、数据安全级别全部丢失。
-- 这些是民航领域网络安全检查的必填采集项，回滚后客户整体报告的「客户概况」章会缺字段，
-- 检查表相关举证也无法回溯——生产环境回滚前应先导出 customer 表。

ALTER TABLE customer
  DROP COLUMN credit_code,
  DROP COLUMN org_type,
  DROP COLUMN contact_phone,
  DROP COLUMN contact_email,
  DROP COLUMN address,
  DROP COLUMN security_level;
