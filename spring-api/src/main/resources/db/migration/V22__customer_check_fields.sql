-- V22: 客户信息字段扩展（网络安全检查需要的被评估单位信息，2026-11-04）
-- 依据：民航领域网络安全检查对被评估单位的采集要求（统一社会信用代码/单位性质/
--       联系方式/地址/数据安全级别），结合客户整体报告"客户概况"章所需。
-- 现有 name/code/contact/industry/description/status 保持不动，以下为新增列。

ALTER TABLE customer
  ADD COLUMN credit_code VARCHAR(50) NOT NULL DEFAULT '' COMMENT '统一社会信用代码',
  ADD COLUMN org_type VARCHAR(60) NOT NULL DEFAULT '' COMMENT '单位性质（国有企事业单位/民营/中外合资/外商独资/其他）',
  ADD COLUMN contact_phone VARCHAR(30) NOT NULL DEFAULT '' COMMENT '联系人手机号',
  ADD COLUMN contact_email VARCHAR(120) NOT NULL DEFAULT '' COMMENT '联系人邮箱',
  ADD COLUMN address VARCHAR(300) NOT NULL DEFAULT '' COMMENT '单位地址',
  ADD COLUMN security_level VARCHAR(40) NOT NULL DEFAULT '' COMMENT '数据安全级别（如：公开/内部/敏感/涉密）';

-- 回滚脚本（AGENTS.md 硬性要求；Flyway 不自动执行，人工执行）：
-- ALTER TABLE customer
--   DROP COLUMN credit_code,
--   DROP COLUMN org_type,
--   DROP COLUMN contact_phone,
--   DROP COLUMN contact_email,
--   DROP COLUMN address,
--   DROP COLUMN security_level;
