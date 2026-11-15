-- V20 的回滚：移除客户维度。
--
-- ⚠️ 数据丢失：客户档案（被评估单位）、软件与客户的归属关系、客户级管理评估全部丢失。
-- 客户整体报告将失去归属对象，report.customer_id（V21）需先回滚，否则外键悬空。
--
-- 执行顺序（依赖倒序）：先解除 checklist_assessment 的列/外键，再解除 project，
-- 最后删 customer 表。project_id 的可空性恢复为 NOT NULL 前，必须确认没有客户级
-- 评估行（project_id IS NULL）残留，否则会因约束失败。

-- 3. 管理评估：恢复 project_id 非空并按项目口径约束
DELETE FROM checklist_assessment WHERE project_id IS NULL;

ALTER TABLE checklist_assessment
  DROP FOREIGN KEY fk_assessment_customer;

ALTER TABLE checklist_assessment
  DROP INDEX idx_assessment_customer,
  DROP COLUMN customer_id,
  DROP COLUMN scope,
  MODIFY project_id BIGINT NOT NULL;

-- 2. 软件归属
ALTER TABLE project
  DROP FOREIGN KEY fk_project_customer;

ALTER TABLE project
  DROP INDEX idx_project_customer,
  DROP COLUMN customer_id;

-- 1. 客户实体
DROP TABLE IF EXISTS customer;
