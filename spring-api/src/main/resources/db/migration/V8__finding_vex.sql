-- finding 表的 VEX（漏洞可利用性）声明列。
--
-- 为什么单独立一组列，而不是复用 finding.status：
--   status 表达"研判流程走到哪一步"（OPEN/CONFIRMED/FIXED...），VEX 表达"该漏洞在本产品中
--   是否实际可利用"。两者语义不同（VEX 还可能来自外部 OpenVEX 文档），合并会让历史复核语义被污染。
--
-- 为什么不用 JSON 列：VEX 状态要参与筛选与统计（执行摘要按状态聚合、报告双口径），独立列才能建索引；
--   只有理由/来源是短枚举，也不需要 JSON 的表达力。
--
-- 默认值 NOT_STARTED：存量 finding 一律"未做判定"，绝不默认"不受影响"——默认放行等于静默豁免。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V8__finding_vex.rollback.sql（手工执行）

ALTER TABLE finding
  ADD COLUMN vex_status VARCHAR(32) NOT NULL DEFAULT 'NOT_STARTED',
  ADD COLUMN vex_justification VARCHAR(64) NULL,
  ADD COLUMN vex_source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
  ADD COLUMN vex_updated_by VARCHAR(120) NULL,
  ADD COLUMN vex_updated_at TIMESTAMP NULL;

CREATE INDEX idx_finding_vex_status ON finding (vex_status);
