-- V39 回滚：删除跨阶段证据实体表（手工执行）。
--
-- ⚠️ 删除本表会丢失全部阶段证据登记（含 SHA-256 留档），执行前必须先备份：
--   CREATE TABLE project_stage_evidence_bak_20261219 AS SELECT * FROM project_stage_evidence;
--
-- 审计日志（STAGE_EVIDENCE_ADDED / STAGE_EVIDENCE_DELETED）不随本回滚删除——审计只追加。

DROP TABLE project_stage_evidence;
