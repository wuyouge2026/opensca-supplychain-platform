-- 回滚 V8：删除 VEX 相关索引与列。
--
-- 注意：回滚会丢失已登记的 VEX 判定（谁在何时把哪条风险判为"不受影响"），
-- 这些信息同时存在于 audit_log（action=VEX_FINDING）中，因此即便回滚仍可追溯。
-- 执行前请先备份（scripts/backup.sh）。

DROP INDEX idx_finding_vex_status ON finding;

ALTER TABLE finding
  DROP COLUMN vex_updated_at,
  DROP COLUMN vex_updated_by,
  DROP COLUMN vex_source,
  DROP COLUMN vex_justification,
  DROP COLUMN vex_status;
