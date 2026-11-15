-- V18 的回滚：删除 rule_id 与 source 列及其索引。
--
-- ⚠️ 数据丢失：rule_id 是从 raw_json 回填出来的派生列，回滚后按规则维度查询
-- （合规统计、规则命中率、按规则筛选）会退回到 JSON_EXTRACT 全表扫描。
-- raw_json 本身不动，因此数据仍可从 JSON 重新推导——这是本回滚相对安全的点。
--
-- 先删索引再删列。

DROP INDEX idx_finding_source ON finding;
DROP INDEX idx_finding_rule_id ON finding;

ALTER TABLE finding
  DROP COLUMN source,
  DROP COLUMN rule_id;
