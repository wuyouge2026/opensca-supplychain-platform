-- V10 回滚（手工执行）：撤销 finding.rule_id / source 列化
-- 执行前确认无依赖该列的查询/索引在用（Spring 已回退到旧版本时才可执行）。

DROP INDEX idx_finding_source ON finding;
ALTER TABLE finding DROP COLUMN source;
DROP INDEX idx_finding_rule_id ON finding;
ALTER TABLE finding DROP COLUMN rule_id;
