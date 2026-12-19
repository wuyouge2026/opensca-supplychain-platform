-- V41 回滚：删除 finding / report / audit_log 的 tenant_id 列与索引（手工执行）。
--
-- ⚠️ 删列丢掉已落库的租户标识（新写入路径自本迁移起都会写值），执行前必须先备份三列：
--   CREATE TABLE finding_tenant_bak_20261219    AS SELECT id, tenant_id FROM finding;
--   CREATE TABLE report_tenant_bak_20261219     AS SELECT id, tenant_id FROM report;
--   CREATE TABLE audit_log_tenant_bak_20261219  AS SELECT id, tenant_id FROM audit_log;
--
-- 回滚后既有查询继续工作（P2-c 刻意不改查询——链式隔离不受影响）；
-- 但新写入路径在代码层已带 tenant_id 值，需随代码版本一起回退。

DROP INDEX idx_finding_tenant ON finding;
ALTER TABLE finding DROP COLUMN tenant_id;

DROP INDEX idx_report_tenant ON report;
ALTER TABLE report DROP COLUMN tenant_id;

DROP INDEX idx_audit_log_tenant ON audit_log;
ALTER TABLE audit_log DROP COLUMN tenant_id;
