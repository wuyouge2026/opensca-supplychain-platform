-- 回滚 V31：删除资产评估字段与 tenant_id（手工执行，Flyway 不会自动运行）。
--
-- 执行顺序：先删索引 → 再按新增的相反顺序删列（tenant_id → owner → criticality → asset_type）。
-- 先删索引是为了不依赖 MySQL 随列自动删索引的行为，回滚脚本每一步都可直接执行。
--
-- 警告（数据丢失）：asset_type / criticality / owner 与 tenant_id 都是 V31 新增列，
--   删列即丢掉人工维护的资产类型、重要性、负责人以及租户归属。回滚前请先备份：
--
--   CREATE TABLE asset_assessment_backup_v31 AS
--     SELECT id, asset_type, criticality, owner, tenant_id FROM asset;
--
-- 正确顺序：先回退资产读写 API（AssetService / AssetDto / AssetController）中对这些列的
--   读写并重启服务，再执行本脚本；否则服务起来后每次资产查询都会因 Unknown column 报错。

ALTER TABLE asset DROP INDEX idx_asset_tenant;
ALTER TABLE asset DROP INDEX idx_asset_project_name;

ALTER TABLE asset
  DROP COLUMN tenant_id,
  DROP COLUMN owner,
  DROP COLUMN criticality,
  DROP COLUMN asset_type;
