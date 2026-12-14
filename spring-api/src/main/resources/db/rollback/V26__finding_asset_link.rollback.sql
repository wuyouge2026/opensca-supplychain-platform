-- 回滚 V26：删除 finding.asset_id 及其索引、外键。
--
-- 执行顺序：先删外键 → 再删索引 → 最后删列。顺序反了会直接失败：MySQL 拒绝删掉仍被外键
--   引用的列（错误 1553），先删列就把回滚卡在半途。代码侧也必须先回退（见下），否则服务起来后
--   每次列表/详情查询都是 BadSqlGrammar：Unknown column 'f.asset_id'。
--
-- 正确顺序：回退 FindingService / FindingDto / 前端资产详情页的 assetId 调用 → 重启服务 → 执行本脚本。
--
-- ⚠️ 数据丢失：asset_id 是本次新增的列，删列即丢掉全部「风险 ↔ 资产」关联（实测回填 911 行）。
--   这些关联可以由 V26 的回填规则从 asset + component_name/version 重新推导（回填幂等），
--   但**新扫描入库时写入的关联**若之后组件被改名或删除，就无法凭原值还原。要保留证据先备份：
--
--   CREATE TABLE finding_asset_id_backup_v26 AS
--     SELECT id, project_id, component_name, component_version, asset_id
--     FROM finding WHERE asset_id IS NOT NULL;
--
--   备份表可在确认不需要恢复能力后 DROP TABLE finding_asset_id_backup_v26。
--
-- 回滚后 GET /findings?assetId= 不再存在该过滤（多传参数会被忽略），资产详情页需恢复成
--   V26 之前的按组件名匹配行为。

ALTER TABLE finding DROP FOREIGN KEY fk_finding_asset;
ALTER TABLE finding DROP KEY idx_asset;
ALTER TABLE finding DROP COLUMN asset_id;
