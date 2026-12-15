-- 回滚 V27：去掉资产的 (project_id, name, version) 唯一约束
-- 回滚脚本：手工执行
-- 说明：只删约束，不删数据。

ALTER TABLE asset DROP INDEX uk_asset_project_name_version;
