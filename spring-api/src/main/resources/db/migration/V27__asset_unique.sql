-- 资产在「项目 + 组件名 + 版本」维度唯一（V27）。
--
-- 为什么现在才加：P0 给 finding.asset_id 回填时是**靠代码判断唯一**（同名同版本多条就不猜），
-- 但数据库层没有约束 —— 两条完全相同的资产会让「按名+版本找资产」产生歧义，
-- 回填与入库关联都会拿到不确定的结果。已核对现有数据无重复组，才加这个约束。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V27__asset_unique.rollback.sql（手工执行）
-- 注意：若有重复资产，需先合并/删除重复行，否则迁移会失败。

ALTER TABLE asset
  ADD UNIQUE KEY uk_asset_project_name_version (project_id, name, version);
