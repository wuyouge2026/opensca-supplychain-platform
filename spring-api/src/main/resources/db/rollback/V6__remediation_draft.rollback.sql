-- V6 回滚：移除 AI 修复建议草稿。
--
-- Flyway 社区版不会自动执行回滚脚本，需在发布事故时手工执行：
--   mysql -u <user> -p <db> < V6__remediation_draft.rollback.sql
-- 注意：执行前请确认业务代码已回滚到不依赖该表的版本。
--
-- 本表只存草稿（不是业务事实），删除不影响 finding / report 等任何业务数据；
-- 如需保留历史草稿，请先自行导出。

DROP TABLE IF EXISTS remediation_draft;
