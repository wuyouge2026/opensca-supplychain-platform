-- V40 回滚：删除例外审批实体表（手工执行）。
--
-- ⚠️ 删除本表会丢失全部例外审批留痕（谁在什么时候接受了什么风险），执行前必须先备份：
--   CREATE TABLE project_exception_approval_bak_20261219 AS
--     SELECT * FROM project_exception_approval;
--
-- 审计日志（EXCEPTION_CREATED / EXCEPTION_REVOKED / EXCEPTION_EXPIRED）不随本回滚删除——审计只追加。

DROP TABLE project_exception_approval;
