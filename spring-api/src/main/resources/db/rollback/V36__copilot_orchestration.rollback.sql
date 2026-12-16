-- 回滚 V36：删除会话编排模式列（手工执行，Flyway 不会自动运行）。
-- 警告（语义丢失）：orchestration 是 V36 新增列，删列后已持久化的「深度委派」标记丢失，
-- 存量会话回滚后全部退回单代理语义。回滚前如需保留，请先备份：
--   CREATE TABLE copilot_conversation_orchestration_backup_v36 AS
--     SELECT id, orchestration FROM copilot_conversation WHERE orchestration = 'deep';
-- 正确顺序：先回退 Spring/Web 中对该列的读写并重启服务，再执行本脚本；
-- 否则服务启动后每次会话查询都会因 Unknown column 报错。
ALTER TABLE copilot_conversation
  DROP COLUMN orchestration;
