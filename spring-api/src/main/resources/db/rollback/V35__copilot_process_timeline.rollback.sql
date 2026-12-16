-- 回滚 V35：删除消息处理过程时间线两列（手工执行，Flyway 不会自动运行）。
-- 警告（数据丢失）：process_json / duration_ms 是 V35 新增列，删列即丢掉已持久化的
-- 过程时间线；回滚前如需保留，请先备份：
--   CREATE TABLE copilot_message_process_backup_v35 AS
--     SELECT id, process_json, duration_ms FROM copilot_message WHERE process_json IS NOT NULL;
-- 正确顺序：先回退 Spring/Web 中对这两列的读写并重启服务，再执行本脚本；
-- 否则服务启动后每次会话详情查询都会因 Unknown column 报错。
ALTER TABLE copilot_message
  DROP COLUMN process_json,
  DROP COLUMN duration_ms;
