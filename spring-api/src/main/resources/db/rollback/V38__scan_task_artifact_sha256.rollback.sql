-- 回滚 V38：移除制品 SHA-256 哈希留档列（手工执行，Flyway 不会自动运行）。
--
-- 警告（数据丢失）：DROP COLUMN artifact_sha256 会删掉全部已留档的制品哈希，
--   阶段 7 门禁退回「哈希未留档」的可读失败口径，且惰性补算只对被评估的那一条
--   任务生效——其余任务要重新上传/重新登记制品才有哈希。如需保留历史，请先备份：
--     CREATE TABLE scan_task_backup_v38 AS SELECT id, artifact_sha256 FROM scan_task;
--
-- 正确顺序：先回退 ScanService/ProjectStageService 等读写本列的代码并重启服务，
--   再执行本脚本；否则服务查询会报 Unknown column。
ALTER TABLE scan_task
  DROP COLUMN artifact_sha256;
