-- 回滚 V10：删除拓扑节点表。
--
-- 与 V9（component_edge）同理：本表是可由扫描产物重建的派生数据，
-- 删掉不丢真相源（SBOM 仍在 MinIO、扫描任务仍在 scan_task）。
-- 执行前建议先备份（scripts/backup.sh）。

DROP TABLE IF EXISTS component_node;
