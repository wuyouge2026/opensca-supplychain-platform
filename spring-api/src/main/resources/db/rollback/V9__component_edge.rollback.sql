-- 回滚 V9：删除依赖边表。
--
-- 注意：本表是"可由扫描产物重建"的派生数据——删掉不丢真相源（SBOM 仍在 MinIO、
-- 扫描任务仍在 scan_task），需要时重新跑一次扫描即可回填。因此回滚比 V8（VEX 人工判定，
-- 删了就丢结论）风险低得多。
-- 执行前建议先备份（scripts/backup.sh）。

DROP TABLE IF EXISTS component_edge;
