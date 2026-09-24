-- D6/D7 数据一致性修复
--
-- 背景（2026-09-24 全量测试 D6/D7）：
--   1) 存在 status='COMPLETED' 但 progress<>100 的任务（种子数据与早期实现遗留），
--      与「终态⇒progress=100」的口径冲突，界面进度与统计不可信。
--   2) 部分 finding 的 project_id 为空（未绑定项目的扫描），在按项目过滤的视图里不可见。
--      上面代码已放宽为「本租户项目 OR 本租户扫描任务」，但要求 scan_task.tenant_id 可用。
--   3) 陈旧非终态任务长期停留 QUEUED（本次实测 5468 分钟），需一次性清理；
--      运行期的自动回收由 ScanTaskReaper 负责（默认 30 分钟无更新即判失败）。

-- 1) 终态与进度对齐
UPDATE scan_task SET progress = 100 WHERE status = 'COMPLETED' AND progress <> 100;

-- 2) 补齐 scan_task.tenant_id，使「未归属发现」可被同租户看见
--    a. 能由项目推导的一律按项目租户回填
UPDATE scan_task
SET tenant_id = (SELECT p.tenant_id FROM project p WHERE p.id = scan_task.project_id)
WHERE tenant_id IS NULL AND project_id IS NOT NULL;

--    b. 无项目的历史任务：仅当系统只存在一个租户时按该租户回填（否则无法安全归属，保持不可见）
UPDATE scan_task
SET tenant_id = (SELECT MIN(t.id) FROM tenant t)
WHERE tenant_id IS NULL AND project_id IS NULL AND (SELECT COUNT(*) FROM tenant) = 1;

-- 3) 清理历史陈旧任务（7 天无更新且非终态），避免界面长期显示「排队中」
UPDATE scan_task
SET status = 'FAILED',
    error_message = COALESCE(NULLIF(error_message, ''), '扫描任务长时间无进展，已由数据修复标记为失败')
WHERE status IN ('CREATED', 'QUEUED', 'RUNNING')
  AND updated_at < NOW() - INTERVAL 7 DAY;

-- 4) 回收任务的查询索引（status, updated_at）——幂等创建，避免重复建索引导致迁移失败
SET @idx_exists := (
  SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema = DATABASE() AND table_name = 'scan_task'
    AND index_name = 'idx_scan_task_status_updated');
SET @ddl := IF(@idx_exists = 0,
  'CREATE INDEX idx_scan_task_status_updated ON scan_task (status, updated_at)',
  'DO 1');
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
