-- V16 的回滚：删除复测执行化新增的列。
--
-- ⚠️ 数据丢失：
--   - finding_retest.result / previous_status / finished_at 丢失 → 已有复测结论不可追溯；
--   - scan_task.dispatch_json 丢失 → 复测无法按原引擎开关重扫，只能按默认开关（复测结论可信度下降）。
--
-- 回滚后行为：复测退化为「插一条 CREATED 记录 + finding 置 RETESTING」，回到人工闭环。

ALTER TABLE scan_task
  DROP COLUMN dispatch_json;

ALTER TABLE finding_retest
  DROP COLUMN finished_at,
  DROP COLUMN previous_status,
  DROP COLUMN result;
