-- 回滚 V34：删除 Copilot 技能使用统计表。
--
-- 本表只存聚合计数（total/success/failed/last_used_at），删掉丢的是历史热度统计，
-- 不影响任何业务数据；技能目录与技能本体在文件系统里，不受回滚影响。
-- 执行前先备份（scripts/backup.sh）；回滚后技能的加载与脚本执行仍正常，
-- 只是统计不再落库（CopilotSkillStats 对缺表按「统计不可用」静默降级，不影响工具返回）。

DROP TABLE IF EXISTS copilot_skill_stats;
