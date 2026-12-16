-- Copilot 技能使用统计（V34，2026-12-16 渐进式披露技能机制）。
--
-- 为什么按技能名聚合而不是按次落行：统计面要回答的只有三个问题——哪个技能被加载得最多、
-- 成功率多少、最近一次是什么时候（前端技能页渲染热度与健康状况）。逐次落行会让表无限增长，
-- 而运营并不需要逐次明细（对话审计 COPILOT_CHAT / COPILOT_SKILL_SCRIPT_EXEC 已留痕）。
-- 因此一行一个技能，UPSERT 累加计数；不存租户/用户维度——技能是平台级资产，不是租户数据。
--
-- 写入语义：CopilotSkillStats.touch(name, ok) 走 INSERT ... ON DUPLICATE KEY UPDATE
-- total = total + 1, success/failed 相应累加, last_used_at = CURRENT_TIMESTAMP。
-- 计数允许偏离（进程崩溃丢一次计数可接受）：统计不参与任何业务判断，不为其引入事务开销。
--
-- 无外键：技能目录可能被管理员删除（目录即真相源），统计行保留用于回顾历史热度；
-- name 对不上任何目录时前端把它标记为「已删除技能」即可。
--
-- 回滚脚本：见 src/main/resources/db/rollback/V34__copilot_skill_stats.rollback.sql（手工执行）

CREATE TABLE copilot_skill_stats (
  name VARCHAR(120) NOT NULL,
  total BIGINT NOT NULL DEFAULT 0,
  success BIGINT NOT NULL DEFAULT 0,
  failed BIGINT NOT NULL DEFAULT 0,
  last_used_at TIMESTAMP NULL DEFAULT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
