-- 人工确认事实（评估人对"平台查不到、只能人工确认"的那几项的确认结果）。
--
-- 为什么需要：R7/R9/R10/R11 四条规则的判据（是否仅从内部资产库引用、是否做过替代品分析、
-- 是否提供源代码审计报告、是否有安全配置基线 / 容器是否 root 运行）**平台侧根本查不到**，
-- 只能由评估人确认。没有这张表，这四条规则永远"无数据不预填"——
-- 自动回填的上限被卡在 5 条（总绑定 9 条）。
--
-- 口径（与扫描服务 core/checklist/facts_source.py 的 MANUAL_FACT_KEYS 一致）：
--   external_registry_only / has_alternative_analysis / audit_report_present /
--   config_baseline_present / container_runs_as_root  —— 布尔
--   eol_components —— 字符串数组（已停止维护的组件清单）
-- 行的存在 = 已确认；**删掉行 = 回到"未确认"**（而不是存 false）——这是"取不到 ≠ 查了没有"的落库形式。
--
-- 值编码：布尔存 'true'/'false'；数组存 JSON 数组文本（读取用 readStringList）。
CREATE TABLE IF NOT EXISTS checklist_manual_fact (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  assessment_id BIGINT NOT NULL,
  fact_key VARCHAR(64) NOT NULL,
  fact_value VARCHAR(500) NOT NULL,
  confirmed_by VARCHAR(120) NULL,
  confirmed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_manual_fact_assessment FOREIGN KEY (assessment_id)
    REFERENCES checklist_assessment (id) ON DELETE CASCADE,
  UNIQUE KEY uk_manual_fact (assessment_id, fact_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
