package com.opensca.api.ai;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * 技能使用统计（copilot_skill_stats，V34）：按技能名聚合的加载/执行计数。
 *
 * <p><b>为什么聚合而不是逐次落行：</b>统计面要回答「哪个技能用得多、成功率多少、最近何时用」，
 * 逐次明细由审计流水（COPILOT_CHAT / COPILOT_SKILL_SCRIPT_EXEC）负责；聚合行 UPSERT 累加即可，
 * 表不会无限增长。
 *
 * <p><b>降级语义：</b>统计不参与任何业务判断。表不存在（回滚后、或 V34 尚未执行）时静默返回，
 * 绝不让缺表把技能加载或脚本执行变成失败——问题可见性靠 {@code GET /skills/stats} 返回空列表。
 */
@Component
public class CopilotSkillStats {

  private static final String UPSERT = """
      INSERT INTO copilot_skill_stats (name, total, success, failed, last_used_at)
      VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
      ON DUPLICATE KEY UPDATE
        total = total + VALUES(total),
        success = success + VALUES(success),
        failed = failed + VALUES(failed),
        last_used_at = CURRENT_TIMESTAMP
      """;

  private static final String SELECT_ALL =
      "SELECT name, total, success, failed, last_used_at FROM copilot_skill_stats ORDER BY total DESC, name";

  private final JdbcTemplate jdbcTemplate;

  public CopilotSkillStats(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  /**
   * 记一次使用（技能加载或脚本执行）。
   *
   * @param skillName 技能名（空白直接忽略——上游守卫已保证合法名，这里只是防御）
   * @param ok 工具结果是否成功（脚本执行看 exitCode==0，加载看是否取到包）
   */
  public void touch(String skillName, boolean ok) {
    if (skillName == null || skillName.isBlank()) {
      return;
    }
    try {
      jdbcTemplate.update(UPSERT, (Object[]) new Object[] {
          skillName.trim(), 1, ok ? 1 : 0, ok ? 0 : 1});
    } catch (RuntimeException e) {
      // 统计失败不拖垮主流程（缺表 / 连接抖动）：主流程的成败已由审计与工具结果承载
    }
  }

  /** 全部统计行（按使用次数倒序）；缺表返回空列表。 */
  public List<Map<String, Object>> list() {
    try {
      return jdbcTemplate.queryForList(SELECT_ALL);
    } catch (RuntimeException e) {
      return List.of();
    }
  }
}
