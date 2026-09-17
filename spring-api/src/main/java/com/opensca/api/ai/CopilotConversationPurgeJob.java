package com.opensca.api.ai;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * AI Copilot 对话历史的到期清理（**跨租户全局**）。
 *
 * <p>为什么单独一个组件、自己持有 {@link JdbcTemplate}，而不是复用
 * {@link CopilotConversationService}：后者每个方法都依赖请求级 {@code TenantContext}
 * （见 {@code security/TenantContext} 记录的线程模型约定：服务层只被请求线程调用）。
 * 定时任务没有请求上下文，因此这里刻意只做"按 {@code expires_at} 全局删除"，
 * 不涉及任何租户判定，也不写用户审计。
 *
 * <p>为什么必须有它：{@link CopilotConversationService#listConversations} 只在用户
 * **再次访问**时顺带清理自己的过期会话；长期不登录的用户的过期对话会永久滞留，
 * 与"留存到期即删"的承诺不符。
 */
@Component
public class CopilotConversationPurgeJob {

  private static final Logger log = LoggerFactory.getLogger(CopilotConversationPurgeJob.class);

  /** 单批删除条数：分批可避免长事务与锁等待。 */
  private static final int BATCH_SIZE = 5000;
  /** 单次任务最多清理批数，防止一次运行吃掉过多资源。 */
  private static final int MAX_BATCHES = 20;

  private final JdbcTemplate jdbcTemplate;

  public CopilotConversationPurgeJob(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  /** 删除所有已过期的会话（消息经外键 ON DELETE CASCADE 一并删除）。 */
  @Scheduled(cron = "${opensca.copilot.purge-cron:0 30 3 * * *}")
  public void purgeExpired() {
    int total = 0;
    try {
      for (int batch = 0; batch < MAX_BATCHES; batch++) {
        int deleted = jdbcTemplate.update(
            "DELETE FROM copilot_conversation WHERE expires_at IS NOT NULL AND expires_at <= NOW() LIMIT ?",
            BATCH_SIZE);
        total += deleted;
        if (deleted < BATCH_SIZE) {
          if (total > 0) {
            log.info("Copilot 过期会话清理完成：{} 条", total);
          }
          return;
        }
      }
      // 触达批数上限说明积压量很大：必须显式告警，不能静默截断
      log.warn("Copilot 过期会话清理触达批数上限（{} 批），本次已删除 {} 条，剩余将在下次任务继续",
          MAX_BATCHES, total);
    } catch (Exception ex) {
      // 清理失败不得影响业务请求；但必须留下可发现的错误日志
      log.error("Copilot 过期会话清理失败（本次已删除 {} 条）", total, ex);
    }
  }
}
