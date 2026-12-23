package com.opensca.api.scan;

import com.opensca.api.audit.AuditService;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * 扫描任务回收器：把长期无进展的非终态任务判为失败，避免永久停留 QUEUED。
 *
 * <p>为什么需要（2026-09-24 全量测试 D1，高危）：扫描执行在扫描器服务的后台任务内，没有持久队列，
 * 进程中断/异常时执行上下文直接丢失；状态推进完全依赖扫描器回调，回调缺失时数据库里没有任何兜底。
 * 实测出现过两种形态：
 *
 * <ul>
 *   <li>任务创建后引擎启动一瞬间就再无日志，状态永久停在 <code>QUEUED/progress=5</code>（界面显示
 *       「排队中」），发起复测的风险永久停在 <code>RETESTING</code>；
 *   <li>历史遗留任务停留 5468 分钟（3.8 天）无人处理。
 * </ul>
 *
 * <p>判定依据是「{@code updated_at} 早于阈值」。这依赖扫描器在运行期上报心跳（见 profile/progress 回调
 * 与 {@code progress} 字段）：有进展的任务 {@code updated_at} 会持续前移，因此不会误杀正常的长扫描。
 * 阈值默认 70 分钟（高于 Go 扫描器 60 分钟任务超时），可用 {@code opensca.scan.stale-minutes} 调整。
 *
 * <p>回收动作（同一事务，保证不会只改一半）：
 *
 * <ol>
 *   <li>scan_task → FAILED，写入可读的 error_message（让界面能解释为什么失败）；
 *   <li>该任务对应的 finding_retest（RUNNING/QUEUED）→ FAILED + result=UNKNOWN + finished_at，
 *       不留「进行中」的幽灵复测；
 *   <li>仍处于 RETESTING 的 finding 回滚到复测前状态（previous_status），让风险重新可处置；
 *   <li>写审计，便于追责与统计。
 * </ol>
 */
@Component
public class ScanTaskReaper {

  private static final Logger log = LoggerFactory.getLogger(ScanTaskReaper.class);

  /** 非终态且超过该分钟数没有更新即判失败。 */
  @Value("${opensca.scan.stale-minutes:70}")
  private int staleMinutes = 70;

  @Value("${opensca.scan.reaper-enabled:true}")
  private boolean enabled = true;

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public ScanTaskReaper(JdbcTemplate jdbcTemplate, AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  /** 每 2 分钟扫一次（首启延迟 1 分钟，避免与应用启动争资源）。 */
  @Scheduled(
      fixedDelayString = "${opensca.scan.reaper-interval-ms:120000}",
      initialDelayString = "${opensca.scan.reaper-initial-delay-ms:60000}")
  public void scheduledReap() {
    if (!enabled) {
      return;
    }
    try {
      int reaped = reapStaleTasks();
      if (reaped > 0) {
        log.warn("扫描任务回收：已将 {} 个无进展任务标记失败（阈值 {} 分钟）", reaped, staleMinutes);
      }
    } catch (Exception ex) {
      // 回收失败不能影响主流程；下一轮继续尝试
      log.error("扫描任务回收执行失败：{}", ex.getMessage(), ex);
    }
  }

  /**
   * 回收一次，返回被标记失败的任务数。
   *
   * <p>可被测试与运维直接调用（例如手动触发一次清理）。
   */
  @Transactional
  public int reapStaleTasks() {
    List<ScanTaskRow> stale = jdbcTemplate.query(
        """
        SELECT id, business_task_id, status, progress, scanner_task_id
          FROM scan_task
         WHERE status IN ('CREATED', 'QUEUED', 'RUNNING')
           AND updated_at < NOW() - INTERVAL ? MINUTE
         ORDER BY id
        """,
        (rs, rowNum) -> new ScanTaskRow(
            rs.getLong("id"),
            rs.getString("business_task_id"),
            rs.getString("status"),
            rs.getInt("progress"),
            rs.getString("scanner_task_id")),
        staleMinutes);

    int reaped = 0;
    for (ScanTaskRow task : stale) {
      String message = "扫描任务长时间无进展（超过 " + staleMinutes + " 分钟），已自动标记失败；"
          + "如为引擎中断，请重新发起扫描。";
      // 条件更新（原状态 + 仍超时）：先 SELECT 后盲改时，与完成回调并发会把刚 COMPLETED 的
      // 任务覆盖为 FAILED，并错误回滚复测。影响行数 0 说明任务已继续推进，跳过收尾。
      int affected = jdbcTemplate.update("""
          UPDATE scan_task
             SET status = 'FAILED', error_message = ?, updated_at = NOW()
           WHERE id = ? AND status IN ('CREATED', 'QUEUED', 'RUNNING')
             AND updated_at < NOW() - INTERVAL ? MINUTE
          """, message, task.id(), staleMinutes);
      if (affected == 0) {
        continue;
      }
      reaped++;
      closeRetestsOf(task.id());
      auditService.record("system", "SCAN_TIMEOUT_REAP", "scan_task", String.valueOf(task.id()),
          Map.of(
              "previousStatus", String.valueOf(task.status()),
              "previousProgress", task.progress(),
              "scannerTaskId", String.valueOf(task.scannerTaskId()),
              "staleMinutes", staleMinutes));
    }
    return reaped;
  }

  /** 关闭该任务下卡住的复测记录，并把 finding 从 RETESTING 回滚到复测前状态。 */
  private void closeRetestsOf(long scanTaskId) {
    List<Map<String, Object>> retests = jdbcTemplate.queryForList(
        """
        SELECT id, finding_id, previous_status
          FROM finding_retest
         WHERE scan_task_id = ? AND status IN ('RUNNING', 'QUEUED', 'PENDING')
        """,
        scanTaskId);
    for (Map<String, Object> retest : retests) {
      jdbcTemplate.update("""
          UPDATE finding_retest
             SET status = 'FAILED', result = 'UNKNOWN', finished_at = NOW(),
                 comment = CONCAT(COALESCE(comment, ''), ' [扫描任务超时，已自动判定失败]')
           WHERE id = ? AND status IN ('RUNNING', 'QUEUED', 'PENDING')
          """, retest.get("id"));
      Object findingId = retest.get("finding_id");
      Object previousStatus = retest.get("previous_status");
      if (findingId != null && previousStatus != null) {
        // 仅回滚仍卡在 RETESTING 的记录，避免覆盖用户在等待期间做的人工处置
        jdbcTemplate.update(
            "UPDATE finding SET status = ?, updated_at = NOW() WHERE id = ? AND status = 'RETESTING'",
            previousStatus, findingId);
      }
      auditService.record("system", "RETEST_TIMEOUT_REAP", "finding_retest",
          String.valueOf(retest.get("id")),
          Map.of("scanTaskId", scanTaskId, "findingId", String.valueOf(findingId)));
    }
  }

  private record ScanTaskRow(long id, String businessTaskId, String status, int progress,
                             String scannerTaskId) {}
}
