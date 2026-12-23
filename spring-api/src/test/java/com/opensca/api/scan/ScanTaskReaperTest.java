package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.opensca.api.audit.AuditService;
import java.lang.reflect.Field;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 扫描任务回收器的行为契约。
 *
 * <p>背景：{@code ScanTaskReaper} 是唯一会自动关闭卡在非终态扫描任务（以及其卡住复测）的组件。
 * 它曾随客户维度重构被删除且从未恢复，导致任务永久「排队中」、风险永久「复测中」，且没有任何
 * 自动逃逸路径。该测试用 Mockito 锁住回收的 SQL 语义：超时任务判失败并写可读原因、复测收口、
 * finding 仅在仍为 RETESTING 时回滚、审计落库，以及调度器关闭/异常时的隔离行为。
 */
class ScanTaskReaperTest {

  private static final long TASK_ID = 7L;
  private static final long FINDING_ID = 547L;
  private static final String ERROR_MESSAGE =
      "扫描任务长时间无进展（超过 70 分钟），已自动标记失败；如为引擎中断，请重新发起扫描。";

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private ScanTaskReaper reaper;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    reaper = new ScanTaskReaper(jdbcTemplate, auditService);
    // 条件回收：UPDATE 影响行数 >0 才继续收口复测/写审计（默认 1 模拟命中仍超时任务）
    when(jdbcTemplate.update(contains("UPDATE scan_task"), any(Object[].class))).thenReturn(1);
  }

  private void setField(String name, Object value) throws Exception {
    Field field = ScanTaskReaper.class.getDeclaredField(name);
    field.setAccessible(true);
    field.set(reaper, value);
  }

  /** 模拟 scan_task 查询：用真实 RowMapper 把假 ResultSet 映射为待回收任务。 */
  @SuppressWarnings({"unchecked", "rawtypes"})
  private void stubStaleTasks(StaleTask... tasks) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(invocation -> {
          RowMapper<?> mapper = invocation.getArgument(1);
          List<Object> rows = new ArrayList<>();
          for (int i = 0; i < tasks.length; i++) {
            StaleTask task = tasks[i];
            ResultSet rs = mock(ResultSet.class);
            when(rs.getLong("id")).thenReturn(task.id());
            when(rs.getString("business_task_id")).thenReturn(task.businessTaskId());
            when(rs.getString("status")).thenReturn(task.status());
            when(rs.getInt("progress")).thenReturn(task.progress());
            when(rs.getString("scanner_task_id")).thenReturn(task.scannerTaskId());
            rows.add(mapper.mapRow(rs, i));
          }
          return rows;
        });
  }

  private void stubRetests(List<Map<String, Object>> retests) {
    when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenReturn(retests);
  }

  private static Map<String, Object> retestRow(
      long id, long findingId, String previousStatus) {
    Map<String, Object> row = new HashMap<>();
    row.put("id", id);
    row.put("finding_id", findingId);
    row.put("previous_status", previousStatus);
    return row;
  }

  private static StaleTask staleTask(long id, String status, int progress, String scannerTaskId) {
    return new StaleTask(id, "biz-" + id, status, progress, scannerTaskId);
  }

  /** 捕获全部 jdbcTemplate.update 调用及其参数（varargs 展开后的 Object[]）。 */
  @SuppressWarnings("unchecked")
  private List<UpdateCall> capturedUpdates() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, atLeastOnce()).update(sql.capture(), args.capture());
    List<UpdateCall> calls = new ArrayList<>();
    for (int i = 0; i < sql.getAllValues().size(); i++) {
      calls.add(new UpdateCall(sql.getAllValues().get(i), args.getAllValues().get(i)));
    }
    return calls;
  }

  @Test
  void reapStaleTasks_marksEachStaleTaskFailedWithReadableMessageAndAudits() {
    stubStaleTasks(
        staleTask(7L, "RUNNING", 42, "scan-abc"),
        staleTask(8L, "QUEUED", 5, "scan-def"));
    stubRetests(List.of());

    int reaped = reaper.reapStaleTasks();

    assertThat(reaped).isEqualTo(2);
    ArgumentCaptor<String> querySql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> queryArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(querySql.capture(), any(RowMapper.class), queryArgs.capture());
    assertThat(querySql.getValue())
        .contains("status IN ('CREATED', 'QUEUED', 'RUNNING')")
        .contains("updated_at < NOW() - INTERVAL ? MINUTE");
    assertThat(queryArgs.getValue()).containsExactly(70);

    List<UpdateCall> taskUpdates = capturedUpdates().stream()
        .filter(call -> call.sql().contains("UPDATE scan_task"))
        .toList();
    assertThat(taskUpdates).hasSize(2);
    assertThat(taskUpdates).allSatisfy(call -> assertThat(call.sql())
        .contains("SET status = 'FAILED', error_message = ?, updated_at = NOW()")
        .contains("WHERE id = ? AND status IN ('CREATED', 'QUEUED', 'RUNNING')"));
    assertThat(taskUpdates.get(0).args()).containsExactly(ERROR_MESSAGE, 7L, 70);
    assertThat(taskUpdates.get(1).args()).containsExactly(ERROR_MESSAGE, 8L, 70);

    ArgumentCaptor<String> targetId = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService, times(2)).record(
        eq("system"), eq("SCAN_TIMEOUT_REAP"), eq("scan_task"), targetId.capture(), detail.capture());
    assertThat(targetId.getAllValues()).containsExactly("7", "8");
    assertThat(detail.getAllValues()).hasSize(2);
    assertThat(detail.getAllValues().get(0))
        .containsEntry("previousStatus", "RUNNING")
        .containsEntry("previousProgress", 42)
        .containsEntry("scannerTaskId", "scan-abc")
        .containsEntry("staleMinutes", 70);
    assertThat(detail.getAllValues().get(1))
        .containsEntry("previousStatus", "QUEUED")
        .containsEntry("previousProgress", 5)
        .containsEntry("scannerTaskId", "scan-def")
        .containsEntry("staleMinutes", 70);
  }

  @Test
  void reapStaleTasks_closesStuckRetestAndRestoresFindingWithRetestingGuard() {
    stubStaleTasks(staleTask(TASK_ID, "RUNNING", 42, "scan-abc"));
    stubRetests(List.of(retestRow(11L, FINDING_ID, "CONFIRMED")));

    reaper.reapStaleTasks();

    ArgumentCaptor<String> retestQuerySql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> retestQueryArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForList(retestQuerySql.capture(), retestQueryArgs.capture());
    assertThat(retestQuerySql.getValue())
        .contains("FROM finding_retest")
        .contains("WHERE scan_task_id = ? AND status IN ('RUNNING', 'QUEUED', 'PENDING')");
    assertThat(retestQueryArgs.getValue()).containsExactly(TASK_ID);

    List<UpdateCall> updates = capturedUpdates();
    UpdateCall retestUpdate = updates.stream()
        .filter(call -> call.sql().contains("UPDATE finding_retest"))
        .findFirst()
        .orElseThrow();
    assertThat(retestUpdate.sql())
        .contains("SET status = 'FAILED', result = 'UNKNOWN', finished_at = NOW()")
        .contains("CONCAT(COALESCE(comment, ''), ' [扫描任务超时，已自动判定失败]')")
        .contains("WHERE id = ?");
    assertThat(retestUpdate.args()).containsExactly(11L);

    UpdateCall findingUpdate = updates.stream()
        .filter(call -> call.sql().contains("UPDATE finding SET"))
        .findFirst()
        .orElseThrow();
    // 关键护栏：只有 finding 仍处于 RETESTING 才回滚，绝不覆盖等待期间的人工处置。
    assertThat(findingUpdate.sql())
        .contains("UPDATE finding SET status = ?, updated_at = NOW() WHERE id = ?")
        .contains("AND status = 'RETESTING'");
    assertThat(findingUpdate.args()).containsExactly("CONFIRMED", FINDING_ID);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"),
        eq("RETEST_TIMEOUT_REAP"),
        eq("finding_retest"),
        eq("11"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", TASK_ID)
        .containsEntry("findingId", String.valueOf(FINDING_ID));
  }

  @Test
  void reapStaleTasks_retestWithoutPreviousStatus_leavesFindingUntouched() {
    stubStaleTasks(staleTask(TASK_ID, "RUNNING", 42, "scan-abc"));
    stubRetests(List.of(retestRow(12L, FINDING_ID, null)));

    reaper.reapStaleTasks();

    List<String> updateSql = capturedUpdates().stream().map(UpdateCall::sql).toList();
    assertThat(updateSql).anyMatch(sql -> sql.contains("UPDATE finding_retest"));
    assertThat(updateSql).noneMatch(sql -> sql.contains("UPDATE finding SET"));
  }

  @Test
  void scheduledReap_disabled_doesNoWork() throws Exception {
    setField("enabled", false);

    reaper.scheduledReap();

    verifyNoInteractions(jdbcTemplate, auditService);
  }

  @Test
  void scheduledReap_exception_isSwallowedAndLogged() {
    Logger logger = (Logger) LoggerFactory.getLogger(ScanTaskReaper.class);
    ListAppender<ILoggingEvent> appender = new ListAppender<>();
    appender.start();
    logger.addAppender(appender);
    try {
      when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
          .thenThrow(new IllegalStateException("db down"));

      assertThatCode(reaper::scheduledReap).doesNotThrowAnyException();

      assertThat(appender.list).anySatisfy(event -> {
        assertThat(event.getLevel()).isEqualTo(Level.ERROR);
        assertThat(event.getFormattedMessage())
            .contains("扫描任务回收执行失败")
            .contains("db down");
      });
    } finally {
      logger.detachAppender(appender);
      appender.stop();
    }
  }

  @Test
  void reapStaleTasks_noStaleTasks_returnsZeroAndWritesNothing() {
    stubStaleTasks();

    int reaped = reaper.reapStaleTasks();

    assertThat(reaped).isZero();
    verify(jdbcTemplate).query(anyString(), any(RowMapper.class), any(Object[].class));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(jdbcTemplate, never()).queryForList(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  private record StaleTask(
      long id, String businessTaskId, String status, int progress, String scannerTaskId) {}

  private record UpdateCall(String sql, Object[] args) {}
}
