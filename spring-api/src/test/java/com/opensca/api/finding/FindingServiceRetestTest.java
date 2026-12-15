package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.security.TenantScope;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 「发起复测」= 复用原扫描任务的引擎配置重扫 + 完成后自动比对。
 *
 * <p>回归背景一：审计明细曾用 {@code Map.of("scanTaskId", scanTaskId, ...)} 拼装，而
 * {@code Map.of} 拒绝 null 值；两个前端入口都发 {@code scanTaskId: null}，于是在 @Transactional
 * 里抛 NPE、事务整体回滚、接口返回 500，用户点什么都没发生。
 *
 * <p>回归背景二：复测过去只写一条 CREATED 记录 + 把 finding 置为 RETESTING，全仓没有任何消费者，
 * 风险会永久停在「复测中」。这里钉住新的编排契约：派发重扫 → 记录任务号 → finding 进复测中；
 * 派发失败/无基线时如实标记并还原状态，绝不把风险错停在「复测中」。
 */
class FindingServiceRetestTest {

  private static final long FINDING_ID = 547L;
  private static final long TENANT_ID = 1L;
  private static final long BASELINE_TASK_ID = 38L;
  private static final long RETEST_TASK_ID = 99L;
  private static final long RETEST_ROW_ID = 7L;

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private ScanService scanService;
  private FindingService findingService;

  @SuppressWarnings("unchecked")
  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    ScanService scanServiceMock = mock(ScanService.class);
    scanService = scanServiceMock;
    TenantScope tenantScope = mock(TenantScope.class);
    ObjectProvider<ScanService> provider = mock(ObjectProvider.class);
    when(provider.getObject()).thenReturn(scanService);
    findingService = new FindingService(
        jdbcTemplate, mock(JsonSupport.class), auditService, tenantScope,
        mock(CustomerScope.class), provider);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    // 复测记录插入后要拿自增主键去回写记录：模拟 MySQL 回填 GENERATED_KEY
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder keyHolder = invocation.getArgument(1);
          if (keyHolder instanceof GeneratedKeyHolder generated) {
            generated.getKeyList().add(Map.of("GENERATED_KEY", RETEST_ROW_ID));
          }
          return 1;
        });
  }

  private FindingDto existingFinding(String status, Long scanTaskId) {
    return new FindingDto(
        FINDING_ID, scanTaskId, 50L, 60L, "[Semgrep] Dockerfile USER", "high", "Dockerfile", "", status,
        "NOT_STARTED", null, null, null, null,
        Map.of(), List.of(), List.of(), Instant.parse("2026-09-21T10:43:00Z"), Instant.parse("2026-09-21T10:43:00Z"));
  }

  @SuppressWarnings("unchecked")
  private void stubLoad(FindingDto finding) {
    // 详情查询现在带租户参数（本租户项目），见 FindingService#getFinding
    when(jdbcTemplate.queryForObject(
        anyString(), (RowMapper<FindingDto>) any(RowMapper.class), eq(FINDING_ID), eq(TENANT_ID)))
        .thenReturn(finding);
    when(jdbcTemplate.query(anyString(), (RowMapper<Object>) any(RowMapper.class), eq(FINDING_ID)))
        .thenReturn((List<Object>) (List<?>) List.of());
  }

  private ScanTaskDto task(String status, String errorMessage) {
    return new ScanTaskDto(
        RETEST_TASK_ID, "scan_retest0001", 50L, "OpenSCA", "", "uploads/x.zip", "results/scan_retest0001",
        "x.zip", List.of("json"), status, status.equals("FAILED") ? 100 : 5,
        Map.of(), null, List.of(), errorMessage, Instant.now(), Instant.now());
  }

  @Test
  void submitRetest_派发复测扫描_记录任务号并进入复测中() {
    stubLoad(existingFinding("CONFIRMED", BASELINE_TASK_ID));
    when(scanService.createRetestTask(BASELINE_TASK_ID))
        .thenReturn(new ScanService.RetestDispatch(task("QUEUED", null), true));

    findingService.submitRetest(FINDING_ID, null, "手动触发复测");

    // 复用的是 finding 自己所属的扫描任务作为基线
    verify(scanService).createRetestTask(BASELINE_TASK_ID);
    // 复测记录绑上新任务、状态 RUNNING
    verify(jdbcTemplate).update(
        "UPDATE finding_retest SET scan_task_id = ?, status = ?, comment = ? WHERE id = ?",
        RETEST_TASK_ID, "RUNNING", "复测任务 #99（复用任务 #38 的引擎配置），扫描完成后自动比对", RETEST_ROW_ID);
    // 只有真的排上重扫才进「复测中」
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "RETESTING", FINDING_ID);
  }

  @Test
  void submitRetest_原任务未记录引擎开关_备注说明按全部检测器重扫() {
    stubLoad(existingFinding("CONFIRMED", BASELINE_TASK_ID));
    when(scanService.createRetestTask(BASELINE_TASK_ID))
        .thenReturn(new ScanService.RetestDispatch(task("QUEUED", null), false));

    findingService.submitRetest(FINDING_ID, null, "手动触发复测");

    verify(jdbcTemplate).update(
        "UPDATE finding_retest SET scan_task_id = ?, status = ?, comment = ? WHERE id = ?",
        RETEST_TASK_ID, "RUNNING", "复测任务 #99（原任务未记录引擎开关，按全部检测器重扫），扫描完成后自动比对",
        RETEST_ROW_ID);
  }

  @Test
  void submitRetest_派发成功_审计带上复测任务号与基线任务号() {
    stubLoad(existingFinding("CONFIRMED", BASELINE_TASK_ID));
    when(scanService.createRetestTask(BASELINE_TASK_ID))
        .thenReturn(new ScanService.RetestDispatch(task("QUEUED", null), true));

    findingService.submitRetest(FINDING_ID, BASELINE_TASK_ID, "带基线");

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_FINDING"), eq("finding"), eq("547"), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", RETEST_TASK_ID)
        .containsEntry("baselineScanTaskId", BASELINE_TASK_ID)
        .containsEntry("status", "RUNNING");
  }

  @Test
  void submitRetest_没有基线任务_只登记人工复测且不动finding状态() {
    stubLoad(existingFinding("OPEN", null));

    findingService.submitRetest(FINDING_ID, null, "手工登记");

    verify(scanService, never()).createRetestTask(any(Long.class));
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "OPEN", FINDING_ID);
  }

  @Test
  void submitRetest_派发失败_标记失败并还原原状态_不留在复测中() {
    stubLoad(existingFinding("CONFIRMED", BASELINE_TASK_ID));
    when(scanService.createRetestTask(BASELINE_TASK_ID))
        .thenReturn(new ScanService.RetestDispatch(task("FAILED", "scanner 不可达"), true));

    findingService.submitRetest(FINDING_ID, null, "手动触发复测");

    verify(jdbcTemplate).update(
        "UPDATE finding_retest SET scan_task_id = ?, status = ?, comment = ? WHERE id = ?",
        RETEST_TASK_ID, "FAILED", "复测任务 #99 派发失败：scanner 不可达", RETEST_ROW_ID);
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
  }

  @Test
  void submitRetest_派发抛异常_也能落到FAILED而不是把接口打成500() {
    stubLoad(existingFinding("CONFIRMED", BASELINE_TASK_ID));
    when(scanService.createRetestTask(BASELINE_TASK_ID))
        .thenThrow(new IllegalStateException("原扫描任务尚未结束"));

    assertThatCode(() -> findingService.submitRetest(FINDING_ID, null, "手动触发复测"))
        .doesNotThrowAnyException();

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
  }

  @Test
  void submitRetest_已有进行中的复测_拒绝重复派发全量扫描() {
    stubLoad(existingFinding("RETESTING", BASELINE_TASK_ID));
    when(jdbcTemplate.query(
        contains("SELECT scan_task_id FROM finding_retest"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(FINDING_ID)))
        .thenReturn((List<Object>) (List<?>) java.util.Arrays.asList(99L));

    assertThatThrownBy(() -> findingService.submitRetest(FINDING_ID, null, "重复点"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("进行中的复测");

    verify(scanService, never()).createRetestTask(any(Long.class));
  }

  /** 旧回归的护栏：无扫描任务时审计明细拼装不得抛 NPE（Map.of 拒 null）。 */
  @Test
  void submitRetest_scanTaskId为null_审计明细不为null且不抛异常() {
    stubLoad(existingFinding("OPEN", null));

    assertThatCode(() -> findingService.submitRetest(FINDING_ID, null, null))
        .doesNotThrowAnyException();

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(any(), any(), any(), any(), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", null)
        .containsEntry("baselineScanTaskId", null)
        .containsEntry("comment", "未关联扫描任务，需人工复测");
  }
}
