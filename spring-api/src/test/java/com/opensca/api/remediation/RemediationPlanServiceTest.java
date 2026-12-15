package com.opensca.api.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ApiExceptionHandler;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.TenantScope;
import java.sql.Connection;
import java.sql.Date;
import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 整改计划实体（V32）的行为契约。
 *
 * <p>纯 JUnit + Mockito + AssertJ，不启动 Spring 上下文：用 SQL/参数断言钉住租户隔离、
 * 状态机、逾期口径与审计留痕。
 */
class RemediationPlanServiceTest {

  private static final long TENANT_ID = 9L;
  private static final long PROJECT_ID = 101L;
  private static final long FINDING_ID = 301L;
  private static final long PLAN_ID = 501L;

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private TenantScope tenantScope;
  private RemediationPlanService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("alice");
    service = new RemediationPlanService(jdbcTemplate, auditService, tenantScope);
  }

  // ── 创建校验 ─────────────────────────────────────────────

  @Test
  void createPlan_非法整改策略_抛可读IllegalArgument且不写库() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.createPlan(createRequest("BOGUS", null)),
        IllegalArgumentException.class);

    assertThat(ex)
        .isNotNull()
        .hasMessageContaining("整改策略不合法")
        .hasMessageContaining("MITIGATE/ACCEPT/TRANSFER/AVOID");
    verifyNoInteractions(jdbcTemplate, auditService);
  }

  @Test
  void createPlan_非法状态_抛可读IllegalArgument且不写库() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.createPlan(createRequest("MITIGATE", "BOGUS")),
        IllegalArgumentException.class);

    assertThat(ex)
        .isNotNull()
        .hasMessageContaining("整改计划状态不合法")
        .hasMessageContaining("OPEN/IN_PROGRESS/DONE/VERIFIED/CLOSED");
    verifyNoInteractions(jdbcTemplate, auditService);
  }

  @Test
  void createPlan_非OPEN初始状态_拒绝() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.createPlan(createRequest("MITIGATE", "DONE")),
        IllegalArgumentException.class);

    assertThat(ex)
        .isNotNull()
        .hasMessageContaining("OPEN");
    verifyNoInteractions(jdbcTemplate, auditService);
  }

  @Test
  void createPlan_跨租户项目_按不存在拒绝且不写库() {
    stubProjectInTenant(0);

    NotFoundException ex = catchThrowableOfType(
        () -> service.createPlan(createRequest("MITIGATE", null)),
        NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining(String.valueOf(PROJECT_ID));
    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void createPlan_finding不属于项目或租户_按不存在拒绝且不写库() {
    stubProjectInTenant(1);
    stubFindingInProject(0);

    NotFoundException ex = catchThrowableOfType(
        () -> service.createPlan(createRequest("MITIGATE", null)),
        NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining(String.valueOf(FINDING_ID));
    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 非法枚举与非法状态跃迁经统一异常处理映射为400与409() {
    IllegalArgumentException badStrategy = catchThrowableOfType(
        () -> service.createPlan(createRequest("BOGUS", null)),
        IllegalArgumentException.class);
    assertThat(new ApiExceptionHandler().badRequest(badStrategy).getStatusCode().value())
        .isEqualTo(400);

    stubGetPlan(plan("OPEN", null, null, null));
    StateConflictException illegal =
        catchThrowableOfType(
            () -> service.changeStatus(PLAN_ID,
                new RemediationPlanController.StatusChangeRequest("DONE", "跳过")),
            StateConflictException.class);
    assertThat(new ApiExceptionHandler().stateConflict(illegal).getStatusCode().value())
        .isEqualTo(409);
  }

  @Test
  void createPlan_合法请求_落库规范化枚举与当前责任人并记审计() throws Exception {
    stubProjectInTenant(1);
    stubFindingInProject(1);
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    PreparedStatement ps = stubKeyHolderInsert(insertSql);
    stubGetPlan(plan("OPEN", null, null, null));

    RemediationPlanController.CreateRemediationPlanRequest request =
        new RemediationPlanController.CreateRemediationPlanRequest(
            PROJECT_ID, FINDING_ID, null, " 升级 lodash ", " mitigate ", " 张三 ",
            LocalDate.of(2026, 12, 31), " 升级到 4.17.21 ", null);

    RemediationPlanDto result = service.createPlan(request);

    assertThat(result).isNotNull();
    assertThat(insertSql.getValue().replaceAll("\\s+", " "))
        .contains("INSERT INTO remediation_plan")
        .contains("tenant_id, project_id, finding_id, asset_id, title, strategy, owner,"
            + " due_date, status, measures, created_by");
    verify(ps).setLong(1, TENANT_ID);
    verify(ps).setLong(2, PROJECT_ID);
    verify(ps).setLong(3, FINDING_ID);
    verify(ps).setNull(4, Types.BIGINT);
    verify(ps).setString(5, "升级 lodash");
    verify(ps).setString(6, "MITIGATE");
    verify(ps).setString(7, "张三");
    verify(ps).setDate(8, Date.valueOf("2026-12-31"));
    verify(ps).setString(9, "OPEN");
    verify(ps).setString(10, "升级到 4.17.21");
    verify(ps).setString(11, "alice");
    verify(jdbcTemplate).queryForObject(
        contains("FROM project WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(PROJECT_ID), eq(TENANT_ID));
    verify(jdbcTemplate).queryForObject(
        contains("FROM finding WHERE id = ? AND project_id = ?"),
        eq(Integer.class), eq(FINDING_ID), eq(PROJECT_ID), eq(TENANT_ID));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("alice"), eq(AuditService.ACTION_REMEDIATION_PLAN_CREATED),
        eq("remediation_plan"), eq(String.valueOf(PLAN_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("projectId", PROJECT_ID)
        .containsEntry("findingId", FINDING_ID)
        .containsEntry("strategy", "MITIGATE")
        .containsEntry("status", "OPEN");
  }

  // ── 更新与租户隔离 ───────────────────────────────────────

  @Test
  void updatePlan_租户作用域更新并记审计() {
    RemediationPlanDto before = plan("OPEN", null, null, null);
    RemediationPlanDto after = new RemediationPlanDto(
        PLAN_ID, PROJECT_ID, FINDING_ID, null, "新标题", "AVOID", "李四",
        LocalDate.of(2027, 1, 15), "OPEN", "新措施", null, "alice", null, null,
        false, Instant.EPOCH, Instant.EPOCH);
    stubGetPlan(before, after);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    RemediationPlanDto result = service.updatePlan(PLAN_ID,
        new RemediationPlanController.UpdateRemediationPlanRequest(
            " 新标题 ", " avoid ", " 李四 ", LocalDate.of(2027, 1, 15), " 新措施 "));

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(),
        eq("新标题"), eq("AVOID"), eq("李四"), eq(Date.valueOf("2027-01-15")),
        eq("新措施"), eq(PLAN_ID), eq(TENANT_ID));
    assertThat(sql.getValue())
        .contains("UPDATE remediation_plan")
        .contains("WHERE id = ? AND tenant_id = ?");
    verify(auditService).record(
        eq("alice"), eq(AuditService.ACTION_REMEDIATION_PLAN_UPDATED),
        eq("remediation_plan"), eq(String.valueOf(PLAN_ID)), any());
    assertThat(result.title()).isEqualTo("新标题");
  }

  @Test
  void updatePlan_跨租户_按不存在拒绝且不更新() {
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any()))
        .thenThrow(new EmptyResultDataAccessException(1));

    NotFoundException ex = catchThrowableOfType(
        () -> service.updatePlan(999L, new RemediationPlanController.UpdateRemediationPlanRequest(
            "标题", "MITIGATE", null, null, null)),
        NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("999");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 状态机 ───────────────────────────────────────────────

  @Test
  void statusTransition_合法路径逐级推进并逐步审计() {
    Deque<RemediationPlanDto> responses = new ArrayDeque<>(List.of(
        plan("OPEN", null, null, null),
        plan("IN_PROGRESS", null, null, null),
        plan("IN_PROGRESS", null, null, null),
        plan("DONE", "复测通过", null, null),
        plan("DONE", "复测通过", null, null),
        plan("VERIFIED", "复测通过", "alice", Instant.EPOCH),
        plan("VERIFIED", "复测通过", "alice", Instant.EPOCH),
        plan("CLOSED", "复测通过", "alice", Instant.EPOCH)));
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any()))
        .thenAnswer(inv -> responses.removeFirst());
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    RemediationPlanDto inProgress = service.changeStatus(
        PLAN_ID, new RemediationPlanController.StatusChangeRequest(" in_progress ", null));
    RemediationPlanDto done = service.changeStatus(
        PLAN_ID, new RemediationPlanController.StatusChangeRequest("DONE", "复测通过"));
    RemediationPlanDto verified = service.changeStatus(
        PLAN_ID, new RemediationPlanController.StatusChangeRequest("VERIFIED", null));
    RemediationPlanDto closed = service.changeStatus(
        PLAN_ID, new RemediationPlanController.StatusChangeRequest("CLOSED", null));

    assertThat(List.of(inProgress.status(), done.status(), verified.status(), closed.status()))
        .containsExactly("IN_PROGRESS", "DONE", "VERIFIED", "CLOSED");
    verify(auditService, times(4)).record(
        eq("alice"), eq(AuditService.ACTION_REMEDIATION_PLAN_STATUS_CHANGED),
        eq("remediation_plan"), eq(String.valueOf(PLAN_ID)), any());
  }

  @Test
  void statusTransition_非法跃迁_可读409且不写库() {
    stubGetPlan(plan("OPEN", null, null, null));

    StateConflictException ex = catchThrowableOfType(
        () -> service.changeStatus(PLAN_ID,
            new RemediationPlanController.StatusChangeRequest("DONE", "跳过中间状态")),
        StateConflictException.class);

    assertThat(ex).isNotNull()
        .hasMessageContaining("OPEN")
        .hasMessageContaining("DONE")
        .hasMessageContaining("不允许");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void statusTransition_DONE缺少验证说明_拒绝() {
    stubGetPlan(plan("IN_PROGRESS", null, null, null));

    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.changeStatus(PLAN_ID,
            new RemediationPlanController.StatusChangeRequest("DONE", "  ")),
        IllegalArgumentException.class);

    assertThat(ex).isNotNull().hasMessageContaining("verificationNote");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void statusTransition_VERIFIED记录验证人与时间且租户条件在WHERE中() {
    RemediationPlanDto before = plan("DONE", "复测通过", null, null);
    RemediationPlanDto after = plan("VERIFIED", "复测通过", "alice", Instant.EPOCH);
    stubGetPlan(before, after);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.changeStatus(PLAN_ID,
        new RemediationPlanController.StatusChangeRequest("VERIFIED", null));

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(),
        eq("VERIFIED"), eq("复测通过"), eq("alice"), any(Timestamp.class),
        eq(PLAN_ID), eq(TENANT_ID), eq("done"));
    assertThat(sql.getValue())
        .contains("UPDATE remediation_plan")
        .contains("verified_by = ?")
        .contains("verified_at = ?")
        .contains("WHERE id = ? AND tenant_id = ? AND LOWER(status) = ?");
  }

  // ── 列表、计数与逾期口径 ─────────────────────────────────

  @Test
  void listPlans_返回按状态计数与逾期数_逾期谓词含三个关闭状态且租户隔离() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(2L);

    Map<String, Object> result = service.listPlans(PROJECT_ID, "open", true);

    verify(jdbcTemplate).query(
        contains("due_date < CURDATE()"),
        any(RowMapper.class), eq(TENANT_ID), eq(PROJECT_ID), eq("open"));
    verify(jdbcTemplate).query(
        contains("GROUP BY LOWER(status)"),
        any(RowMapper.class), eq(TENANT_ID), eq(PROJECT_ID));
    verify(jdbcTemplate).queryForObject(
        contains("due_date < CURDATE()"),
        eq(Long.class), eq(TENANT_ID), eq(PROJECT_ID));

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForObject(sql.capture(), eq(Long.class),
        eq(TENANT_ID), eq(PROJECT_ID));
    assertThat(sql.getValue())
        .contains("FROM remediation_plan")
        .contains("tenant_id = ?")
        .contains("due_date IS NOT NULL")
        .contains("due_date < CURDATE()")
        .contains("LOWER(status) NOT IN ('done','verified','closed')");

    assertThat(result).containsKeys("items", "total", "byStatus", "overdue", "matched");
    assertThat(result.get("overdue")).isEqualTo(2L);
    @SuppressWarnings("unchecked")
    Map<String, Long> byStatus = (Map<String, Long>) result.get("byStatus");
    assertThat(byStatus).containsOnlyKeys("OPEN", "IN_PROGRESS", "DONE", "VERIFIED", "CLOSED");
    assertThat(byStatus.values()).allMatch(v -> v == 0L);
  }

  @Test
  void listPlans_不带过滤条件_仍按当前租户隔离且不附加逾期过滤() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(0L);

    service.listPlans(null, null, null);

    ArgumentCaptor<String> itemSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(2)).query(itemSql.capture(), any(RowMapper.class),
        eq(TENANT_ID));
    assertThat(itemSql.getAllValues()).anySatisfy(sql ->
        assertThat(sql)
            .contains("WHERE tenant_id = ?")
            .doesNotContain("project_id = ?")
            .doesNotContain("LOWER(status) = ?")
            .doesNotContain("due_date < CURDATE()"));
    verify(jdbcTemplate).queryForObject(
        contains("FROM remediation_plan"),
        eq(Long.class), eq(TENANT_ID));
  }

  @Test
  void listPlans_非法状态过滤_可读400() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.listPlans(null, "URGENT", null),
        IllegalArgumentException.class);

    assertThat(ex).isNotNull()
        .hasMessageContaining("整改计划状态不合法")
        .hasMessageContaining("OPEN/IN_PROGRESS/DONE/VERIFIED/CLOSED");
    verifyNoInteractions(jdbcTemplate);
  }

  // ── 辅助 ─────────────────────────────────────────────────

  private RemediationPlanController.CreateRemediationPlanRequest createRequest(
      String strategy, String status) {
    return new RemediationPlanController.CreateRemediationPlanRequest(
        PROJECT_ID, FINDING_ID, null, "升级 lodash", strategy, "张三",
        LocalDate.of(2026, 12, 31), "升级到 4.17.21", status);
  }

  private void stubProjectInTenant(int count) {
    when(jdbcTemplate.queryForObject(
        contains("FROM project WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(count);
  }

  private void stubFindingInProject(int count) {
    when(jdbcTemplate.queryForObject(
        contains("FROM finding WHERE id = ? AND project_id = ?"),
        eq(Integer.class), eq(FINDING_ID), eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(count);
  }

  private PreparedStatement stubKeyHolderInsert(ArgumentCaptor<String> sqlCaptor) throws Exception {
    Connection connection = mock(Connection.class);
    PreparedStatement ps = mock(PreparedStatement.class);
    when(connection.prepareStatement(sqlCaptor.capture(), any(String[].class))).thenReturn(ps);
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder keyHolder = invocation.getArgument(1);
          if (keyHolder instanceof GeneratedKeyHolder generated) {
            generated.getKeyList().add(Map.of("GENERATED_KEY", PLAN_ID));
          }
          PreparedStatementCreator creator = invocation.getArgument(0);
          creator.createPreparedStatement(connection);
          return 1;
        });
    return ps;
  }

  private void stubGetPlan(RemediationPlanDto first) {
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any())).thenReturn(first);
  }

  private void stubGetPlan(RemediationPlanDto first, RemediationPlanDto second) {
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any())).thenReturn(first, second);
  }

  private static RemediationPlanDto plan(
      String status, String verificationNote, String verifiedBy, Instant verifiedAt) {
    return new RemediationPlanDto(
        PLAN_ID, PROJECT_ID, FINDING_ID, null, "标题", "MITIGATE", "张三",
        LocalDate.of(2026, 12, 31), status, "措施", verificationNote, "alice",
        verifiedBy, verifiedAt, false, Instant.EPOCH, Instant.EPOCH);
  }
}
