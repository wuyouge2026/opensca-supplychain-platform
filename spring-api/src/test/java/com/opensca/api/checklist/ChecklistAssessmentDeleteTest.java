package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import io.minio.RemoveObjectArgs;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 删除评估作业（P1-3 收尾）：行为契约的纯 JUnit 5 + Mockito 测试，不启动 Spring 上下文。
 *
 * <p>假库按 SQL 片段断言级联删除的租户谓词与顺序、状态门、审计留痕；MinIO 用 mock 隔离。
 * 报告保留决策（{@code report.assessment_id} 为 ON DELETE SET NULL 的独立交付物）由
 * "不产生任何 report 写语句" 断言覆盖。
 */
class ChecklistAssessmentDeleteTest {

  private static final long TENANT_ID = 9L;
  private static final long OTHER_TENANT_ID = 99L;
  private static final long ASSESSMENT_ID = 501L;
  private static final String OBJECT_KEY_A = "checklist-evidence/9/501/aaa.pdf";
  private static final String OBJECT_KEY_B = "checklist-evidence/9/501/bbb.png";

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private TenantScope tenantScope;
  private ChecklistFactAssembler factAssembler;
  private ChecklistEngineClient engineClient;
  private JsonSupport json;
  private MinioClient minioClient;
  private ChecklistAssessmentService service;
  /** stubAssessment 写入的当前状态（多个用例共用同一套行装配）。 */
  private String currentStatus = "DRAFT";

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    tenantScope = mock(TenantScope.class);
    factAssembler = mock(ChecklistFactAssembler.class);
    engineClient = mock(ChecklistEngineClient.class);
    json = new JsonSupport(new ObjectMapper());
    minioClient = mock(MinioClient.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("alice");
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    currentStatus = "DRAFT";
    service = new ChecklistAssessmentService(jdbcTemplate, tenantScope, auditService,
        factAssembler, engineClient, json, minioClient, new AppProperties());
  }

  @Test
  void delete_DRAFT_级联删除五张子表与作业本身并记审计() throws Exception {
    stubAssessment("DRAFT");
    stubEvidenceObjectKeys(OBJECT_KEY_A, OBJECT_KEY_B);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    // 两条证据行（与收集到的两个对象键一致）、一条应答行
    when(jdbcTemplate.update(contains("DELETE FROM checklist_evidence"),
        any(Object[].class))).thenReturn(2);
    when(jdbcTemplate.update(contains("DELETE FROM checklist_response"),
        any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.deleteAssessment(ASSESSMENT_ID);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, org.mockito.Mockito.times(6)).update(sql.capture(), args.capture());
    List<String> statements = sql.getAllValues();
    // 子表没有 tenant_id 列：租户谓词通过父表子查询实现（belt-and-braces），
    // 作业查找本身已按租户 404，这里再兜一层
    assertThat(statements.get(0)).contains("DELETE FROM checklist_assessment_scan")
        .contains("assessment_id IN (SELECT id FROM checklist_assessment")
        .contains("tenant_id = ?");
    assertThat(statements.get(1)).contains("DELETE FROM checklist_response")
        .contains("assessment_id IN (SELECT id FROM checklist_assessment")
        .contains("tenant_id = ?");
    assertThat(statements.get(2)).contains("DELETE FROM checklist_evidence")
        .contains("assessment_id IN (SELECT id FROM checklist_assessment")
        .contains("tenant_id = ?");
    assertThat(statements.get(3)).contains("DELETE FROM checklist_manual_fact")
        .contains("assessment_id IN (SELECT id FROM checklist_assessment")
        .contains("tenant_id = ?");
    assertThat(statements.get(4)).contains("DELETE FROM checklist_assessment_summary")
        .contains("assessment_id IN (SELECT id FROM checklist_assessment")
        .contains("tenant_id = ?");
    assertThat(statements.get(5)).contains("DELETE FROM checklist_assessment")
        .contains("WHERE id = ? AND tenant_id = ?").doesNotContain("IN (SELECT");
    // 全部使用 (assessmentId, tenantId) 双参数
    for (Object[] callArgs : args.getAllValues()) {
      assertThat(callArgs).containsExactly(ASSESSMENT_ID, TENANT_ID);
    }

    // MinIO：按收集到的 object_keys 逐个删除（deleteEvidence 同款 removeObject 模式）
    ArgumentCaptor<RemoveObjectArgs> removals = ArgumentCaptor.forClass(RemoveObjectArgs.class);
    verify(minioClient, org.mockito.Mockito.times(2)).removeObject(removals.capture());
    assertThat(removals.getAllValues())
        .extracting(args0 -> args0.object())
        .containsExactlyInAnyOrder(OBJECT_KEY_A, OBJECT_KEY_B);

    assertThat(result)
        .containsEntry("assessmentId", ASSESSMENT_ID)
        .containsEntry("deleted", true)
        .containsEntry("evidenceCount", 2)
        .containsEntry("responsesCount", 1);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("assessmentId", ASSESSMENT_ID)
        .containsEntry("name", "管理评估")
        .containsEntry("scope", "PROJECT")
        .containsEntry("status", "DRAFT")
        .containsEntry("evidenceCount", 2)
        .containsEntry("responsesCount", 1);
  }

  @Test
  void delete_SUBMITTED_可读409且不删库不删对象不审计() throws Exception {
    stubAssessment("SUBMITTED");

    StateConflictException ex = catchThrowableOfType(
        () -> service.deleteAssessment(ASSESSMENT_ID), StateConflictException.class);

    assertThat(ex).isNotNull()
        .hasMessageContaining("SUBMITTED")
        .hasMessageContaining("不可删除")
        .hasMessageContaining("重开为 DRAFT");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void delete_REVIEWED_与LOCKED_同样可读409() throws Exception {
    stubAssessment("REVIEWED");
    StateConflictException reviewed = catchThrowableOfType(
        () -> service.deleteAssessment(ASSESSMENT_ID), StateConflictException.class);
    assertThat(reviewed).isNotNull().hasMessageContaining("REVIEWED").hasMessageContaining("不可删除");

    stubAssessment("LOCKED");
    StateConflictException locked = catchThrowableOfType(
        () -> service.deleteAssessment(ASSESSMENT_ID), StateConflictException.class);
    assertThat(locked).isNotNull().hasMessageContaining("LOCKED").hasMessageContaining("不可删除");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void delete_跨租户作业_404且不删库与对象() throws Exception {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.deleteAssessment(ASSESSMENT_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void delete_DRAFT_报告行不动_报告中心仍可下载() throws Exception {
    stubAssessment("DRAFT");
    stubEvidenceObjectKeys();

    service.deleteAssessment(ASSESSMENT_ID);

    // 报告是独立交付物：删除作业绝不触碰 report 表（无任何 report 写语句）
    verify(jdbcTemplate, never()).update(contains("FROM report"), any(Object[].class));
    verify(jdbcTemplate, never()).update(contains("DELETE FROM report"), any(Object[].class));
  }

  @Test
  void delete_对象存储故障_只告警不阻断_审计与返回值照常() throws Exception {
    stubAssessment("DRAFT");
    stubEvidenceObjectKeys(OBJECT_KEY_A);
    org.mockito.Mockito.doThrow(new RuntimeException("minio down"))
        .when(minioClient).removeObject(any(RemoveObjectArgs.class));

    Map<String, Object> result = service.deleteAssessment(ASSESSMENT_ID);

    assertThat(result).containsEntry("deleted", true);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED), anyString(), anyString(), any());
    // 六条删除语句已经执行（DB 删除在对象删除失败后仍然成功）
    verify(jdbcTemplate, org.mockito.Mockito.times(6)).update(anyString(), any(Object[].class));
  }

  @Test
  void delete_没有证据对象_不调用MinIO且计数为0() throws Exception {
    stubAssessment("DRAFT");
    stubEvidenceObjectKeys();
    when(jdbcTemplate.update(contains("DELETE FROM checklist_evidence"),
        any(Object[].class))).thenReturn(0);
    when(jdbcTemplate.update(contains("DELETE FROM checklist_response"),
        any(Object[].class))).thenReturn(0);

    Map<String, Object> result = service.deleteAssessment(ASSESSMENT_ID);

    assertThat(result).containsEntry("evidenceCount", 0).containsEntry("responsesCount", 0);
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED), anyString(), anyString(), any());
  }

  @Test
  void delete_计数来自删除返回值_响应与审计一致() throws Exception {
    stubAssessment("DRAFT");
    stubEvidenceObjectKeys();
    when(jdbcTemplate.update(contains("DELETE FROM checklist_response"),
        any(Object[].class))).thenReturn(121);
    when(jdbcTemplate.update(contains("DELETE FROM checklist_evidence"),
        any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.deleteAssessment(ASSESSMENT_ID);

    assertThat(result)
        .containsEntry("evidenceCount", 1)
        .containsEntry("responsesCount", 121);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("responsesCount", 121);
  }

  @Test
  void controller_暴露DELETE端点_权限与路径与其他写接口一致() throws Exception {
    java.lang.reflect.Method method = ChecklistAssessmentController.class.getMethod(
        "delete", long.class);
    org.springframework.web.bind.annotation.DeleteMapping mapping =
        method.getAnnotation(org.springframework.web.bind.annotation.DeleteMapping.class);
    assertThat(mapping).as("DELETE /api/checklist/assessments/{id} 应存在").isNotNull();
    assertThat(mapping.value()).containsExactly("/{id}");
    com.opensca.api.permission.RequirePermission permission =
        method.getAnnotation(com.opensca.api.permission.RequirePermission.class);
    assertThat(permission).isNotNull();
    assertThat(permission.value()).isEqualTo("checklist:manage");
  }

  // ── 辅助 ─────────────────────────────────────────────────────────

  private void stubAssessment(String status) {
    currentStatus = status;
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(TENANT_ID))).thenAnswer(this::answerAssessmentRow);
  }

  private Object answerAssessmentRow(InvocationOnMock invocation) throws SQLException {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", ASSESSMENT_ID);
    row.put("project_id", 101L);
    row.put("template_version_id", 5L);
    row.put("template_version_no", 1);
    row.put("name", "管理评估");
    row.put("assessor_org", "某客户");
    row.put("status", currentStatus);
    row.put("scope", "PROJECT");
    row.put("row_version", 0);
    return List.of(mapRow(invocation.getArgument(1), resultSet(row)));
  }

  private void stubEvidenceObjectKeys(String... objectKeys) {
    when(jdbcTemplate.query(contains("FROM checklist_evidence WHERE assessment_id = ?"),
        any(RowMapper.class), eq(ASSESSMENT_ID))).thenAnswer(invocation -> {
          List<String> keys = List.of(objectKeys);
          return keys.stream()
              .map(ChecklistAssessmentDeleteTest::singleStringRow)
              .map(row -> mapRow(invocation.getArgument(1), row))
              .toList();
        });
  }

  private static Object mapRow(RowMapper<?> mapper, ResultSet row) {
    try {
      return mapper.mapRow(row, 0);
    } catch (SQLException ex) {
      throw new IllegalStateException(ex);
    }
  }

  /** 单列字符串行的 ResultSet 替身（object_key 查询专用；服务按列索引 getString(1) 读取）。 */
  private static ResultSet singleStringRow(String value) {
    ResultSet rs = mock(ResultSet.class);
    try {
      // when(...) 的实参表达式会真实调用 mock 的 getString，按受检异常处理；
      // 必须匹配 int 重载——服务的行映射器按列索引取值
      when(rs.getString(org.mockito.ArgumentMatchers.anyInt())).thenReturn(value);
    } catch (SQLException ex) {
      throw new IllegalStateException(ex);
    }
    return rs;
  }

  /** 按列名取值的 ResultSet 替身（与 LifecycleTest 同款；缺席列视为 NULL）。 */
  private static ResultSet resultSet(Map<String, Object> values) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    boolean[] wasNull = {false};
    when(rs.getLong(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      if (value instanceof Number number) {
        wasNull[0] = false;
        return number.longValue();
      }
      wasNull[0] = true;
      return 0L;
    });
    when(rs.getInt(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      if (value instanceof Number number) {
        wasNull[0] = false;
        return number.intValue();
      }
      wasNull[0] = true;
      return 0;
    });
    when(rs.wasNull()).thenAnswer(invocation -> wasNull[0]);
    when(rs.getString(anyString()))
        .thenAnswer(invocation -> (String) values.get(invocation.<String>getArgument(0)));
    when(rs.getObject(anyString()))
        .thenAnswer(invocation -> values.get(invocation.<String>getArgument(0)));
    return rs;
  }
}
