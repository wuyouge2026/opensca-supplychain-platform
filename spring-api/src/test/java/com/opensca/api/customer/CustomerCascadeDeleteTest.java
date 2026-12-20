package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.auth.AuthService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import io.minio.RemoveObjectArgs;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 客户级联删除（两模式删除契约）：纯 JUnit 5 + Mockito 测试，不启动 Spring 上下文。
 *
 * <p>为什么用"SQL 形状断言"而不是内存假库：与 {@code ChecklistAssessmentDeleteTest} 同款约定——
 * 级联的**顺序**（真实 FK 图的逆序，见 docs/superpowers/specs/2026-12-17-customer-cascade-delete.md）
 * 与**租户谓词**都体现在 SQL 文本与绑定参数上；假库没有 FK，反而会把顺序错误藏起来。
 *
 * <p>覆盖：严格模式回归（默认拒绝，什么也不删）、级联全量路径（顺序 + 谓词 + 审计计数 +
 * MinIO 证据清理 + sys_user 保留）、零引用级联、跨租户 404 不触碰任何行、MinIO 失败不回滚、
 * 控制器 {@code ?cascade=true} 接线。
 */
class CustomerCascadeDeleteTest {

  private static final long TENANT_ID = 9L;
  private static final long CUSTOMER_ID = 7L;
  private static final long ASSESSMENT_ID = 401L;
  private static final String KEY_A = "checklist-evidence/9/401/aaa.pdf";
  private static final String KEY_B = "checklist-evidence/9/401/bbb.png";

  /** 与实现共用的谓词片段（测试按这些子句断言租户/客户隔离，实现若漏写谓词则 stub 不命中）。 */
  private static final String PROJECT_IN =
      "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)";
  private static final String ASSESSMENT_IN =
      "assessment_id IN (SELECT id FROM checklist_assessment WHERE tenant_id = ?"
          + " AND (customer_id = ? OR project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)))";
  private static final String SCAN_IN =
      "scan_task_id IN (SELECT id FROM scan_task WHERE tenant_id = ?"
          + " AND project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))";
  private static final String FINDING_IN =
      "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)"
          + " OR scan_task_id IN (SELECT id FROM scan_task WHERE tenant_id = ?"
          + " AND project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))";

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private MinioClient minioClient;
  private CustomerService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    minioClient = mock(MinioClient.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    // delete 现要求管理员（P1-1 服务层 AdminGuard）：本类守的是级联删除契约本身，
    // ADMIN 会话只是让守卫放行的测试前置（缺会话/USER 被拒由 CustomerControllerPermissionTest 守）。
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, TENANT_ID));
    // 缺省 0：零引用级联的"删了 0 行"语义直接来自缺省；full-house 用例按语句覆写返回值
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(0);
    service = new CustomerService(jdbcTemplate, tenantScope, auditService,
        new JsonSupport(new ObjectMapper()), minioClient, new AppProperties());
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 严格模式（默认，回归保护） ─────────────────────────────────

  @Test
  void 严格模式_有软件时拒绝且不删除任何行() throws Exception {
    stubOwnedCustomer();
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(3);

    assertThatThrownBy(() -> service.delete(CUSTOMER_ID))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("3 个软件");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verify(auditService, never()).record(any(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 严格模式_仅管理评估时拒绝且不删除任何行() {
    stubOwnedCustomer();
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(0);
    when(jdbcTemplate.queryForObject(contains("FROM checklist_assessment WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(2);

    assertThatThrownBy(() -> service.delete(CUSTOMER_ID))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("2 份管理评估");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 严格模式_零引用删除成功_仅删客户行() throws Exception {
    stubOwnedCustomer();
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(0);
    when(jdbcTemplate.queryForObject(contains("FROM checklist_assessment WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(0);

    Map<String, Object> result = service.delete(CUSTOMER_ID);

    assertThat(result).containsEntry("deleted", true).containsEntry("cascade", false);
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(sql.capture(), args.capture());
    assertThat(sql.getValue()).contains("DELETE FROM customer WHERE id = ? AND tenant_id = ?");
    assertThat(args.getValue()).containsExactly(CUSTOMER_ID, TENANT_ID);
    verify(auditService).record(eq(null), eq(AuditService.ACTION_CUSTOMER_DELETE),
        eq("customer"), eq(String.valueOf(CUSTOMER_ID)), eq(Map.of()));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
  }

  // ── 级联模式 ──────────────────────────────────────────────────

  @Test
  void 级联删除_按FK逆序清除全部挂接_用户保留_审计含计数_MinIO清理证据() throws Exception {
    stubCascadeFullHouse();

    Map<String, Object> result = service.delete(CUSTOMER_ID, true);

    // 语句顺序 == 真实 FK 图的逆序（report 因 scan_task RESTRICT 必须先删；证据键收集在最前）
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(21)).update(sql.capture(), args.capture());
    List<String> statements = sql.getAllValues();
    assertThat(targetTables(statements)).containsExactly(
        "report",
        "finding_retest", "finding_review", "finding",
        "checklist_assessment_scan", "checklist_response", "checklist_evidence",
        "checklist_manual_fact", "checklist_assessment_summary", "checklist_assessment",
        "sbom_record", "scan_result",
        "component_node", "component_edge", "asset", "project_risk_score", "remediation_plan",
        "scan_task", "project", "sys_user", "customer");

    // 租户/客户谓词逐条断言（子表无 tenant_id 列的走父表子查询；report 无 tenant_id 列，
    // 三路谓词 customer_id/assessment/scan_task 各自收窄到本客户）
    assertThat(statements.get(0)).contains("DELETE FROM report WHERE customer_id = ?")
        .contains(ASSESSMENT_IN).contains(SCAN_IN);
    assertThat(statements.get(1)).contains("DELETE FROM finding_retest")
        .contains("finding_id IN (SELECT id FROM finding WHERE").contains(FINDING_IN);
    assertThat(statements.get(2)).contains("DELETE FROM finding_review").contains(FINDING_IN);
    assertThat(statements.get(3)).contains("DELETE FROM finding WHERE").contains(FINDING_IN);
    for (int i = 4; i <= 8; i++) {
      assertThat(statements.get(i)).contains(ASSESSMENT_IN);
    }
    assertThat(statements.get(9)).contains("DELETE FROM checklist_assessment WHERE tenant_id = ?")
        .contains("(customer_id = ? OR project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))");
    assertThat(statements.get(10)).contains("DELETE FROM sbom_record")
        .contains(SCAN_IN).contains("OR " + PROJECT_IN);
    assertThat(statements.get(11)).contains("DELETE FROM scan_result").contains(SCAN_IN);
    for (int i = 12; i <= 16; i++) {
      assertThat(statements.get(i)).contains("tenant_id = ? AND " + PROJECT_IN);
    }
    assertThat(statements.get(17)).contains("DELETE FROM scan_task WHERE tenant_id = ?")
        .contains(PROJECT_IN);
    assertThat(statements.get(18)).contains("DELETE FROM project WHERE tenant_id = ? AND customer_id = ?");
    assertThat(statements.get(19)).contains("UPDATE sys_user SET customer_id = NULL WHERE customer_id = ? AND tenant_id = ?");
    assertThat(statements.get(20)).contains("DELETE FROM customer WHERE id = ? AND tenant_id = ?");

    // 关键绑定参数抽查：report 三路谓词（8 参）、检查表子表走 (tenant, customer, tenant, customer)、客户行收尾
    assertThat(args.getAllValues().get(0)).containsExactly(
        CUSTOMER_ID, TENANT_ID, CUSTOMER_ID, TENANT_ID, CUSTOMER_ID, TENANT_ID, TENANT_ID, CUSTOMER_ID);
    for (int i = 4; i <= 8; i++) {
      assertThat(args.getAllValues().get(i)).containsExactly(TENANT_ID, CUSTOMER_ID, TENANT_ID, CUSTOMER_ID);
    }
    assertThat(args.getAllValues().get(9)).containsExactly(TENANT_ID, CUSTOMER_ID, TENANT_ID, CUSTOMER_ID);
    assertThat(args.getAllValues().get(19)).containsExactly(CUSTOMER_ID, TENANT_ID);
    assertThat(args.getAllValues().get(20)).containsExactly(CUSTOMER_ID, TENANT_ID);

    // MinIO：按收集到的证据对象键逐个删除（与 checklist 证据删除同款 removeObject 模式）
    ArgumentCaptor<RemoveObjectArgs> removals = ArgumentCaptor.forClass(RemoveObjectArgs.class);
    verify(minioClient, times(2)).removeObject(removals.capture());
    assertThat(removals.getAllValues())
        .extracting(RemoveObjectArgs::object)
        .containsExactlyInAnyOrder(KEY_A, KEY_B);

    // 审计：CUSTOMER_DELETED_CASCADE + 计数（usersUnbound 来自 sys_user UPDATE 返回值）
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(any(), eq(AuditService.ACTION_CUSTOMER_DELETE_CASCADE),
        eq("customer"), eq(String.valueOf(CUSTOMER_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("cascade", true)
        .containsEntry("customerId", CUSTOMER_ID)
        .containsEntry("name", "客户甲")
        .containsEntry("projects", 2)
        .containsEntry("findings", 1)
        .containsEntry("assessments", 1)
        .containsEntry("reports", 2)
        .containsEntry("evidenceObjects", 2)
        .containsEntry("usersUnbound", 2);

    assertThat(result)
        .containsEntry("deleted", true)
        .containsEntry("cascade", true)
        .containsEntry("projects", 2)
        .containsEntry("findings", 1)
        .containsEntry("assessments", 1)
        .containsEntry("reports", 2);
  }

  @Test
  void 级联删除_零引用客户也能删_不查证据不发MinIO() throws Exception {
    stubOwnedCustomer();
    when(jdbcTemplate.queryForObject(contains("SELECT name FROM customer WHERE id = ? AND tenant_id = ?"),
        eq(String.class), eq(CUSTOMER_ID), eq(TENANT_ID))).thenReturn("空客户");
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(0);
    when(jdbcTemplate.update(contains("UPDATE sys_user"), any(Object[].class))).thenReturn(0);
    when(jdbcTemplate.update(contains("DELETE FROM customer WHERE id = ? AND tenant_id = ?"),
        any(Object[].class))).thenReturn(1);
    // 评估列表为空：无 checklist_assessment 查询 stub → 若实现仍去查，返回 null 会让用例红

    Map<String, Object> result = service.delete(CUSTOMER_ID, true);

    assertThat(result).containsEntry("deleted", true).containsEntry("cascade", true);
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(21)).update(sql.capture(), argsOnly());
    assertThat(targetTables(sql.getAllValues())).containsExactly(
        "report",
        "finding_retest", "finding_review", "finding",
        "checklist_assessment_scan", "checklist_response", "checklist_evidence",
        "checklist_manual_fact", "checklist_assessment_summary", "checklist_assessment",
        "sbom_record", "scan_result",
        "component_node", "component_edge", "asset", "project_risk_score", "remediation_plan",
        "scan_task", "project", "sys_user", "customer");
    verify(jdbcTemplate, never()).query(contains("FROM checklist_evidence"), any(RowMapper.class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(any(), eq(AuditService.ACTION_CUSTOMER_DELETE_CASCADE),
        eq("customer"), eq(String.valueOf(CUSTOMER_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("projects", 0)
        .containsEntry("findings", 0)
        .containsEntry("assessments", 0)
        .containsEntry("reports", 0)
        .containsEntry("evidenceObjects", 0)
        .containsEntry("usersUnbound", 0);
  }

  @Test
  void 级联删除_跨租户客户404_不触碰任何行不发MinIO() throws Exception {
    when(jdbcTemplate.queryForObject(contains("FROM customer WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(700L), eq(TENANT_ID))).thenReturn(0);

    assertThatThrownBy(() -> service.delete(700L, true)).isInstanceOf(NotFoundException.class);
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verify(auditService, never()).record(any(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 级联删除_MinIO清理失败不影响删除结果() throws Exception {
    stubCascadeFullHouse();
    doThrow(new RuntimeException("minio down")).when(minioClient).removeObject(any(RemoveObjectArgs.class));

    Map<String, Object> result = service.delete(CUSTOMER_ID, true);

    assertThat(result).containsEntry("deleted", true).containsEntry("cascade", true);
    verify(minioClient, times(2)).removeObject(any(RemoveObjectArgs.class));
    verify(auditService).record(any(), eq(AuditService.ACTION_CUSTOMER_DELETE_CASCADE),
        eq("customer"), eq(String.valueOf(CUSTOMER_ID)), any());
  }

  // ── 控制器接线 ────────────────────────────────────────────────

  @Test
  void controller_DELETE端点暴露cascade参数_默认false() throws Exception {
    java.lang.reflect.Method method = CustomerController.class.getMethod(
        "delete", long.class, boolean.class);
    org.springframework.web.bind.annotation.DeleteMapping mapping =
        method.getAnnotation(org.springframework.web.bind.annotation.DeleteMapping.class);
    assertThat(mapping).as("DELETE /api/customers/{id} 应存在").isNotNull();
    assertThat(mapping.value()).containsExactly("/{id}");
    org.springframework.web.bind.annotation.RequestParam param =
        method.getParameters()[1].getAnnotation(org.springframework.web.bind.annotation.RequestParam.class);
    assertThat(param).as("cascade 参数应标 @RequestParam").isNotNull();
    assertThat(param.name()).isEqualTo("cascade");
    assertThat(param.defaultValue()).isEqualTo("false");
  }

  // ── 辅助 ─────────────────────────────────────────────────────

  private static Object[] argsOnly() {
    // 占位匹配器：只关心语句数量与文本时使用
    return org.mockito.ArgumentMatchers.any(Object[].class);
  }

  private void stubOwnedCustomer() {
    when(jdbcTemplate.queryForObject(contains("FROM customer WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID), eq(TENANT_ID))).thenReturn(1);
  }

  private void stubCascadeFullHouse() throws SQLException {
    stubOwnedCustomer();
    when(jdbcTemplate.queryForObject(contains("SELECT name FROM customer WHERE id = ? AND tenant_id = ?"),
        eq(String.class), eq(CUSTOMER_ID), eq(TENANT_ID))).thenReturn("客户甲");
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(CUSTOMER_ID))).thenReturn(2);
    // 客户名下评估作业（级联收集证据键的来源）
    when(jdbcTemplate.query(contains("SELECT id FROM checklist_assessment WHERE tenant_id = ?"),
        any(RowMapper.class), eq(TENANT_ID), eq(CUSTOMER_ID), eq(TENANT_ID), eq(CUSTOMER_ID)))
        .thenAnswer(this::answerAssessmentIds);
    // 证据对象键（单列 object_key，按列索引读取）
    when(jdbcTemplate.query(contains("SELECT object_key FROM checklist_evidence WHERE assessment_id IN"),
        any(RowMapper.class), eq(ASSESSMENT_ID)))
        .thenAnswer(inv -> List.of(
            mappedString((RowMapper<?>) inv.getArgument(1), KEY_A),
            mappedString((RowMapper<?>) inv.getArgument(1), KEY_B)));
    // 审计计数直接取 DELETE/UPDATE 返回值（删了多少行就是多少），不额外 COUNT：
    // report=2（stub 见 full-house 顶部 COUNT 已移除，此处按语句覆写）
    when(jdbcTemplate.update(contains("DELETE FROM report"), any(Object[].class))).thenReturn(2);
    when(jdbcTemplate.update(contains("DELETE FROM finding "), any(Object[].class))).thenReturn(1);
    when(jdbcTemplate.update(contains("DELETE FROM project"), any(Object[].class))).thenReturn(2);
    when(jdbcTemplate.update(contains("DELETE FROM checklist_assessment WHERE tenant_id = ?"),
        any(Object[].class))).thenReturn(1);
    when(jdbcTemplate.update(contains("DELETE FROM customer WHERE id = ? AND tenant_id = ?"),
        any(Object[].class))).thenReturn(1);
    // sys_user.customer_id = NULL 命中 2 个门户用户
    when(jdbcTemplate.update(contains("UPDATE sys_user"), any(Object[].class))).thenReturn(2);
  }

  private Object answerAssessmentIds(InvocationOnMock invocation) throws SQLException {
    return List.of(mappedLong((RowMapper<?>) invocation.getArgument(1), ASSESSMENT_ID));
  }

  /** 单列 long 行映射替身：服务按列名 getLong("id") 读取。 */
  private static Object mappedLong(RowMapper<?> mapper, long value) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong(anyString())).thenReturn(value);
    return mapper.mapRow(rs, 0);
  }

  /** 单列字符串行映射替身：服务按列索引 getString(1) 读取。 */
  private static Object mappedString(RowMapper<?> mapper, String value) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getString(org.mockito.ArgumentMatchers.anyInt())).thenReturn(value);
    return mapper.mapRow(rs, 0);
  }

  /** 从语句文本解析目标表名（DELETE FROM x / UPDATE x），用于顺序断言。 */
  private static List<String> targetTables(List<String> statements) {
    Pattern pattern = Pattern.compile("(?i)(?:DELETE FROM|UPDATE)\\s+(\\w+)");
    return statements.stream().map(statement -> {
      var matcher = pattern.matcher(statement);
      assertThat(matcher.find()).as("语句可解析出目标表: " + statement).isTrue();
      return matcher.group(1);
    }).toList();
  }
}
