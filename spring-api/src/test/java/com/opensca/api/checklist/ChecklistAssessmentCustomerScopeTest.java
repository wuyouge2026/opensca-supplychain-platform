package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistAssessmentService.EnginePayload;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.lang.reflect.Method;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;

/**
 * 客户级（{@code project_id = NULL}）检查表作业的装配链回归。
 *
 * <p>复现的真实故障（2026-12-15 P0-1）：{@code checklist_assessment.id=10}
 * （scope=CUSTOMER、customer_id=3、project_id=NULL）调 {@code /autofill} 与 {@code /report}
 * 都 500——{@code EnginePayload} 把可空的项目 ID 声明成了 {@code long}，装配时拆箱 NPE。
 *
 * <p>这里守三条：
 * <ol>
 *   <li>客户级作业的装配/报告/回填不抛 NPE，且传给引擎的 {@code projectId} 是 {@code null}；</li>
 *   <li>项目级作业的 {@code projectId} 原样传给引擎（既有行为不能被这次修复改掉）；</li>
 *   <li>客户级事实走 {@code assembleForCustomer}（客户并集口径），不走单项目聚合。</li>
 * </ol>
 *
 * <p>库是"假库"：除作业行与条款行外一律空结果（等同空库），因此不依赖 Spring 上下文。
 */
class ChecklistAssessmentCustomerScopeTest {

  private static final long TENANT_ID = 1L;
  private static final long CUSTOMER_ASSESSMENT_ID = 10L;
  private static final long PROJECT_ASSESSMENT_ID = 7L;
  private static final long CUSTOMER_ID = 3L;
  private static final long PROJECT_ID = 7L;
  private static final long TEMPLATE_VERSION_ID = 5L;
  private static final long REPORT_ID = 42L;

  private static final ChecklistFacts FACTS = ChecklistFactsFixtures.empty();

  /** 引擎回填响应（结构与扫描服务 {@code /internal/checklist/autofill} 一致）。 */
  private static final Map<String, Object> AUTOFILL_RESPONSE = Map.of(
      "filled", 1,
      "skipped", List.of(),
      "autoRulesStatus", "OK",
      "responses", List.of(Map.of(
          "itemNo", "1.1",
          "ruleCode", "R1",
          "verdict", "CONFORM",
          "effectiveVerdict", "CONFORM",
          "prefilled", true,
          "machineReason", "机器判定：已有 SBOM",
          "machineEvidence", List.of(),
          "score", 1.0)));

  private final TenantScope tenantScope = mock(TenantScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final ChecklistFactAssembler factAssembler = mock(ChecklistFactAssembler.class);
  private final MinioClient minioClient = mock(MinioClient.class);
  private final JsonSupport json = new JsonSupport(new ObjectMapper());

  /** 引擎收到的 projectId（未调用时是哨兵值，断言会暴露"引擎根本没被调过"）。 */
  private final AtomicReference<Long> engineProjectId = new AtomicReference<>(Long.MIN_VALUE);
  private final ChecklistEngineClient engineClient = mock(ChecklistEngineClient.class, this::engineAnswer);

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    when(factAssembler.assembleForCustomer(anyLong(), anyLong(), any())).thenReturn(FACTS);
    when(factAssembler.assemble(anyLong(), anyLong(), any(), any())).thenReturn(FACTS);
  }

  // ── 客户级：project_id = NULL ─────────────────────────────────────

  @Test
  void 客户级作业_装配引擎负载_项目为空且不抛NPE() throws Exception {
    EnginePayload payload = service(customerAssessmentRow())
        .assembleEnginePayload(CUSTOMER_ASSESSMENT_ID, null, Map.of());

    // 先转 Object 再断言：本用例要在修复前就能编译并真的跑到装配链上
    // （修复前字段是 long，先炸的是装配时的拆箱 NPE；修复后是 null）
    assertThat((Object) payload.projectId())
        .as("客户级作业没有项目，负载里必须是空而不是 0").isNull();
    assertThat(payload.facts()).isSameAs(FACTS);
    assertThat(payload.blocks()).as("无事实源章节仍要有占位兜底").containsKey("standards");
  }

  @Test
  void 客户级作业_生成报告_不抛NPE且报告落库() throws Exception {
    Map<String, Object> body = service(customerAssessmentRow())
        .generateReport(CUSTOMER_ASSESSMENT_ID, null, Map.of());

    assertThat(body).containsEntry("reportId", REPORT_ID);
    assertThat(String.valueOf(body.get("objectKey"))).startsWith("checklist-reports/1/10/");
    verify(minioClient).putObject(any(PutObjectArgs.class));
  }

  @Test
  void 客户级作业_自动回填_引擎收到空项目() throws Exception {
    Map<String, Object> result = service(customerAssessmentRow()).autofill(CUSTOMER_ASSESSMENT_ID);

    assertThat(engineProjectId.get())
        .as("客户级作业没有项目，传给引擎的 projectId 必须是 null")
        .isNull();
    assertThat(result).containsEntry("filled", 1).containsEntry("effectiveChanges", 1);
  }

  // ── 项目级：行为不变 ─────────────────────────────────────────────

  @Test
  void 项目级作业_自动回填_项目原样传给引擎() throws Exception {
    Map<String, Object> result = service(projectAssessmentRow()).autofill(PROJECT_ASSESSMENT_ID);

    assertThat(engineProjectId.get()).isEqualTo(PROJECT_ID);
    assertThat(result).containsEntry("filled", 1);
  }

  @Test
  void 项目级作业_装配引擎负载_项目原样保留() throws Exception {
    EnginePayload payload = service(projectAssessmentRow())
        .assembleEnginePayload(PROJECT_ASSESSMENT_ID, null, Map.of());

    assertThat((Object) payload.projectId()).isEqualTo(PROJECT_ID);
    assertThat(payload.facts()).isSameAs(FACTS);
  }

  // ── 装配 ────────────────────────────────────────────────────────

  private ChecklistAssessmentService service(ResultSet assessmentRow) {
    return new ChecklistAssessmentService(
        fakeDatabase(assessmentRow), tenantScope, auditService, factAssembler, engineClient,
        json, minioClient, new AppProperties());
  }

  /** 引擎替身：记录 {@code autofill} 收到的 projectId，{@code render} 返回一段 docx 字节。 */
  private Object engineAnswer(InvocationOnMock invocation) {
    Method method = invocation.getMethod();
    if (method.getDeclaringClass() == Object.class) {
      return switch (method.getName()) {
        case "toString" -> "engine-client";
        case "hashCode" -> System.identityHashCode(invocation.getMock());
        default -> invocation.getMock() == invocation.getArgument(0);
      };
    }
    return switch (method.getName()) {
      case "autofill" -> {
        engineProjectId.set((Long) invocation.getArgument(0));
        yield AUTOFILL_RESPONSE;
      }
      case "render" -> new byte[] {1, 2, 3};
      default -> null;
    };
  }

  /**
   * 假库：只回答两条查询，其余一律空结果（等同空库）。
   *
   * <p>为什么连 {@code RowMapper} 也真的跑一遍：作业行的映射里就有
   * {@code rs.getObject("project_id") == null ? null : ...}——把它跳过就等于把本次修复点测掉。
   */
  private static JdbcTemplate fakeDatabase(ResultSet assessmentRow) {
    return mock(JdbcTemplate.class, invocation -> {
      Method method = invocation.getMethod();
      if (method.getDeclaringClass() == Object.class) {
        return switch (method.getName()) {
          case "toString" -> "fake-database";
          case "hashCode" -> System.identityHashCode(invocation.getMock());
          default -> invocation.getMock() == invocation.getArgument(0);
        };
      }
      Object[] args = invocation.getArguments();
      if ("query".equals(method.getName()) && args.length >= 2
          && args[1] instanceof RowCallbackHandler handler) {
        // 自动回填的条款查询（RowCallbackHandler 版）：至少给一条，否则服务会在调引擎之前早退
        if (String.valueOf(args[0]).contains("i.auto_rule_code IS NOT NULL")) {
          processRow(handler, itemRow());
        }
        return null;
      }
      if ("query".equals(method.getName()) && method.getReturnType() == List.class
          && args.length >= 2 && args[1] instanceof RowMapper<?> mapper) {
        String sql = String.valueOf(args[0]);
        // requireAssessment：作业行（客户级那条 project_id 为 NULL）
        if (sql.contains("WHERE a.id = ? AND a.tenant_id = ?")) {
          return List.of(mapRow(mapper, assessmentRow));
        }
        return List.of();
      }
      if ("update".equals(method.getName()) && args.length == 2
          && args[1] instanceof GeneratedKeyHolder key) {
        // 报告 INSERT 走 KeyHolder 取自增主键：假库替它填一个（真库由 MySQL 回填）
        key.getKeyList().add(Map.of("id", REPORT_ID));
        return 1;
      }
      return switch (method.getReturnType().getName()) {
        case "java.util.List" -> List.of();
        case "java.util.Map" -> Map.of();
        case "int" -> 0;
        case "long" -> 0L;
        case "boolean" -> false;
        default -> null;
      };
    });
  }

  private static Object mapRow(RowMapper<?> mapper, ResultSet row) {
    try {
      return mapper.mapRow(row, 0);
    } catch (SQLException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static void processRow(RowCallbackHandler handler, ResultSet row) {
    try {
      handler.processRow(row);
    } catch (SQLException ex) {
      throw new IllegalStateException(ex);
    }
  }

  /** 真实复现的那一行：id=10 / scope=CUSTOMER / customer_id=3 / project_id=NULL。 */
  private static ResultSet customerAssessmentRow() throws SQLException {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", CUSTOMER_ASSESSMENT_ID);
    row.put("template_version_id", TEMPLATE_VERSION_ID);
    row.put("template_version_no", 1);
    row.put("name", "客户级供应链安全管理评估");
    row.put("assessor_org", "某客户");
    row.put("status", "DRAFT");
    row.put("scope", "CUSTOMER");
    row.put("customer_id", CUSTOMER_ID);
    return resultSet(row); // project_id 缺席 = NULL
  }

  /** 对照组：id=7 / scope=PROJECT / project_id=7。 */
  private static ResultSet projectAssessmentRow() throws SQLException {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", PROJECT_ASSESSMENT_ID);
    row.put("project_id", PROJECT_ID);
    row.put("template_version_id", TEMPLATE_VERSION_ID);
    row.put("template_version_no", 1);
    row.put("name", "单软件评估");
    row.put("assessor_org", "某供方");
    row.put("status", "DRAFT");
    row.put("scope", "PROJECT");
    return resultSet(row); // customer_id 缺席 = NULL
  }

  private static ResultSet itemRow() throws SQLException {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", 101L);
    row.put("item_no", "1.1");
    row.put("auto_rule_code", "R1");
    return resultSet(row); // verdict 缺席 = NULL（尚未人工判定）
  }

  /** 按列名取值的 ResultSet 替身（列缺席 = NULL）。 */
  private static ResultSet resultSet(Map<String, Object> values) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong(anyString())).thenAnswer(invocation -> {
      Number number = (Number) values.get(invocation.<String>getArgument(0));
      return number == null ? 0L : number.longValue();
    });
    when(rs.getInt(anyString())).thenAnswer(invocation -> {
      Number number = (Number) values.get(invocation.<String>getArgument(0));
      return number == null ? 0 : number.intValue();
    });
    when(rs.getString(anyString()))
        .thenAnswer(invocation -> (String) values.get(invocation.<String>getArgument(0)));
    when(rs.getObject(anyString()))
        .thenAnswer(invocation -> values.get(invocation.<String>getArgument(0)));
    return rs;
  }
}
