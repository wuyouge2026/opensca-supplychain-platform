package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistAssessmentService.EnginePayload;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import java.lang.reflect.Method;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.RowMapper;

/**
 * 报告「风险登记 / 处置计划（整改） / 整改优先级」三张表对接 {@code remediation_plan} 实体
 * （V32）的回归：有计划时按真实计划行生成，不再出现「未填写」占位；没计划时保持占位兜底。
 *
 * <p>覆盖的口径：
 * <ul>
 *   <li><b>行映射</b>：strategy 中文标签（缓解/接受/转移/避免）、owner、due（yyyy-MM-dd）、
 *       severity 经 finding 关联推导等级与优先级（P0/P1/P2）；</li>
 *   <li><b>状态过滤</b>：DONE/VERIFIED/CLOSED 不进风险登记与优先级，但保留在处置计划
 *       （处置计划没有独立状态列，状态并入 action 文案，保证「已关闭」可见）；</li>
 *   <li><b>优先级</b>：调用方/已存 blocks 给了同名章节时以其为准（putIfAbsent 语义，
 *       自动装配只补缺）；</li>
 *   <li><b>范围</b>：PROJECT 按作业项目，CUSTOMER 按客户下全部项目（customer/project
 *       双层租户限定）；跨租户计划不可能进入（租户谓词在 SQL 上）；</li>
 *   <li><b>行数上限</b>：risks/treatments ≤ 20，priorities ≤ 10。</li>
 * </ul>
 *
 * <p>这里的库与 {@link ChecklistCustomerReportAggregationTest} 同款：按 SQL 片段回答查询并
 * 记录每次调用的 SQL 与参数。LEFT JOIN finding 的严重度在假库里预拼进计划行
 * （{@code finding_severity}），SQL 的 JOIN 语义由集成环境验证。
 */
class ChecklistRemediationReportBlocksTest {

  private static final long TENANT_ID = 1L;
  private static final long CUSTOMER_ID = 3L;
  private static final long CUSTOMER_ASSESSMENT_ID = 10L;
  private static final long PROJECT_ASSESSMENT_ID = 7L;
  private static final long PROJECT_ID = 7L;
  private static final long TEMPLATE_VERSION_ID = 5L;

  private final ChecklistFacts facts = ChecklistFactsFixtures.withFindings(1, 1, 1, 0);

  // ── 1) 有计划：三张表按真实计划生成，不再出现「未填写」 ────────────────

  @Test
  void 整改计划存在_三张表按真实计划生成_不再出现未填写() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    db.plans = List.of(
        planRow(1, PROJECT_ID, 501L, "critical", "升级 log4j 组件", "MITIGATE", "张三",
            "2027-01-15", "IN_PROGRESS", "升级 log4j 到 2.17.1 并复测"),
        planRow(2, PROJECT_ID, 502L, "high", "接受 Fastjson 残余风险", "ACCEPT", "李四",
            "2026-12-31", "OPEN", "在内网隔离运行，接受残余风险"),
        planRow(3, PROJECT_ID, null, null, "停用老旧 Struts 组件", "AVOID", "王五",
            null, "CLOSED", "直接下线老旧 Struts 组件"));

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID, Map.of()).blocks();

    // 风险登记：每条未关闭计划一行；关闭的计划（id=3）不进风险登记
    List<Map<String, Object>> risks = rows(blocks, "risks");
    assertThat(risks).hasSize(2);
    assertThat(risks.get(0)).isEqualTo(riskRow("R-01", "严重", "升级 log4j 组件",
        "■ 严重", "关联发现 #501", "升级 log4j 到 2.17.1 并复测", "状态：进行中"));
    assertThat(risks.get(1)).isEqualTo(riskRow("R-02", "高", "接受 Fastjson 残余风险",
        "■ 高", "关联发现 #502", "在内网隔离运行，接受残余风险", "状态：待开始"));

    // 处置计划：全部计划（含已关闭）各一行；策略中文标签；没有独立状态列 → 状态并入 action
    assertThat(rows(blocks, "treatments")).containsExactly(
        Map.of("no", "R-01", "strategy", "■ 缓解",
            "action", "升级 log4j 到 2.17.1 并复测（状态：进行中）",
            "owner", "张三", "due", "2027-01-15"),
        Map.of("no", "R-02", "strategy", "■ 接受",
            "action", "在内网隔离运行，接受残余风险（状态：待开始）",
            "owner", "李四", "due", "2026-12-31"),
        Map.of("no", "R-03", "strategy", "■ 避免",
            "action", "直接下线老旧 Struts 组件（状态：已关闭）",
            "owner", "王五", "due", ""));

    // 优先级：只从未关闭计划推导；严重→P0、高→P1；关闭的计划不占行
    assertThat(rows(blocks, "priorities")).containsExactly(
        Map.of("level", "P0", "item", "升级 log4j 组件", "due", "2027-01-15"),
        Map.of("level", "P1", "item", "接受 Fastjson 残余风险", "due", "2026-12-31"));

    // 三张表都不再出现占位
    assertThat(String.valueOf(blocks.get("risks"))).doesNotContain("未填写");
    assertThat(String.valueOf(blocks.get("treatments"))).doesNotContain("未填写");
    assertThat(String.valueOf(blocks.get("priorities"))).doesNotContain("未填写");

    // 取数范围：本租户 + 本项目的计划（客户聚合 SQL 不应出现在项目级路径）
    SqlCall planQuery = planQuery(db);
    assertThat(planQuery.sql()).contains("rp.tenant_id = ?").contains("rp.project_id = ?");
    assertThat(planQuery.args()).containsExactly(TENANT_ID, PROJECT_ID);
  }

  // ── 2) 无计划：回退到既有「未填写」占位（第 3 档兜底回归） ─────────────

  @Test
  void 整改计划不存在_三张表回退到未填写占位_与既有行为一致() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    db.plans = List.of();

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID, Map.of()).blocks();

    List<Map<String, Object>> risks = rows(blocks, "risks");
    assertThat(risks).hasSize(1);
    assertThat(risks.get(0)).containsEntry("no", "R-01").containsEntry("desc", "未填写");
    List<Map<String, Object>> treatments = rows(blocks, "treatments");
    assertThat(treatments).hasSize(1);
    assertThat(treatments.get(0)).containsEntry("no", "R-01").containsEntry("strategy", "未填写");
    List<Map<String, Object>> priorities = rows(blocks, "priorities");
    assertThat(priorities).hasSize(1);
    assertThat(priorities.get(0)).containsEntry("level", "P0").containsEntry("item", "未填写");
  }

  // ── 3) 人工章节优先：调用方给了 risks → 自动装配不覆盖 ────────────────

  @Test
  void 调用方已提供risks章节_自动装配不覆盖人工数据_仍补齐其余两表() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    db.plans = List.of(
        planRow(1, PROJECT_ID, 501L, "critical", "升级 log4j 组件", "MITIGATE", "张三",
            "2027-01-15", "IN_PROGRESS", "升级 log4j 到 2.17.1 并复测"),
        planRow(2, PROJECT_ID, null, null, "停用老旧 Struts 组件", "AVOID", "王五",
            null, "CLOSED", "直接下线老旧 Struts 组件"));

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID,
        Map.of("risks", List.of(Map.of("no", "R-99", "desc", "人工填写")))).blocks();

    // 人工给的 risks 原样保留（自动装配只补缺，不覆盖）
    assertThat(rows(blocks, "risks")).containsExactly(Map.of("no", "R-99", "desc", "人工填写"));
    // 没有被人工覆盖的两张表仍按计划自动装配
    assertThat(rows(blocks, "treatments")).hasSize(2);
    assertThat(rows(blocks, "priorities")).hasSize(1);
  }

  // ── 4) 客户级：按客户聚合全部项目的计划，租户限定在 SQL 上 ────────────

  @Test
  void 客户级_按客户聚合全部项目的计划_租户限定由SQL保证() {
    FakeDb db = new FakeDb(customerAssessmentRow());
    db.plans = List.of(
        planRow(1, 101L, null, "high", "项目101 升级组件", "MITIGATE", "张三",
            "2027-01-15", "OPEN", "升级组件"),
        planRow(2, 102L, null, "medium", "项目102 加固基线", "TRANSFER", "李四",
            null, "IN_PROGRESS", "购买安全服务"),
        planRow(3, 101L, null, "critical", "项目101 已关闭项", "ACCEPT", "王五",
            null, "CLOSED", "已复核关闭"));

    Map<String, Object> blocks = payload(db, CUSTOMER_ASSESSMENT_ID, Map.of()).blocks();

    SqlCall planQuery = planQuery(db);
    assertThat(planQuery.sql())
        .as("客户级按 customer_id 枚举项目，customer/project/plan 三层都要限定租户")
        .contains("JOIN project p")
        .contains("JOIN customer c")
        .contains("p.customer_id = ?")
        .contains("rp.tenant_id = ?")
        .contains("p.tenant_id = ?")
        .contains("c.tenant_id = ?");
    assertThat(planQuery.args())
        .as("参数顺序：计划租户 → 客户 ID → 客户租户 → 项目租户")
        .containsExactly(TENANT_ID, CUSTOMER_ID, TENANT_ID, TENANT_ID);

    // 两个项目的未关闭计划都进风险登记；已关闭的只进处置计划
    assertThat(rows(blocks, "risks")).hasSize(2);
    assertThat(String.valueOf(blocks.get("risks")))
        .contains("项目101 升级组件").contains("项目102 加固基线")
        .doesNotContain("项目101 已关闭项");
    assertThat(rows(blocks, "treatments")).hasSize(3);
    assertThat(rows(blocks, "priorities")).hasSize(2);
  }

  // ── 5) 状态过滤：已关闭计划排除出风险登记与优先级，保留在处置计划 ──────

  @Test
  void 已关闭计划排除出风险登记与优先级_保留在处置计划并标注已关闭() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    db.plans = List.of(
        planRow(1, PROJECT_ID, 501L, "high", "修复 OpenSSL 堆溢出", "MITIGATE", "张三",
            "2027-02-01", "OPEN", "升级并复测"),
        planRow(2, PROJECT_ID, 502L, "critical", "关闭已完成整改项", "ACCEPT", "赵六",
            null, "CLOSED", "已完成复测并关闭"));

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID, Map.of()).blocks();

    // 风险登记只有未关闭那条；关闭计划的 critical 严重度不得泄漏进优先级
    List<Map<String, Object>> risks = rows(blocks, "risks");
    assertThat(risks).hasSize(1);
    assertThat(risks.get(0)).containsEntry("no", "R-01").containsEntry("note", "状态：待开始");
    assertThat(rows(blocks, "priorities")).containsExactly(
        Map.of("level", "P1", "item", "修复 OpenSSL 堆溢出", "due", "2027-02-01"));
    // 处置计划保留已关闭行，且状态可见
    List<Map<String, Object>> treatments = rows(blocks, "treatments");
    assertThat(treatments).hasSize(2);
    assertThat(treatments.get(1))
        .containsEntry("no", "R-02")
        .containsEntry("action", "已完成复测并关闭（状态：已关闭）")
        .containsEntry("owner", "赵六")
        .containsEntry("due", "");
  }

  // ── 6) 行数上限：计划很多时按上限截断 ─────────────────────────────────

  @Test
  void 行数上限生效_超限计划被截断() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    List<Map<String, Object>> plans = new ArrayList<>();
    for (int index = 1; index <= 25; index++) {
      plans.add(planRow(index, PROJECT_ID, null, "medium", "整改计划 " + index,
          "MITIGATE", "负责人" + index, null, "OPEN", "措施 " + index));
    }
    db.plans = plans;

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID, Map.of()).blocks();

    assertThat(rows(blocks, "risks")).hasSize(20);
    assertThat(rows(blocks, "risks").get(19)).containsEntry("no", "R-20");
    assertThat(rows(blocks, "treatments")).hasSize(20);
    assertThat(rows(blocks, "treatments").get(19)).containsEntry("no", "R-20");
    assertThat(rows(blocks, "priorities")).hasSize(10);
  }

  // ── 7) 计划未关联 finding（或关联丢失）：行仍生成，等级不编造 ─────────

  @Test
  void 计划未关联finding_行仍生成且等级不编造() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    // finding_id = NULL：计划创建时就未关联发现（LEFT JOIN 后 severity 为空）
    db.plans = List.of(planRow(1, PROJECT_ID, null, null, "加固部署基线", "TRANSFER",
        "孙七", "2027-03-01", "IN_PROGRESS", "部署 WAF 并收紧基线"));

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID, Map.of()).blocks();

    List<Map<String, Object>> risks = rows(blocks, "risks");
    assertThat(risks).hasSize(1);
    assertThat(risks.get(0))
        .containsEntry("no", "R-01")
        .containsEntry("stage", "")
        .containsEntry("level", "—")
        .containsEntry("basis", "—")
        .containsEntry("note", "状态：进行中");
    // 无严重度依据的计划归入最低优先级档
    assertThat(rows(blocks, "priorities")).containsExactly(
        Map.of("level", "P2", "item", "加固部署基线", "due", "2027-03-01"));
  }

  // ── 装配 ────────────────────────────────────────────────────────────

  private EnginePayload payload(FakeDb db, long assessmentId, Map<String, Object> blocks) {
    return service(db).assembleEnginePayload(assessmentId, blocks, Map.of());
  }

  private ChecklistAssessmentService service(FakeDb db) {
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    JdbcTemplate jdbcTemplate = db.asTemplate();
    ChecklistFactAssembler factAssembler = mock(ChecklistFactAssembler.class);
    when(factAssembler.assembleForCustomer(TENANT_ID, CUSTOMER_ID, Map.of())).thenReturn(facts);
    when(factAssembler.assemble(TENANT_ID, PROJECT_ID, 77L, Map.of())).thenReturn(facts);
    return new ChecklistAssessmentService(jdbcTemplate, tenantScope, mock(AuditService.class),
        factAssembler, mock(ChecklistEngineClient.class), new JsonSupport(new ObjectMapper()),
        mock(MinioClient.class), new AppProperties());
  }

  /** 找不到“整改计划取数”SQL 时直接失败：断言必须有东西可断言，而不是空跑通过。 */
  private static SqlCall planQuery(FakeDb db) {
    return db.calls.stream()
        .filter(call -> call.sql().contains("FROM remediation_plan rp"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("报告装配必须查询 remediation_plan"));
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> rows(Map<String, Object> blocks, String root) {
    Object value = blocks.get(root);
    assertThat(value).as("根键 %s 必须是表格行", root).isInstanceOf(List.class);
    return (List<Map<String, Object>>) value;
  }

  // ── 假库 ────────────────────────────────────────────────────────────

  /**
   * 可编排的假库：按 SQL 片段回答，并记录每次查询的 SQL 与绑定参数（与
   * {@link ChecklistCustomerReportAggregationTest} 同款，另增 remediation_plan 取数路由）。
   */
  private static final class FakeDb implements Answer<Object> {

    private final Map<String, Object> assessmentRow;
    private Long primaryScanTaskId;
    private List<Map<String, Object>> scans = List.of();
    private List<Map<String, Object>> findings = List.of();
    private List<Map<String, Object>> t6Sources = List.of();
    private List<Map<String, Object>> boundScans = List.of();
    private List<Map<String, Object>> plans = List.of();
    private final List<SqlCall> calls = new ArrayList<>();

    FakeDb(Map<String, Object> assessmentRow) {
      this.assessmentRow = assessmentRow;
    }

    JdbcTemplate asTemplate() {
      return mock(JdbcTemplate.class, this);
    }

    @Override
    public Object answer(InvocationOnMock invocation) throws Throwable {
      Method method = invocation.getMethod();
      if (method.getDeclaringClass() == Object.class) {
        return switch (method.getName()) {
          case "toString" -> "fake-db";
          case "hashCode" -> System.identityHashCode(invocation.getMock());
          default -> invocation.getMock() == invocation.getArgument(0);
        };
      }
      Object[] args = invocation.getArguments();
      String sql = args.length > 0 ? String.valueOf(args[0]) : "";
      if ("queryForMap".equals(method.getName())) {
        calls.add(new SqlCall(sql, params(args, 1)));
        // t36 的项目级取数（客户级不会走到这里：t36 已由聚合发现集算出）
        return Map.of("total", 3, "risky", 2, "residual", 1, "effective", 1);
      }
      if ("queryForObject".equals(method.getName())) {
        calls.add(new SqlCall(sql, params(args, 2)));
        return defaultValue(method);
      }
      if ("queryForList".equals(method.getName())) {
        calls.add(new SqlCall(sql, params(args, 2)));
        return List.of();
      }
      if (!"query".equals(method.getName())) {
        return defaultValue(method);
      }
      calls.add(new SqlCall(sql, params(args, 2)));
      if (sql.contains("SELECT scan_task_id FROM checklist_assessment_scan")) {
        return primaryScanTaskId == null ? List.of() : List.of(primaryScanTaskId);
      }
      Object second = args.length > 1 ? args[1] : null;
      if (second instanceof RowCallbackHandler handler) {
        for (Map<String, Object> row : callbackRows(sql)) {
          processRow(handler, resultSet(row));
        }
        return null;
      }
      if (second instanceof RowMapper<?> mapper) {
        List<Object> mapped = new ArrayList<>();
        for (Map<String, Object> row : mapperRows(sql)) {
          mapped.add(mapRow(mapper, resultSet(row)));
        }
        return mapped;
      }
      return defaultValue(method);
    }

    private List<Map<String, Object>> mapperRows(String sql) {
      if (sql.contains("FROM checklist_assessment a")) {
        return assessmentRow == null ? List.of() : List.of(assessmentRow);
      }
      if (sql.contains("FROM remediation_plan rp")) {
        return plans;
      }
      if (sql.contains("FROM scan_task st") && sql.contains("JOIN project p")) {
        return scans;
      }
      if (sql.contains("AS vuln_id")) {
        return findings;
      }
      if (sql.contains("$.extra_data.source") && sql.contains("GROUP BY")) {
        return t6Sources;
      }
      return List.of();
    }

    private List<Map<String, Object>> callbackRows(String sql) {
      if (sql.contains("FROM checklist_assessment_scan s") && sql.contains("JOIN scan_task t")
          && sql.contains("ORDER BY s.is_primary")) {
        return boundScans;
      }
      return List.of();
    }

    /** 取 varargs 参数（Java 反射可能把整个数组作为最后一个实参传进来，两种形状都要认）。 */
    private static List<Object> params(Object[] args, int from) {
      List<Object> result = new ArrayList<>();
      for (int index = from; index < args.length; index++) {
        Object value = args[index];
        if (index == args.length - 1 && value instanceof Object[] nested) {
          result.addAll(List.of(nested));
        } else {
          result.add(value);
        }
      }
      return result;
    }

    private static Object defaultValue(Method method) {
      return switch (method.getReturnType().getName()) {
        case "java.util.List" -> List.of();
        case "java.util.Map" -> Map.of();
        case "int" -> 0;
        case "long" -> 0L;
        case "boolean" -> false;
        default -> null;
      };
    }
  }

  private record SqlCall(String sql, List<Object> args) {}

  // ── 行构造 ──────────────────────────────────────────────────────────

  /** risks 行期望值（13 列，与 checklist_template.map.yaml 的 risks 表绑定一致）。 */
  private static Map<String, Object> riskRow(String no, String stage, String desc, String level,
                                              String basis, String action, String note) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("no", no);
    row.put("stage", stage);
    row.put("desc", desc);
    row.put("p", "");
    row.put("s", "");
    row.put("level", level);
    row.put("exists", "■ 是");
    row.put("basis", basis);
    row.put("action", action);
    row.put("vp", "");
    row.put("vs", "");
    row.put("vlevel", "");
    row.put("note", note);
    return row;
  }

  private static Map<String, Object> customerAssessmentRow() {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", CUSTOMER_ASSESSMENT_ID);
    row.put("template_version_id", TEMPLATE_VERSION_ID);
    row.put("template_version_no", 1);
    row.put("name", "客户级供应链安全管理评估");
    row.put("assessor_org", "某客户");
    row.put("status", "DRAFT");
    row.put("scope", "CUSTOMER");
    row.put("customer_id", CUSTOMER_ID); // project_id 缺席 = NULL
    return row;
  }

  private static Map<String, Object> projectAssessmentRow() {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", PROJECT_ASSESSMENT_ID);
    row.put("project_id", PROJECT_ID);
    row.put("template_version_id", TEMPLATE_VERSION_ID);
    row.put("template_version_no", 1);
    row.put("name", "单软件评估");
    row.put("assessor_org", "某供方");
    row.put("status", "DRAFT");
    row.put("scope", "PROJECT");
    return row;
  }

  /**
   * remediation_plan 一行（列名与 V32 / 服务层 mapper 一致）。
   *
   * <p>{@code severity} 是 LEFT JOIN finding 的结果（假库预拼：真库语义由集成环境验证）。
   */
  private static Map<String, Object> planRow(long id, long projectId, Long findingId,
                                             String severity, String title, String strategy,
                                             String owner, String dueDate, String status,
                                             String measures) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", id);
    row.put("project_id", projectId);
    row.put("finding_id", findingId);
    row.put("asset_id", null);
    row.put("title", title);
    row.put("strategy", strategy);
    row.put("owner", owner);
    row.put("due_date", dueDate);
    row.put("status", status);
    row.put("measures", measures);
    row.put("finding_severity", severity);
    return row;
  }

  /** 按列名取值的 ResultSet 替身（列缺席 = NULL；wasNull 按真实 JDBC 契约模拟）。 */
  private static ResultSet resultSet(Map<String, Object> values) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    AtomicReference<Boolean> lastWasNull = new AtomicReference<>(false);
    when(rs.getLong(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      lastWasNull.set(value == null);
      return value instanceof Number number ? number.longValue() : 0L;
    });
    when(rs.wasNull()).thenAnswer(invocation -> lastWasNull.get());
    when(rs.getInt(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      lastWasNull.set(value == null);
      return value instanceof Number number ? number.intValue() : 0;
    });
    when(rs.getString(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      return value == null ? null : String.valueOf(value);
    });
    when(rs.getObject(anyString()))
        .thenAnswer(invocation -> values.get(invocation.<String>getArgument(0)));
    when(rs.getTimestamp(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      return value instanceof Timestamp timestamp ? timestamp : null;
    });
    when(rs.getDate(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      if (value instanceof Date date) {
        return date;
      }
      if (value instanceof String text && !text.isBlank()) {
        return Date.valueOf(text);
      }
      return null;
    });
    return rs;
  }

  private static Object mapRow(RowMapper<?> mapper, ResultSet row) throws SQLException {
    return mapper.mapRow(row, 0);
  }

  private static void processRow(RowCallbackHandler handler, ResultSet row) throws SQLException {
    handler.processRow(row);
  }
}
