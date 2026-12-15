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
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.RowMapper;

/**
 * 客户级（{@code scope=CUSTOMER, project_id=NULL}）检查表**报告章节**的聚合口径回归。
 *
 * <p>复现的真实故障（2026-12-15 P0-1b）：客户级作业 id=10 的 {@code /autofill} 修好后，
 * {@code /report} 仍然 400——渲染前校验缺 5 个根键：{@code t6 / vulns / risk_distribution /
 * top_risks / evidence}。原因是这些章节只在“有项目可查”时才装配，而客户级作业没有 project_id，
 * 事实源整条链落空。
 *
 * <p>语义：客户级评估是**组织级**评估，覆盖该客户全部软件。因此报告取数改为
 * “客户下每个软件各自最近一次**已完成**扫描”的聚合（不是全部扫描，也不跨租户）。
 *
 * <p>这里的库是**可编排的假库**：按 SQL 片段回答查询、并记录每次查询的 SQL 与参数——
 * 于是“哪个口径的 SQL 被发了、绑了哪些参数、聚合了几个扫描”都能被断言；
 * 不依赖 Spring 上下文与真实 MySQL。
 */
class ChecklistCustomerReportAggregationTest {

  private static final long TENANT_ID = 1L;
  private static final long CUSTOMER_ID = 3L;
  private static final long CUSTOMER_ASSESSMENT_ID = 10L;
  private static final long PROJECT_ASSESSMENT_ID = 7L;
  private static final long PROJECT_ID = 7L;
  private static final long TEMPLATE_VERSION_ID = 5L;

  private static final String SEVERITY_MARKS_CRITICAL = "■ 严重 □ 高 □ 中 □ 低";
  private static final String SEVERITY_MARKS_HIGH = "□ 严重 ■ 高 □ 中 □ 低";
  private static final String SEVERITY_MARKS_MEDIUM = "□ 严重 □ 高 ■ 中 □ 低";
  private static final String SEVERITY_MARKS_LOW = "□ 严重 □ 高 □ 中 ■ 低";

  private final ChecklistFacts customerFacts = ChecklistFactsFixtures.withFindings(1, 1, 1, 0);

  // ── 1) 两个软件、各有已完成扫描 → 四张发现表 + 计数按聚合结果 ──────────

  @Test
  void 客户级_两个软件都有已完成扫描_发现类章节按聚合结果生成() {
    FakeDb db = new FakeDb(customerAssessmentRow());
    db.scans = List.of(
        scanRow(11L, 101L, "COMPLETED", "2026-12-01 10:00:00"),
        scanRow(12L, 102L, "COMPLETED", "2026-12-02 10:00:00"));
    db.findings = List.of(
        findingRow("#11", "Log4j 远程代码执行（CVE-2021-44228）", "log4j-core", "2.14.1",
            "critical", "trivy", "OPEN", ""),
        findingRow("#12", "Fastjson 反序列化", "fastjson", "1.2.47",
            "high", "trivy", "OPEN", "1.2.83"),
        findingRow("#13", "Log4j 低危信息泄露", "log4j-core", "2.14.1",
            "medium", "semgrep", "CLOSED", ""));

    Map<String, Object> blocks = payload(db, CUSTOMER_ASSESSMENT_ID).blocks();

    // 五个曾经缺失的根键全部就位
    assertThat(blocks).containsKeys("t6", "vulns", "risk_distribution", "top_risks", "evidence");

    // vulns：行形状与项目级完全一致（i/id/component/version/severity/publicity/fix/advice）
    List<Map<String, Object>> vulns = rows(blocks, "vulns");
    assertThat(vulns).as("聚合到 2 个扫描的 3 条发现，不做跨项目去重（不同软件的同一 CVE 是不同事实）")
        .hasSize(3);
    assertThat(vulns.get(0)).isEqualTo(Map.of(
        "i", "1", "id", "#11", "component", "log4j-core", "version", "2.14.1",
        "severity", SEVERITY_MARKS_CRITICAL, "publicity", "□ 已公开 □ 未公开",
        "fix", "■ 未修复", "advice", "升级到安全版本"));
    assertThat(vulns.get(1)).containsEntry("id", "#12").containsEntry("severity", SEVERITY_MARKS_HIGH)
        .containsEntry("fix", "■ 有修复版本（1.2.83）");
    assertThat(vulns.get(2)).containsEntry("id", "#13").containsEntry("severity", SEVERITY_MARKS_MEDIUM);

    // risk_distribution：计数等于聚合行数（1/1/1），ratio 仍是项目级同一算式
    assertThat(rows(blocks, "risk_distribution")).containsExactly(
        Map.of("stage", "严重（按检出严重度）", "item_count", "1", "risky", "1", "ratio", "33%"),
        Map.of("stage", "高（按检出严重度）", "item_count", "1", "risky", "1", "ratio", "33%"),
        Map.of("stage", "中（按检出严重度）", "item_count", "1", "risky", "1", "ratio", "33%"));

    // top_risks：只取严重/高，同项目级
    assertThat(rows(blocks, "top_risks")).containsExactly(
        Map.of("no", "R-01", "desc", "Log4j 远程代码执行（CVE-2021-44228）",
            "level", "■ 严重", "module", "—", "clause", "—"),
        Map.of("no", "R-02", "desc", "Fastjson 反序列化", "level", "■ 高",
            "module", "—", "clause", "—"));

    // evidence：一次聚合扫描一条（行形状与项目级的“绑定扫描”证据一致）
    assertThat(rows(blocks, "evidence")).containsExactly(
        Map.of("i", "1", "name", "扫描任务 #101（COMPLETED）", "type", "■ 扫描结果",
            "clause", "A/B/C 全条款（技术事实基准）", "owner", "本平台", "date", "2026-12-01"),
        Map.of("i", "2", "name", "扫描任务 #102（COMPLETED）", "type", "■ 扫描结果",
            "clause", "A/B/C 全条款（技术事实基准）", "owner", "本平台", "date", "2026-12-02"));

    // t6/t36 与漏洞清单同源：不能出现“清单 3 条、风险概要 0 条”
    assertThat(blocks.get("t6")).isEqualTo(Map.of(
        "toolchain", "已产出发现的检测组件：trivy 2 条、semgrep 1 条",
        "detection", "3 条发现（严重 1 / 高 1 / 中 1 / 低 0）"));
    assertThat(blocks.get("t36")).isEqualTo(Map.of(
        "total", "发现总数 3",
        "risky", "未标误报/未关闭 2",
        "residual", "未复测通过 2",
        "effective", "已复测/已关闭 1"));

    // 取数绑定的是“两个软件各自的扫描”，不是一个项目、也不是全部历史扫描
    assertThat(findingsQuery(db).args()).containsExactly(101L, 102L);
  }

  // ── 2) 客户下没有任何软件/扫描 → 五个根键仍齐全（暂无数据占位） ─────────

  @Test
  void 客户级_没有软件_五个根键仍齐全且为暂无数据占位() {
    FakeDb db = new FakeDb(customerAssessmentRow());
    db.scans = List.of();
    db.findings = List.of();

    // 这里故意用**真实**的 ChecklistFactAssembler：客户下没有软件过去会抛
    // IllegalArgumentException（“请先登记软件”），报告在事实聚合这一步就 400 了——
    // 用替身会把这条真实故障路径测掉。
    EnginePayload payload = payloadWithRealFacts(db, CUSTOMER_ASSESSMENT_ID);
    Map<String, Object> blocks = payload.blocks();

    assertThat(payload.facts().findingTotal()).as("空客户的事实必须全 0，而不是抛错").isZero();
    assertThat(blocks).containsKeys("t6", "vulns", "risk_distribution", "top_risks", "evidence");
    assertThat(blocks.get("t6")).isEqualTo(Map.of("toolchain", "暂无数据", "detection", "暂无数据"));
    assertThat(rows(blocks, "vulns")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("component", "暂无数据"));
    assertThat(rows(blocks, "risk_distribution")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("stage", "暂无数据"));
    assertThat(rows(blocks, "top_risks")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("desc", "暂无数据"));
    assertThat(rows(blocks, "evidence")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("name", "暂无数据"));
    // improve 也是渲染校验的必需根键，事实全 0 时它同样会缺
    assertThat(blocks.get("improve")).isEqualTo(List.of("暂无数据"));
    // 空集合不能变成非法的 IN () 查询
    assertThat(db.calls).noneMatch(call -> call.sql().contains("scan_task_id IN ("));
  }

  // ── 3) 某软件的扫描没完成 → 该项目被排除；同项目更新的失败扫描不顶掉已完成 ──

  @Test
  void 客户级_扫描未完成的项目被排除_更晚的失败扫描不顶掉已完成扫描() {
    FakeDb db = new FakeDb(customerAssessmentRow());
    db.scans = List.of(
        scanRow(11L, 101L, "COMPLETED", "2026-12-01 10:00:00"),
        scanRow(11L, 103L, "FAILED", "2026-12-05 10:00:00"),
        scanRow(12L, 102L, "RUNNING", "2026-12-02 10:00:00"));
    db.findings = List.of(findingRow("#21", "仅来自已完成扫描", "openssl", "1.1.1",
        "high", "trivy", "OPEN", ""));

    Map<String, Object> blocks = payload(db, CUSTOMER_ASSESSMENT_ID).blocks();

    assertThat(findingsQuery(db).args())
        .as("项目 12 没有已完成扫描（RUNNING）；项目 11 更晚的 FAILED 不顶掉 101")
        .containsExactly(101L);
    assertThat(rows(blocks, "evidence")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("name", "扫描任务 #101（COMPLETED）"));
    assertThat(rows(blocks, "vulns")).hasSize(1);
  }

  // ── 4) 租户隔离：聚合查询三重限定租户，别的租户的项目贡献 0 ───────────

  @Test
  void 客户级_聚合查询按当前租户限定_跨租户客户不贡献数据() {
    FakeDb db = new FakeDb(customerAssessmentRow());
    // 真库里，别的租户的项目被 WHERE 过滤掉 → 查询返回空；这里直接给空结果验证降级行为
    db.scans = List.of();
    db.findings = List.of();

    Map<String, Object> blocks = payload(db, CUSTOMER_ASSESSMENT_ID).blocks();

    SqlCall aggregate = db.calls.stream()
        .filter(call -> call.sql().contains("JOIN project p"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("客户级报告必须解析聚合来源"));
    assertThat(aggregate.sql())
        .as("customer / project / scan_task 三层归属都必须限定租户")
        .contains("c.tenant_id = ?")
        .contains("p.tenant_id = ?")
        .contains("st.tenant_id = ?");
    assertThat(aggregate.args())
        .as("参数顺序：customerId 在前，租户 ID 依次绑定三次")
        .containsExactly(CUSTOMER_ID, TENANT_ID, TENANT_ID, TENANT_ID);

    // 跨租户客户（聚合结果为空）→ 不编数据，而是“暂无数据”占位
    assertThat(rows(blocks, "vulns")).singleElement()
        .satisfies(row -> assertThat(row).containsEntry("component", "暂无数据"));
    assertThat(db.calls).noneMatch(call -> call.sql().contains("scan_task_id IN ("));
  }

  // ── 5) 项目级回归：章节内容与聚合前逐字段一致 ────────────────────────

  @Test
  void 项目级_章节数据与聚合前一致_且不发客户聚合查询() {
    FakeDb db = new FakeDb(projectAssessmentRow());
    db.primaryScanTaskId = 77L;
    db.boundScans = List.of(boundScanRow(77L, "COMPLETED", "2026-12-03 09:30:00"));
    db.t6Sources = List.of(t6SourceRow("trivy", 2));
    db.findings = List.of(
        findingRow("#21", "OpenSSL 堆溢出", "openssl", "1.1.1k", "critical", "trivy", "OPEN", ""),
        findingRow("#22", "调试信息泄露", "zlib", "1.2.11", "low", "trivy", "OPEN", ""));

    Map<String, Object> blocks = payload(db, PROJECT_ASSESSMENT_ID).blocks();

    // 项目取数仍是“该项目的发现（限定主扫描）”
    assertThat(findingsQuery(db).sql())
        .contains("f.project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)")
        .contains("(? IS NULL OR f.scan_task_id = ?)");
    assertThat(findingsQuery(db).args()).containsExactly(PROJECT_ID, 77L, 77L);

    assertThat(rows(blocks, "vulns")).containsExactly(
        Map.of("i", "1", "id", "#21", "component", "openssl", "version", "1.1.1k",
            "severity", SEVERITY_MARKS_CRITICAL, "publicity", "□ 已公开 □ 未公开",
            "fix", "■ 未修复", "advice", "升级到安全版本"),
        Map.of("i", "2", "id", "#22", "component", "zlib", "version", "1.2.11",
            "severity", SEVERITY_MARKS_LOW, "publicity", "□ 已公开 □ 未公开",
            "fix", "■ 未修复", "advice", "升级到安全版本"));
    assertThat(rows(blocks, "risk_distribution")).containsExactly(
        Map.of("stage", "严重（按检出严重度）", "item_count", "1", "risky", "1", "ratio", "50%"),
        Map.of("stage", "低（按检出严重度）", "item_count", "1", "risky", "1", "ratio", "50%"));
    assertThat(rows(blocks, "top_risks")).containsExactly(
        Map.of("no", "R-01", "desc", "OpenSSL 堆溢出", "level", "■ 严重",
            "module", "—", "clause", "—"));
    assertThat(rows(blocks, "evidence")).containsExactly(
        Map.of("i", "1", "name", "扫描任务 #77（COMPLETED）", "type", "■ 扫描结果",
            "clause", "A/B/C 全条款（技术事实基准）", "owner", "本平台", "date", "2026-12-03"));

    // t6：项目级仍来自「发现来源 GROUP BY」+ 事实快照（与原实现同口径）
    assertThat(blocks.get("t6")).isEqualTo(Map.of(
        "toolchain", "已产出发现的检测组件：trivy 2 条",
        "detection", "3 条发现（严重 1 / 高 1 / 中 1 / 低 0）"));

    // 项目级路径不得触碰客户聚合
    assertThat(db.calls).noneMatch(call -> call.sql().contains("JOIN project p"));
    assertThat(db.calls).noneMatch(call -> call.sql().contains("scan_task_id IN ("));
    // 也确实没有落进“暂无数据”兜底
    assertThat(String.valueOf(blocks.get("vulns"))).doesNotContain("暂无数据");
    assertThat(String.valueOf(blocks.get("evidence"))).doesNotContain("暂无数据");
  }

  // ── 装配 ────────────────────────────────────────────────────────────

  private EnginePayload payload(FakeDb db, long assessmentId) {
    return service(db, false).assembleEnginePayload(assessmentId, Map.of(), Map.of());
  }

  private EnginePayload payloadWithRealFacts(FakeDb db, long assessmentId) {
    return service(db, true).assembleEnginePayload(assessmentId, Map.of(), Map.of());
  }

  private ChecklistAssessmentService service(FakeDb db, boolean realFacts) {
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    JdbcTemplate jdbcTemplate = db.asTemplate();
    ChecklistFactAssembler factAssembler = realFacts
        ? new ChecklistFactAssembler(jdbcTemplate, mock(LicensePolicyService.class), tenantScope)
        : stubbedFacts();
    return new ChecklistAssessmentService(jdbcTemplate, tenantScope, mock(AuditService.class),
        factAssembler, mock(ChecklistEngineClient.class), new JsonSupport(new ObjectMapper()),
        mock(MinioClient.class), new AppProperties());
  }

  /** 报告章节用例只关心“事实快照给到的数”，事实聚合本身另有单测。 */
  private ChecklistFactAssembler stubbedFacts() {
    ChecklistFactAssembler factAssembler = mock(ChecklistFactAssembler.class);
    when(factAssembler.assembleForCustomer(TENANT_ID, CUSTOMER_ID, Map.of()))
        .thenReturn(customerFacts);
    when(factAssembler.assemble(TENANT_ID, PROJECT_ID, 77L, Map.of())).thenReturn(customerFacts);
    return factAssembler;
  }

  /** 找不到“发现取数”SQL 时直接失败：断言必须有东西可断言，而不是空跑通过。 */
  private static SqlCall findingsQuery(FakeDb db) {
    return db.calls.stream()
        .filter(call -> call.sql().contains("AS vuln_id"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("没有发出报告发现查询"));
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> rows(Map<String, Object> blocks, String root) {
    Object value = blocks.get(root);
    assertThat(value).as("根键 %s 必须是表格行", root).isInstanceOf(List.class);
    return (List<Map<String, Object>>) value;
  }

  // ── 假库 ────────────────────────────────────────────────────────────

  /**
   * 可编排的假库：按 SQL 片段回答，并记录每次查询的 SQL 与绑定参数。
   *
   * <p>为什么不用真 MySQL：这些用例要断言的是**服务发出的查询与参数**（取数范围、租户绑定、
   * 聚合了几个扫描）与**章节装配结果**，真库反而会把断言埋进数据准备里；
   * SQL 自身的语义（JOIN / IN / 排序）由同一条 SQL 在集成环境里验证。
   */
  private static final class FakeDb implements Answer<Object> {

    private final Map<String, Object> assessmentRow;
    private Long primaryScanTaskId;
    private List<Map<String, Object>> scans = List.of();
    private List<Map<String, Object>> findings = List.of();
    private List<Map<String, Object>> t6Sources = List.of();
    private List<Map<String, Object>> boundScans = List.of();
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
        // 客户归属校验（真实 ChecklistFactAssembler 会先用它确认客户存在）
        return sql.contains("FROM customer") ? 1 : defaultValue(method);
      }
      if ("queryForList".equals(method.getName())) {
        calls.add(new SqlCall(sql, params(args, 2)));
        // 客户下还没有软件：空列表（真库对空客户返回的正是空集）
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

  private static Map<String, Object> scanRow(long projectId, long scanTaskId, String status,
                                             String updatedAt) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("project_id", projectId);
    row.put("scan_task_id", scanTaskId);
    row.put("status", status);
    row.put("updated_at", Timestamp.valueOf(updatedAt));
    return row;
  }

  private static Map<String, Object> boundScanRow(long scanTaskId, String status, String updatedAt) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("scan_task_id", scanTaskId);
    row.put("status", status);
    row.put("updated_at", Timestamp.valueOf(updatedAt));
    return row;
  }

  private static Map<String, Object> t6SourceRow(String source, int count) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("source", source);
    row.put("n", count);
    return row;
  }

  private static Map<String, Object> findingRow(String vulnId, String title, String component,
                                                String version, String severity, String source,
                                                String status, String fixedVersion) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("vuln_id", vulnId);
    row.put("title", title);
    row.put("component_name", component);
    row.put("component_version", version);
    row.put("severity", severity);
    row.put("source", source);
    row.put("status", status);
    row.put("fixed_version", fixedVersion);
    row.put("recommendation", "升级到安全版本");
    return row;
  }

  /** 按列名取值的 ResultSet 替身（列缺席 = NULL）。 */
  private static ResultSet resultSet(Map<String, Object> values) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      return value instanceof Number number ? number.longValue() : 0L;
    });
    when(rs.getInt(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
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
    return rs;
  }

  private static Object mapRow(RowMapper<?> mapper, ResultSet row) throws SQLException {
    return mapper.mapRow(row, 0);
  }

  private static void processRow(RowCallbackHandler handler, ResultSet row) throws SQLException {
    handler.processRow(row);
  }
}
