package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.graph.GraphService;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.report.ReportService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Copilot 工具层的契约测试。
 *
 * <p>锁三条硬约束：
 * <ol>
 *   <li><b>只读</b>：只通过服务方法取数（本类不持有任何写入口）；</li>
 *   <li><b>有界</b>：条数按上限封顶（要 100 条也只给 MAX_ROWS）；参数缺失/非法一律拒绝；</li>
 *   <li><b>失败可读</b>：服务层抛异常（含越权导致的 404）时返回 ok=false + 原因，不抛栈给模型。</li>
 * </ol>
 */
class CopilotToolsTest {

  private FindingService findingService;
  private ScanService scanService;
  private ChecklistAssessmentService assessmentService;
  private ProjectService projectService;
  private LicensePolicyService licensePolicyService;
  private ReportService reportService;
  private AssetService assetService;
  private RemediationDraftService remediationDraftService;
  private GraphService graphService;
  private CopilotTools tools;

  @BeforeEach
  void setUp() {
    findingService = mock(FindingService.class);
    scanService = mock(ScanService.class);
    assessmentService = mock(ChecklistAssessmentService.class);
    projectService = mock(ProjectService.class);
    licensePolicyService = mock(LicensePolicyService.class);
    reportService = mock(ReportService.class);
    assetService = mock(AssetService.class);
    remediationDraftService = mock(RemediationDraftService.class);
    graphService = mock(GraphService.class);
    // 用真实序列化：长度上限是按真实结果长度算的
    tools = new CopilotTools(findingService, scanService, assessmentService,
        projectService, licensePolicyService, reportService,
        assetService, remediationDraftService, graphService,
        new JsonSupport(new ObjectMapper()));
  }

  private static FindingDto finding(String severity, String status, String source) {
    return new FindingDto(1L, 1L, 1L, null, "标题", severity, "lodash", "4.17.20", status,
        null, null, null, null, null, Map.of("extra_data", Map.of("source", source)),
        List.of(), List.of(), null, null);
  }

  private static ScanTaskDto scan(long id, long projectId, String status) {
    return new ScanTaskDto(id, "b" + id, projectId, "项目" + projectId, "s" + id, "k", "p",
        "src", List.of("json"), status, 100, Map.of(), "r", List.of(), "", Instant.now(), Instant.now());
  }

  @Test
  void findingsStatsAggregatesBySeverityStatusAndEngine() {
    when(findingService.listFindings(3L, null, null)).thenReturn(List.of(
        finding("HIGH", "CONFIRMED", "trivy"),
        finding("HIGH", "CONFIRMED", "osv-scanner+trivy"),
        finding("LOW", "NEW", "trivy")));

    Map<String, Object> result = tools.execute("findings.stats", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(3, data.get("total"));
    assertEquals(Map.of("HIGH", 2, "LOW", 1), data.get("bySeverity"));
    assertEquals(Map.of("CONFIRMED", 2, "NEW", 1), data.get("byStatus"));
    assertEquals(Map.of("trivy", 3, "osv-scanner", 1), data.get("byEngine"),
        "多引擎命中形如 a+b，要按 + 拆分统计");
  }

  @Test
  void findingsStatsRequiresProjectId() {
    Map<String, Object> result = tools.execute("findings.stats", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projectId"));
  }

  @Test
  void projectsSearchReturnsNameAndCodeMatches() {
    when(projectService.searchProjects("ft-01", null)).thenReturn(List.of(
        new ProjectDto(7L, "ft-01-React前端供应链", "ft-01", "某供应商", "张三", "ACTIVE",
            null, Instant.now(), Instant.now(), 1L, "客户A"),
        new ProjectDto(9L, "ft-02-Java后端供应链", "ft-02", "某供应商", "李四", "ACTIVE",
            null, Instant.now(), Instant.now(), 1L, "客户A")));

    Map<String, Object> result = tools.execute("projects.search", Map.of("keyword", "ft-01"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(2, data.get("returned"));
    List<?> rows = (List<?>) data.get("projects");
    Map<?, ?> first = (Map<?, ?>) rows.get(0);
    assertEquals(7L, first.get("id"));
    assertEquals("ft-01-React前端供应链", first.get("name"));
    assertEquals("ft-01", first.get("code"));
  }

  @Test
  void projectsSearchRequiresKeyword() {
    Map<String, Object> result = tools.execute("projects.search", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("keyword"));
  }

  @Test
  void projectsSearchServiceFailureIsReadable() {
    // 服务层异常（含越权导致的 404）转为 ok=false + 原因，不抛栈给模型
    when(projectService.searchProjects("ft-01", null))
        .thenThrow(new RuntimeException("tenant missing"));
    Map<String, Object> result = tools.execute("projects.search", Map.of("keyword", "ft-01"));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("tenant missing"));
  }

  @Test
  void unknownToolIsRejectedWithAvailableList() {
    Map<String, Object> result = tools.execute("findings.delete", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    String error = String.valueOf(result.get("error"));
    assertTrue(error.contains("未知工具"));
    assertTrue(error.contains("findings.stats"), "要告诉模型有哪些可用工具");
  }

  @Test
  void scansRecentFiltersByProjectSortsDescAndCapsLimit() {
    List<ScanTaskDto> all = new ArrayList<>();
    for (long id = 1; id <= 30; id++) {
      all.add(scan(id, id <= 25 ? 7L : 8L, "COMPLETED"));
    }
    when(scanService.listTasks()).thenReturn(all);

    Map<String, Object> result = tools.execute("scans.recent", Map.of("projectId", 7, "limit", 100));

    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(CopilotTools.MAX_ROWS, data.get("limit"), "limit 要按上限封顶");
    List<?> scans = (List<?>) data.get("scans");
    assertEquals(CopilotTools.MAX_ROWS, scans.size());
    Map<?, ?> first = (Map<?, ?>) scans.get(0);
    assertEquals(25L, first.get("scanTaskId"), "取该项目的最近几条（按 id 倒序）");
  }

  @Test
  void checklistSummaryReturnsSnapshot() {
    when(assessmentService.summarySnapshot(9L))
        .thenReturn(Map.of("overall", Map.of("earned", 80, "full", 105), "coverage", 0.95));
    Map<String, Object> result = tools.execute("checklist.summary", Map.of("assessmentId", 9));
    assertEquals(Boolean.TRUE, result.get("ok"));
    assertTrue(String.valueOf(result.get("data")).contains("coverage"));
  }

  @Test
  void serviceFailureBecomesReadableError() {
    when(assessmentService.summarySnapshot(404L))
        .thenThrow(new NotFoundException("作业不存在"));
    Map<String, Object> result = tools.execute("checklist.summary", Map.of("assessmentId", 404));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("作业不存在", result.get("error"), "越权/不存在要说人话，不能把栈丢给模型");
    assertFalse(String.valueOf(result.get("error")).contains("Exception"));
  }

  @Test
  void toolNamesMatchDefinitions() {
    assertEquals(List.of("findings.stats", "checklist.summary", "scans.recent", "projects.search",
            "license.policy", "reports.list", "findings.top", "scan.diagnose",
            "supplier.risk", "assets.list", "graph.deps", "review.status"),
        CopilotTools.names());
  }

  @Test
  void projectsSearchBlankKeywordFailsWithHint() {
    // 空白关键词没有检索语义，直接拒绝并提示（与其他工具的必填参数口径一致）
    Map<String, Object> result = tools.execute("projects.search", Map.of("keyword", "   "));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("keyword"));
  }

  // ── scan.diagnose（扫描诊断助手，2026-12-13）──────────────────────────

  /** 带失败原因的任务构造器。 */
  private static ScanTaskDto failedScan(long id, String status, String errorMessage,
      List<String> reportKeys) {
    return new ScanTaskDto(id, "b" + id, 1L, "项目1", "s" + id, "k", "p",
        "src", List.of("json"), status, 100, Map.of(), "r", reportKeys,
        errorMessage, Instant.now(), Instant.now());
  }

  @Test
  void scanDiagnoseRequiresScanTaskId() {
    Map<String, Object> result = tools.execute("scan.diagnose", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    // 报错要指向下一步：先取任务 id
    assertTrue(String.valueOf(result.get("error")).contains("scans.recent"));
  }

  @Test
  void scanDiagnoseTimeoutHintsSplitInput() {
    when(scanService.getTask(7L)).thenReturn(failedScan(7L, "FAILED",
        "扫描任务长时间无进展（超过 30 分钟），已自动标记失败；如为引擎中断，请重新发起扫描。",
        List.of()));
    Map<String, Object> result = tools.execute("scan.diagnose", Map.of("scanTaskId", 7));
    assertEquals(Boolean.TRUE, result.get("ok"));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) result.get("data");
    assertEquals("FAILED", data.get("status"));
    // 超时模式 → 建议拆分制品
    assertTrue(String.valueOf(data.get("hint")).contains("拆分"));
  }

  @Test
  void scanDiagnosePathWhitelistHintsSettings() {
    when(scanService.getTask(8L)).thenReturn(failedScan(8L, "FAILED",
        "Scanner API 拒绝请求（400 BAD_REQUEST）: jelly_path 不在允许的工具目录内: /opt/jelly/bin/jelly",
        List.of()));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "scan.diagnose", Map.of("scanTaskId", 8)).get("data");
    // 路径白名单 → 指向系统设置核对引擎路径
    assertTrue(String.valueOf(data.get("hint")).contains("系统设置"));
  }

  @Test
  void scanDiagnoseMissingObjectHintsReupload() {
    when(scanService.getTask(9L)).thenReturn(failedScan(9L, "FAILED",
        "S3 operation failed; code: NoSuchKey, message: Object does not exist, "
            + "resource: /opensca-artifacts/uploads/x/probe.zip",
        List.of()));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "scan.diagnose", Map.of("scanTaskId", 9)).get("data");
    assertTrue(String.valueOf(data.get("hint")).contains("重新上传"));
  }

  @Test
  void scanDiagnoseCompletedWithoutReportsSetsReportsReadyFalse() {
    when(scanService.getTask(10L)).thenReturn(failedScan(10L, "COMPLETED", "", List.of()));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "scan.diagnose", Map.of("scanTaskId", 10)).get("data");
    assertEquals(Boolean.FALSE, data.get("reportsReady"));
    assertTrue(String.valueOf(data.get("hint")).contains("未生成报告"));
  }

  @Test
  void scanDiagnoseNotFoundDoesNotLeakExistence() {
    when(scanService.getTask(99L)).thenThrow(new RuntimeException("forbidden"));
    Map<String, Object> result = tools.execute("scan.diagnose", Map.of("scanTaskId", 99));
    assertEquals(Boolean.FALSE, result.get("ok"));
    // 越权与不存在同一句话，不泄露「存在但不是你的」
    assertTrue(String.valueOf(result.get("error")).contains("未找到可访问"));
  }

  // ── supplier.risk / assets.list / review.status（2026-12-13）────────────

  private static ProjectDto project(long id, String name, String supplier) {
    return new ProjectDto(id, name, "c" + id, supplier, "张三", "ACTIVE",
        null, Instant.now(), Instant.now(), 1L, "客户A");
  }

  private static AssetDto asset(long id, String name, String version, int vulns, int critical) {
    return new AssetDto(id, 1L, name, version, "npm", "pkg:npm/" + name + "@" + version,
        "MIT", vulns, critical, 80, Instant.now(), Instant.now());
  }

  @Test
  void supplierRiskWithoutArgReturnsRanking() {
    when(projectService.listProjects(null)).thenReturn(List.of(
        project(1L, "p1", "供应商甲"),
        project(2L, "p2", "供应商甲"),
        project(3L, "p3", "供应商乙"),
        project(4L, "p4", "")));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "supplier.risk", Map.of()).get("data");

    // 3 个分组：甲 / 乙 / 未登记供应商
    assertEquals(3, data.get("total"));
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> ranking = (List<Map<String, Object>>) data.get("suppliers");
    // 项目数倒序：供应商甲（2）排第一
    assertEquals("供应商甲", ranking.get(0).get("supplier"));
    assertEquals(2, ranking.get(0).get("projectCount"));
  }

  @Test
  void supplierRiskWithArgReturnsProjectSeverity() {
    when(projectService.listProjects(null)).thenReturn(List.of(
        project(1L, "p1", "供应商甲")));
    when(findingService.listFindings(1L, null, null)).thenReturn(List.of(
        finding("critical", "OPEN", "trivy"),
        finding("high", "OPEN", "trivy")));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "supplier.risk", Map.of("supplier", "甲")).get("data");

    assertEquals(1, data.get("matchedProjects"));
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> projects = (List<Map<String, Object>>) data.get("projects");
    assertEquals(2, projects.get(0).get("findingCount"));
  }

  @Test
  void supplierRiskNoMatchGivesHint() {
    when(projectService.listProjects(null)).thenReturn(List.of(project(1L, "p1", "供应商甲")));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "supplier.risk", Map.of("supplier", "不存在的供应商")).get("data");
    assertEquals(0, data.get("matchedProjects"));
    assertTrue(String.valueOf(data.get("hint")).contains("未找到"));
  }

  @Test
  void assetsListSortsByVulnsDesc() {
    when(assetService.listAssets(null)).thenReturn(List.of(
        asset(1L, "lodash", "4.17.20", 3, 1),
        asset(2L, "minimist", "1.2.5", 10, 4)));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "assets.list", Map.of()).get("data");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> assets = (List<Map<String, Object>>) data.get("assets");
    // 漏洞数倒序：minimist(10) 在前
    assertEquals("minimist", assets.get(0).get("name"));
    assertEquals(10, assets.get(0).get("vulns"));
  }

  @Test
  void assetsListKeywordFiltersByNameOrEcosystem() {
    when(assetService.listAssets(null)).thenReturn(List.of(
        asset(1L, "lodash", "4.17.20", 3, 1),
        asset(2L, "spring-core", "5.3.0", 1, 0)));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "assets.list", Map.of("keyword", "lodash")).get("data");

    assertEquals(2, data.get("total"));
    assertEquals(1, data.get("matched"));
  }

  @Test
  void assetsListEmptyGivesHint() {
    when(assetService.listAssets(null)).thenReturn(List.of());
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "assets.list", Map.of()).get("data");
    assertTrue(String.valueOf(data.get("hint")).contains("扫描"));
  }

  @Test
  void reviewStatusCountsPendingReview() {
    when(findingService.listFindings(5L, null, null)).thenReturn(List.of(
        finding("high", "OPEN", "trivy"),
        finding("medium", "OPEN", "trivy"),
        finding("low", "FIXED", "trivy")));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "review.status", Map.of("projectId", 5)).get("data");

    assertEquals(3, data.get("total"));
    assertEquals(2, data.get("pendingReview"));
    assertTrue(String.valueOf(data.get("hint")).contains("未复核"));
  }

  @Test
  void reviewStatusDegradesWhenDraftsDisabled() {
    when(findingService.listFindings(5L, null, null)).thenReturn(List.of());
    // limit 默认是 DEFAULT_ROWS：用 isNull + anyInt 匹配，避免参数不匹配导致
    // Mockito 返回空列表（那会掩盖「未启用应降级」这条路径）
    when(remediationDraftService.listDrafts(isNull(), anyInt()))
        .thenThrow(new IllegalStateException("草稿功能未启用"));

    Map<String, Object> result = tools.execute("review.status", Map.of("projectId", 5));
    // 草稿不可用不影响整轮回答
    assertEquals(Boolean.TRUE, result.get("ok"));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) result.get("data");
    assertEquals(Boolean.FALSE, data.get("draftAvailable"));
  }

  // ── graph.deps（依赖链路助手，2026-12-13）────────────────────────────

  @Test
  void graphDepsRequiresProjectId() {
    Map<String, Object> result = tools.execute("graph.deps", Map.of("component", "lodash"));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projects.search"));
  }

  @Test
  void graphDepsPassesThroughServiceResult() {
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("projectId", 3L);
    payload.put("matched", List.of(Map.of("ref", "pkg:npm/lodash@4.17.20", "name", "lodash")));
    payload.put("dependents", List.of(Map.of("ref", "pkg:npm/app@1.0.0", "name", "app", "depth", 1)));
    payload.put("dependencies", List.of());
    when(graphService.componentDependencies(3L, "lodash", 1)).thenReturn(payload);

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "graph.deps", Map.of("projectId", 3, "component", "lodash")).get("data");

    assertEquals(3L, data.get("projectId"));
    assertEquals(1, ((List<?>) data.get("dependents")).size());
    assertEquals(0, ((List<?>) data.get("dependencies")).size());
  }

  @Test
  void graphDepsDepthIsClampedByArgument() {
    when(graphService.componentDependencies(3L, "", 2)).thenReturn(Map.of("projectId", 3L));
    tools.execute("graph.deps", Map.of("projectId", 3, "depth", 2));
    // 参数透传：depth 生效（越界收敛在服务层，工具只传原值）
    verify(graphService).componentDependencies(3L, "", 2);
  }

  @Test
  void graphDepsServiceErrorBecomesReadableFailure() {
    when(graphService.componentDependencies(9L, "x", 1))
        .thenThrow(new RuntimeException("项目不存在: 9"));
    Map<String, Object> result = tools.execute(
        "graph.deps", Map.of("projectId", 9, "component", "x"));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("项目不存在"));
  }

  // ── 结构化 tool calling：工具定义（2026-12-14）────────────────────────

  /**
   * 从 {@code args} 文本里抽参数名（形如 {@code projectId（必填）、limit（可选）}）。
   *
   * <p>只认「行首或以顿号分隔、紧跟全角左括号」的标识符：括号内的顿号（如
   * {@code 如 MIT、GPL-3.0}）不会被误当成分隔符，因为 `GPL` 后面不是左括号。
   */
  private static Set<String> paramNamesInArgsText(String argsText) {
    Set<String> names = new LinkedHashSet<>();
    Matcher matcher = Pattern.compile("(?:^|、)\\s*([A-Za-z][A-Za-z0-9]*)\\s*（").matcher(argsText);
    while (matcher.find()) {
      names.add(matcher.group(1));
    }
    return names;
  }

  /** args 文本里标了「必填」的参数名。 */
  private static Set<String> requiredInArgsText(String argsText) {
    Set<String> names = new LinkedHashSet<>();
    Matcher matcher = Pattern.compile("([A-Za-z][A-Za-z0-9]*)（必填").matcher(argsText);
    while (matcher.find()) {
      names.add(matcher.group(1));
    }
    return names;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> params(String toolName) {
    for (Map<String, Object> definition : CopilotTools.DEFINITIONS) {
      if (toolName.equals(definition.get("name"))) {
        return (Map<String, Object>) definition.get("params");
      }
    }
    throw new AssertionError("工具不存在: " + toolName);
  }

  /**
   * <b>防止两处真相漂移</b>：参数名的唯一定义处是 {@code params}（结构化 schema），
   * 而提示词用的是人读的 {@code args} 文本。两者一旦不一致，模型会按 schema 填一个
   * 工具实现不认识的参数名（或反之），表现为「工具有定义却查不出数据」。
   */
  @Test
  void 参数schema与args文本的参数名集合一致() {
    for (Map<String, Object> definition : CopilotTools.DEFINITIONS) {
      String name = String.valueOf(definition.get("name"));
      String argsText = String.valueOf(definition.get("args"));
      @SuppressWarnings("unchecked")
      Map<String, Object> properties = (Map<String, Object>) params(name).get("properties");
      assertTrue(properties != null && !properties.isEmpty(), name + " 必须有结构化参数定义");
      assertEquals(paramNamesInArgsText(argsText), new LinkedHashSet<>(properties.keySet()),
          name + " 的 params 参数名必须与 args 文本提到的参数名完全一致");
    }
  }

  /** 必填集合同样不能漂移：schema 的 required 就是 args 文本里标了「必填」的那几个。 */
  @Test
  void 参数schema的required与args文本的必填标注一致() {
    for (Map<String, Object> definition : CopilotTools.DEFINITIONS) {
      String name = String.valueOf(definition.get("name"));
      String argsText = String.valueOf(definition.get("args"));
      @SuppressWarnings("unchecked")
      List<String> required = (List<String>) params(name).get("required");
      assertEquals(requiredInArgsText(argsText), new LinkedHashSet<>(required),
          name + " 的 required 必须与 args 文本的「必填」标注一致");
    }
  }

  @Test
  void openAiTools形状符合OpenAI契约() {
    List<Map<String, Object>> entries = CopilotTools.openAiTools();

    assertEquals(CopilotTools.DEFINITIONS.size(), entries.size());
    Set<String> wireNames = new LinkedHashSet<>();
    for (Map<String, Object> entry : entries) {
      assertEquals("function", entry.get("type"));
      @SuppressWarnings("unchecked")
      Map<String, Object> function = (Map<String, Object>) entry.get("function");
      String wire = String.valueOf(function.get("name"));
      assertTrue(CopilotToolNames.isWireName(wire), "线上工具名必须符合 [a-zA-Z0-9_-]{1,64}：" + wire);
      assertTrue(wireNames.add(wire), "线上工具名不能重复：" + wire);
      // 收回来的名字必须仍是白名单里的那个工具
      assertTrue(CopilotTools.names().contains(CopilotToolNames.fromWire(wire)));
      assertFalse(String.valueOf(function.get("description")).isBlank(), wire + " 必须有描述");
      @SuppressWarnings("unchecked")
      Map<String, Object> parameters = (Map<String, Object>) function.get("parameters");
      assertEquals("object", parameters.get("type"));
      assertTrue(parameters.get("properties") instanceof Map, wire + " 必须有 properties");
      assertTrue(parameters.get("required") instanceof List, wire + " 必须有 required");
    }
  }

  /** 按角色过滤：服务端只把本角色授权的工具发给模型（与提示词列表同一个判断）。 */
  @Test
  void openAiTools可按许可过滤() {
    List<Map<String, Object>> findingsOnly =
        CopilotTools.openAiTools(name -> name.startsWith("findings."));
    assertEquals(2, findingsOnly.size());
    assertEquals(List.of("findings_stats", "findings_top"),
        findingsOnly.stream()
            .map(entry -> String.valueOf(((Map<?, ?>) entry.get("function")).get("name")))
            .toList());
  }
}
