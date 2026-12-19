package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.compliance.ComplianceService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.evidence.EvidenceService;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectExceptionService;
import com.opensca.api.project.ProjectStageService;
import com.opensca.api.graph.GraphService;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.report.ReportService;
import com.opensca.api.scan.RecentUploadDto;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.score.ProjectRiskScoreDto;
import com.opensca.api.score.ProjectRiskScoreHistoryDto;
import com.opensca.api.score.ProjectRiskScoreService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.sbom.SbomDto;
import com.opensca.api.sbom.SbomService;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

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
  private ScannerBusinessClient scanner;
  private ComplianceService complianceService;
  private ProjectRiskScoreService riskScoreService;
  private EvidenceService evidenceService;
  private SbomService sbomService;
  private ProjectStageService stageService;
  private ProjectExceptionService exceptionService;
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
    scanner = mock(ScannerBusinessClient.class);
    complianceService = mock(ComplianceService.class);
    riskScoreService = mock(ProjectRiskScoreService.class);
    evidenceService = mock(EvidenceService.class);
    sbomService = mock(SbomService.class);
    stageService = mock(ProjectStageService.class);
    exceptionService = mock(ProjectExceptionService.class);
    // 用真实序列化：长度上限是按真实结果长度算的
    tools = new CopilotTools(findingService, scanService, assessmentService,
        projectService, licensePolicyService, reportService,
        assetService, remediationDraftService, graphService,
        scanner, complianceService, riskScoreService, evidenceService, sbomService,
        stageService, exceptionService,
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

  // ── scans.recentUploads（历史制品重扫，2026-12-18）────────────────────

  /** 服务返回的样例行：字段与 RecentUploadDto 记录组件一一对应。 */
  private static RecentUploadDto upload(String objectKey, String fileName, Long projectId,
      String projectName, String status) {
    return new RecentUploadDto(objectKey, fileName, projectId, projectName,
        900L + objectKey.length(), status, Instant.parse("2026-12-17T08:00:00Z"));
  }

  @Test
  void scansRecentUploadsDelegatesToServiceAndPassesItemsThrough() {
    when(scanService.recentUploads(7L, "app")).thenReturn(List.of(
        upload("uploads/b1/DSRA-Go.zip", "DSRA-Go.zip", 7L, "项目7", "COMPLETED"),
        upload("uploads/b2/app2.zip", "app2.zip", 7L, "项目7", "FAILED")));

    Map<String, Object> result = tools.execute("scans.recentUploads",
        Map.of("projectId", 7, "q", "app"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    assertEquals("scans.recentUploads", result.get("tool"), "失败时也要回写工具名，成功同样带");
    verify(scanService).recentUploads(7L, "app");
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) result.get("data");
    assertEquals(2, data.get("count"), "count 与 items 行数一致");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) data.get("items");
    assertEquals(2, items.size());
    Map<String, Object> row = items.get(0);
    // objectKey 必须原样透传：模型要逐字引用它生成 scan.create.upload 提案
    assertEquals("uploads/b1/DSRA-Go.zip", row.get("objectKey"));
    assertEquals("DSRA-Go.zip", row.get("fileName"));
    assertEquals(7L, row.get("projectId"));
    assertEquals("项目7", row.get("projectName"));
    assertEquals("COMPLETED", row.get("lastScanStatus"));
    assertEquals("2026-12-17T08:00:00Z", row.get("uploadedAt"));
    assertFalse(row.containsKey("lastScanTaskId"), "行内不回传 lastScanTaskId，保持每行紧凑");
  }

  @Test
  void scansRecentUploadsWithoutArgsQueriesTenantWide() {
    when(scanService.recentUploads(isNull(), isNull())).thenReturn(List.of(
        upload("uploads/b1/DSRA-Go.zip", "DSRA-Go.zip", 7L, "项目7", "COMPLETED")));

    Map<String, Object> result = tools.execute("scans.recentUploads", Map.of());

    assertEquals(Boolean.TRUE, result.get("ok"));
    // 两参都可省：不带 projectId = 全租户（服务层按当前会话租户过滤）
    verify(scanService).recentUploads(null, null);
    assertEquals(1, ((Map<?, ?>) result.get("data")).get("count"));
  }

  @Test
  void scansRecentUploadsCapsAtServiceLimit20() {
    // 服务层 SQL 里 LIMIT 20；工具侧兜底再截一次，防服务契约变化时撑爆上下文
    List<RecentUploadDto> rows = new ArrayList<>();
    for (int i = 1; i <= 30; i++) {
      rows.add(upload("uploads/b/x" + i + ".zip", "x" + i + ".zip", (long) i, "项目" + i,
          "COMPLETED"));
    }
    when(scanService.recentUploads(isNull(), isNull())).thenReturn(rows);

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "scans.recentUploads", Map.of()).get("data");

    assertEquals(CopilotTools.MAX_ROWS, data.get("count"), "30 条只回 20（工具侧兜底封顶）");
    assertEquals(CopilotTools.MAX_ROWS, ((List<?>) data.get("items")).size());
  }

  @Test
  void scansRecentUploadsServiceFailureIsReadable() {
    // 未登录 / 无租户：服务层抛异常 → ok=false + 原因，不把栈丢给模型
    when(scanService.recentUploads(isNull(), isNull()))
        .thenThrow(new RuntimeException("tenant missing"));

    Map<String, Object> result = tools.execute("scans.recentUploads", Map.of());

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("scans.recentUploads", result.get("tool"));
    assertTrue(String.valueOf(result.get("error")).contains("tenant missing"));
  }

  @Test
  void scansRecentUploadsInDefinitionsWithTerseSchema() {
    // 定义存在且必填集合为空（两参都可选）；契约文本提到 objectKey 与 scan.create.upload 的衔接
    Map<String, Object> definition = null;
    for (Map<String, Object> item : CopilotTools.DEFINITIONS) {
      if ("scans.recentUploads".equals(item.get("name"))) {
        definition = item;
        break;
      }
    }
    assertTrue(definition != null, "scans.recentUploads 必须登记在 DEFINITIONS");
    @SuppressWarnings("unchecked")
    Map<String, Object> paramsMap = (Map<String, Object>) definition.get("params");
    @SuppressWarnings("unchecked")
    Map<String, Object> properties = (Map<String, Object>) paramsMap.get("properties");
    assertEquals(Set.of("projectId", "q"), properties.keySet(), "参数只有 projectId 与 q");
    assertEquals(List.of(), paramsMap.get("required"), "两参均可选，不允许标必填");
    String desc = String.valueOf(definition.get("desc"));
    assertTrue(desc.contains("objectKey"), "描述要说清返回里有可直接复用的 objectKey");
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
    assertEquals(List.of("findings.stats", "checklist.summary", "scans.recent",
            "scans.recentUploads", "projects.search",
            "license.policy", "reports.list", "findings.top", "scan.diagnose",
            "supplier.risk", "assets.list", "graph.deps", "review.status",
            "compliance.baselines", "compliance.controls", "compliance.check",
            "risk.score", "risk.scoreHistory", "sbom.list", "evidence.list",
            "remediation.list", "findings.byAsset", "stages.list", "exceptions.list",
            // 渐进式披露（2026-12-16）：skill 的线上名恰好是 skill_script（下划线），往返无损
            "skill", "skill.script"),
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
        "MIT", "COMPONENT", "MEDIUM", null, vulns, critical, 80, Instant.now(), Instant.now());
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
  void reviewStatusDoesNotTreatConfirmedAsHandled() {
    when(findingService.listFindings(5L, null, null)).thenReturn(List.of(
        finding("high", "CONFIRMED", "trivy")));

    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) tools.execute(
        "review.status", Map.of("projectId", 5)).get("data");

    assertEquals(1, data.get("unresolved"));
    assertTrue(String.valueOf(data.get("hint")).contains("未关闭"));
    assertFalse(String.valueOf(data.get("hint")).contains("都已处置完毕"));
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
      // args 文本标「无参数」的工具：schema 不得声明任何属性（两侧同守"没有参数"这一契约）
      if (argsText.contains("无参数")) {
        assertTrue(properties == null || properties.isEmpty(),
            name + " 声明为无参数，schema 不得带属性");
        continue;
      }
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
    // 批次 ① 补了 findings.byAsset：findings.* 现在有 3 个
    assertEquals(3, findingsOnly.size());
    assertEquals(List.of("findings_stats", "findings_top", "findings_byAsset"),
        findingsOnly.stream()
            .map(entry -> String.valueOf(((Map<?, ?>) entry.get("function")).get("name")))
            .toList());
  }

  // ── 安全作业扩展工具（批次 ①：合规 / 统一评分 / SBOM / 证据 / 草稿 / 资产风险）────

  /** 每个新工具都能被 dispatcher 路由到实现：错误不含「未知工具」即说明路由命中。 */
  @Test
  void dispatcherRoutesAllNewTools() {
    List<String> newTools = List.of("compliance.baselines", "compliance.controls",
        "compliance.check", "risk.score", "risk.scoreHistory", "sbom.list",
        "evidence.list", "remediation.list", "findings.byAsset");
    for (String tool : newTools) {
      Map<String, Object> result = tools.execute(tool, Map.of());
      assertFalse(String.valueOf(result.get("error")).contains("未知工具"),
          tool + " 应被路由到实现而不是未知工具");
      assertEquals(tool, result.get("tool"), tool + " 失败时也要回写工具名");
    }
  }

  @Test
  void complianceBaselines代理扫描服务并按MAX_ROWS截断() {
    List<Map<String, Object>> baselines = new ArrayList<>();
    for (int i = 1; i <= 30; i++) {
      baselines.add(Map.of("id", "b" + i, "name", "基线" + i));
    }
    when(scanner.getList("/compliance/baselines")).thenReturn(baselines);

    Map<String, Object> result = tools.execute("compliance.baselines", Map.of());

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(30, data.get("total"));
    assertEquals(CopilotTools.MAX_ROWS, data.get("returned"), "条数按全局上限封顶");
    assertEquals(CopilotTools.MAX_ROWS, ((List<?>) data.get("baselines")).size(),
        "返回行数不超上限");
  }

  @Test
  void complianceControls缺省走等保通用基线且条数封顶71() {
    List<Map<String, Object>> controls = new ArrayList<>();
    for (int i = 1; i <= 80; i++) {
      controls.add(Map.of("id", "c" + i, "name", "控制项" + i));
    }
    when(scanner.getList("/compliance/controls?baseline=dengbao_general")).thenReturn(controls);

    Map<String, Object> result = tools.execute("compliance.controls", Map.of("limit", 100));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals("dengbao_general", data.get("baseline"), "缺省基线为 dengbao_general");
    assertEquals(CopilotTools.MAX_CONTROL_ROWS, data.get("returned"), "上限 71");
    assertTrue(String.valueOf(data.get("note")).contains("未覆盖"),
        "要说明 61 条无映射控制项的「未覆盖」是预期设计");
    verify(scanner).getList("/compliance/controls?baseline=dengbao_general");
  }

  @Test
  void complianceControls显式基线透传含别名() {
    when(scanner.getList("/compliance/controls?baseline=dbll")).thenReturn(List.of());

    Map<String, Object> result = tools.execute("compliance.controls", Map.of("baseline", "dbll"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    // 别名（dbll→dbll_v2 的归一）与未知基线的 400 都由上游按既有口径处理：工具只透传
    verify(scanner).getList("/compliance/controls?baseline=dbll");
  }

  @Test
  void complianceCheck把基线透传进请求体含别名() {
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("findings", List.of(Map.of("rule_id", "MALICIOUS_001")));
    when(complianceService.findingsPayloadForTenant(7L)).thenReturn(payload);
    when(scanner.postMap(eq("/compliance/check-findings"), any())).thenReturn(Map.of());

    Map<String, Object> result = tools.execute("compliance.check",
        Map.of("scanTaskId", 7, "baseline", "dbll"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    ArgumentCaptor<Object> body = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/compliance/check-findings"), body.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> sent = (Map<String, Object>) body.getValue();
    assertEquals("dbll", sent.get("baseline"), "基线（含别名）要透传给扫描服务");
    verify(complianceService).findingsPayloadForTenant(7L);
  }

  @Test
  void complianceCheck空白基线不写入请求体() {
    when(complianceService.findingsPayloadForTenant(7L)).thenReturn(new java.util.LinkedHashMap<>());
    when(scanner.postMap(eq("/compliance/check-findings"), any())).thenReturn(Map.of());

    tools.execute("compliance.check", Map.of("scanTaskId", 7, "baseline", "  "));

    ArgumentCaptor<Object> body = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/compliance/check-findings"), body.capture());
    assertFalse(((Map<?, ?>) body.getValue()).containsKey("baseline"),
        "空白基线按缺省处理，不写入请求体");
  }

  @Test
  void complianceCheck跨租户任务404可读且不调用扫描服务() {
    when(complianceService.findingsPayloadForTenant(99L))
        .thenThrow(new NotFoundException("扫描任务不存在: 99"));

    Map<String, Object> result = tools.execute("compliance.check", Map.of("scanTaskId", 99));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("99"));
    // 不泄露存在性、不落栈：错误可读
    assertFalse(String.valueOf(result.get("error")).contains("Exception"));
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  void complianceCheck结果超长即截断() {
    when(complianceService.findingsPayloadForTenant(7L)).thenReturn(new java.util.LinkedHashMap<>());
    when(scanner.postMap(eq("/compliance/check-findings"), any()))
        .thenReturn(Map.of("detail", "x".repeat(6000)));

    Map<String, Object> result = tools.execute("compliance.check", Map.of("scanTaskId", 7));

    assertEquals(Boolean.TRUE, result.get("truncated"), "结果超长必须截断，不能撑爆模型上下文");
    assertFalse(result.containsKey("data"), "截断后不回传正文");
  }

  private static ProjectRiskScoreDto scoreDto(long projectId, String score, String basis) {
    return new ProjectRiskScoreDto(
        projectId,
        new BigDecimal(score),
        "中风险",
        basis,
        new ProjectRiskScoreDto.Weights(new BigDecimal("0.6"), new BigDecimal("0.4")),
        new ProjectRiskScoreDto.Technical(60,
            new ProjectRiskScoreDto.SeverityCounts(1, 2, 3, 4), 5, 15),
        new ProjectRiskScoreDto.Management(
            new BigDecimal("40.00"), new BigDecimal("60.00"), 9L, "基本达标", Instant.now()),
        Instant.now());
  }

  @Test
  void riskScore返回统一分与两维度分解() {
    when(riskScoreService.getProjectRiskScore(3L))
        .thenReturn(scoreDto(3L, "55.00", "BOTH"));

    Map<String, Object> result = tools.execute("risk.score", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals("55.00", String.valueOf(data.get("score")));
    assertEquals("BOTH", data.get("basis"));
    Map<?, ?> technical = (Map<?, ?>) data.get("technical");
    assertEquals(1, ((Map<?, ?>) technical.get("counts")).get("critical"), "技术计数要展开");
    Map<?, ?> management = (Map<?, ?>) data.get("management");
    assertEquals("60.00", String.valueOf(management.get("scoreRate")), "管理得分率要回传");
  }

  @Test
  void riskScore跨租户项目NotFound可读() {
    when(riskScoreService.getProjectRiskScore(9L))
        .thenThrow(new NotFoundException("项目不存在: 9"));

    Map<String, Object> result = tools.execute("risk.score", Map.of("projectId", 9));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("项目不存在: 9", result.get("error"), "越权与不存在同一句话，不泄露存在性");
  }

  @Test
  void riskScoreHistory缺省10条且上限200() {
    when(riskScoreService.getProjectRiskScoreHistory(eq(3L), any()))
        .thenReturn(new ProjectRiskScoreHistoryDto(3L, List.of()));

    tools.execute("risk.scoreHistory", Map.of("projectId", 3));
    verify(riskScoreService).getProjectRiskScoreHistory(3L, 10);

    tools.execute("risk.scoreHistory", Map.of("projectId", 3, "limit", 500));
    verify(riskScoreService).getProjectRiskScoreHistory(3L, 200);
  }

  @Test
  void riskScoreHistory返回快照行() {
    when(riskScoreService.getProjectRiskScoreHistory(eq(3L), any()))
        .thenReturn(new ProjectRiskScoreHistoryDto(3L, List.of(
            new ProjectRiskScoreHistoryDto.Item(
                new BigDecimal("55.00"), "中风险", "BOTH",
                new BigDecimal("60.00"), new BigDecimal("40.00"), Instant.parse("2026-12-15T00:00:00Z")))));

    Map<String, Object> result = tools.execute("risk.scoreHistory", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(1, data.get("total"));
    Map<?, ?> row = (Map<?, ?>) ((List<?>) data.get("history")).get(0);
    assertEquals("中风险", row.get("level"));
    assertEquals("2026-12-15T00:00:00Z", row.get("computedAt"));
  }

  @Test
  void sbomList按条数上限截断() {
    List<SbomDto> sboms = new ArrayList<>();
    for (long i = 1; i <= 30; i++) {
      sboms.add(new SbomDto(i, 10L + i, 3L, "项目3", "v" + i, "cyclonedx",
          "sbom/" + i + ".json", 120, "high", Instant.now(), Instant.now()));
    }
    when(sbomService.listSboms(eq(3L), isNull(), isNull())).thenReturn(sboms);

    Map<String, Object> result = tools.execute("sbom.list", Map.of("projectId", 3, "limit", 100));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(30, data.get("total"));
    assertEquals(CopilotTools.MAX_ROWS, data.get("returned"), "limit 100 按上限 20 封顶");
  }

  private static Map<String, Object> evidenceProject(long projectId, String name, int reports, int sboms) {
    Map<String, Object> project = new java.util.LinkedHashMap<>();
    project.put("projectId", projectId);
    project.put("projectName", name);
    project.put("reportCount", reports);
    project.put("sbomCount", sboms);
    project.put("latestAt", "2026-12-15T00:00:00Z");
    List<Map<String, Object>> reportRows = new ArrayList<>();
    for (int i = 1; i <= reports; i++) {
      Map<String, Object> report = new java.util.LinkedHashMap<>();
      report.put("id", (long) i);
      report.put("name", "报告-" + i);
      report.put("format", "pdf");
      report.put("createdAt", "2026-12-15T00:00:00Z");
      reportRows.add(report);
    }
    project.put("reports", reportRows);
    project.put("sboms", List.of());
    return project;
  }

  @Test
  void evidenceList按项目过滤并裁剪样例() {
    when(evidenceService.summary()).thenReturn(List.of(
        evidenceProject(1L, "项目1", 5, 2),
        evidenceProject(2L, "项目2", 1, 0)));

    Map<String, Object> result = tools.execute("evidence.list", Map.of("projectId", 1L));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(1, data.get("total"), "按 projectId 过滤后只剩一个项目");
    Map<?, ?> row = (Map<?, ?>) ((List<?>) data.get("projects")).get(0);
    assertEquals(5, row.get("reportCount"));
    // 样例最多 3 条：5 份报告只取前 3，避免撑上下文
    assertEquals(3, ((List<?>) row.get("reports")).size());
  }

  @Test
  void evidenceList跨租户项目视为无证据并给提示() {
    when(evidenceService.summary()).thenReturn(List.of(evidenceProject(1L, "项目1", 2, 1)));

    Map<String, Object> result = tools.execute("evidence.list", Map.of("projectId", 999L));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(0, data.get("total"), "summary 只含当前租户项目：别人的 projectId 自然为空");
    assertTrue(String.valueOf(data.get("hint")).contains("证据"),
        "空态要给可操作提示而不是静默空列表");
  }

  @Test
  void remediationList按项目过滤并透传状态() {
    Map<String, Object> draftOfProject1 = new java.util.LinkedHashMap<>();
    draftOfProject1.put("id", 1L);
    draftOfProject1.put("projectId", 1L);
    draftOfProject1.put("status", "DRAFT");
    Map<String, Object> draftOfProject2 = new java.util.LinkedHashMap<>();
    draftOfProject2.put("id", 2L);
    draftOfProject2.put("projectId", 2L);
    draftOfProject2.put("status", "DRAFT");
    when(remediationDraftService.listDrafts(eq("DRAFT"), anyInt()))
        .thenReturn(List.of(draftOfProject1, draftOfProject2));

    Map<String, Object> result = tools.execute("remediation.list",
        Map.of("projectId", 1, "status", "DRAFT"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(1, data.get("total"), "projectId 是工具侧附加过滤");
    verify(remediationDraftService).listDrafts("DRAFT", 10);
  }

  @Test
  void findingsByAsset按assetId走V26资产过滤() {
    when(findingService.listFindings(isNull(), isNull(), isNull(), isNull(), isNull(), eq(5L)))
        .thenReturn(List.of(finding("high", "OPEN", "trivy")));

    Map<String, Object> result = tools.execute("findings.byAsset", Map.of("assetId", 5));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(5L, data.get("assetId"));
    assertEquals(1, data.get("total"));
    verify(findingService).listFindings(null, null, null, null, null, 5L);
  }

  @Test
  void findingsByAsset按projectId加组件名兜底过滤() {
    when(findingService.listFindings(3L, null, null)).thenReturn(List.of(
        finding("high", "OPEN", "trivy"),
        new FindingDto(2L, 1L, 3L, null, "另一个组件", "low", "axios", "1.0.0", "OPEN",
            null, null, null, null, null, Map.of(), List.of(), List.of(), null, null)));

    Map<String, Object> result = tools.execute("findings.byAsset",
        Map.of("projectId", 3, "componentName", "LODASH"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(1, data.get("total"), "组件名大小写不敏感包含匹配");
    assertEquals("lodash", ((Map<?, ?>) ((List<?>) data.get("findings")).get(0)).get("componentName"));
  }

  @Test
  void findingsByAsset缺少有效入参组合时拒绝并说明() {
    Map<String, Object> result = tools.execute("findings.byAsset", Map.of("componentName", "lodash"));
    assertEquals(Boolean.FALSE, result.get("ok"));
    String error = String.valueOf(result.get("error"));
    assertTrue(error.contains("assetId") && error.contains("projectId"),
        "报错要说清两种入参组合");
  }

  @Test
  void assetsList按项目过滤并可链findingsByAsset() {
    AssetDto project1Asset = new AssetDto(1L, 1L, "lodash", "4.17.20", "npm",
        "pkg:npm/lodash@4.17.20", "MIT", "COMPONENT", "MEDIUM", null, 3, 1, 80, Instant.now(), Instant.now());
    AssetDto project2Asset = new AssetDto(2L, 2L, "minimist", "1.2.5", "npm",
        "pkg:npm/minimist@1.2.5", "MIT", "COMPONENT", "MEDIUM", null, 10, 4, 80, Instant.now(), Instant.now());
    when(assetService.listAssets(null)).thenReturn(List.of(project1Asset, project2Asset));

    Map<String, Object> result = tools.execute("assets.list", Map.of("projectId", 2));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(1, data.get("matched"));
    Map<?, ?> row = (Map<?, ?>) ((List<?>) data.get("assets")).get(0);
    assertEquals("minimist", row.get("name"));
    assertEquals(2L, row.get("assetId"), "行内要带 assetId 供 findings.byAsset 链式查询");
  }

  // ── stages.list / exceptions.list（七阶段编排 + 例外审批，2026-12-19）──────

  /** ProjectExceptionService.list 返回的例外行（字段与服务端 items 形状一致）。 */
  private static Map<String, Object> exceptionRow(long id, String status, String reason,
      String compensation, String validUntil) {
    Map<String, Object> row = new java.util.LinkedHashMap<>();
    row.put("id", id);
    row.put("projectId", 3L);
    row.put("findingId", null);
    row.put("riskLevel", "high");
    row.put("reason", reason);
    row.put("compensation", compensation);
    row.put("approver", "王审批");
    row.put("validUntil", validUntil);
    row.put("expired", "EXPIRED".equals(status));
    row.put("status", status);
    row.put("createdBy", "admin");
    row.put("createdAt", Instant.parse("2026-12-19T00:00:00Z"));
    return row;
  }

  @Test
  void stagesList返回阶段行与外层统计() {
    Map<String, Object> summary = new java.util.LinkedHashMap<>();
    summary.put("findingCount", 12);
    Map<String, Object> stage2 = new java.util.LinkedHashMap<>();
    stage2.put("stageNo", 2);
    stage2.put("stageKey", "auto_scan");
    stage2.put("stageName", "自动化检测");
    stage2.put("status", "COMPLETED");
    stage2.put("owner", "张三");
    stage2.put("note", "trivy 扫描完成");
    stage2.put("startedAt", Instant.parse("2026-12-19T01:00:00Z"));
    stage2.put("completedAt", Instant.parse("2026-12-19T02:00:00Z"));
    stage2.put("dataSummary", summary);
    stage2.put("reopened", true);
    stage2.put("reopenReason", "检测到复测回环（RETEST_RESOLVED）");
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("projectId", 3L);
    payload.put("projectName", "项目3");
    payload.put("items", List.of(stage2));
    when(stageService.listStages(3L)).thenReturn(payload);

    Map<String, Object> result = tools.execute("stages.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(3L, data.get("projectId"));
    assertEquals("项目3", data.get("projectName"));
    assertEquals(1, data.get("total"));
    assertEquals(1, data.get("returned"));
    assertEquals(CopilotTools.DEFAULT_ROWS * 2, data.get("limit"), "缺省 limit 为 DEFAULT_ROWS*2");
    Map<?, ?> row = (Map<?, ?>) ((List<?>) data.get("stages")).get(0);
    assertEquals(2, row.get("stageNo"));
    assertEquals("auto_scan", row.get("stageKey"));
    assertEquals("自动化检测", row.get("stageName"));
    assertEquals("COMPLETED", row.get("status"));
    assertEquals(Boolean.TRUE, row.get("reopened"), "回环标记要透传");
    assertEquals("检测到复测回环（RETEST_RESOLVED）", row.get("reopenReason"));
    assertEquals(12, ((Map<?, ?>) row.get("dataSummary")).get("findingCount"), "dataSummary 原样透传");
    assertFalse(row.containsKey("owner"), "owner/note 可省略省 token");
    assertFalse(row.containsKey("note"), "owner/note 可省略省 token");
  }

  @Test
  void stagesList空阶段记录给补齐提示且dataSummary置空Map() {
    Map<String, Object> stage1 = new java.util.LinkedHashMap<>();
    stage1.put("stageNo", 1);
    stage1.put("stageKey", "asset_intake");
    stage1.put("stageName", "资产接入");
    stage1.put("status", "IN_PROGRESS");
    stage1.put("dataSummary", null);
    stage1.put("reopened", false);
    stage1.put("reopenReason", null);
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("projectId", 3L);
    payload.put("projectName", "项目3");
    payload.put("items", List.of(stage1));
    when(stageService.listStages(3L)).thenReturn(payload);

    Map<String, Object> result = tools.execute("stages.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    Map<?, ?> row = (Map<?, ?>) ((List<?>) data.get("stages")).get(0);
    Map<?, ?> summary = (Map<?, ?>) row.get("dataSummary");
    assertTrue(summary != null && summary.isEmpty(), "dataSummary 为 null 时要放空 Map，避免模型读到 null");
    assertFalse(data.containsKey("hint"), "有阶段记录时不给补齐提示");
  }

  @Test
  void stagesList无阶段时给自动补齐hint() {
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("projectId", 3L);
    payload.put("projectName", "项目3");
    payload.put("items", List.of());
    when(stageService.listStages(3L)).thenReturn(payload);

    Map<String, Object> result = tools.execute("stages.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(0, data.get("total"));
    assertTrue(String.valueOf(data.get("hint")).contains("阶段"), "空态要给可操作提示");
  }

  @Test
  void stagesList按limit封顶截断() {
    List<Map<String, Object>> items = new ArrayList<>();
    for (int i = 1; i <= 30; i++) {
      Map<String, Object> stage = new java.util.LinkedHashMap<>();
      stage.put("stageNo", i);
      stage.put("stageKey", "s" + i);
      stage.put("stageName", "阶段" + i);
      stage.put("status", "PENDING");
      stage.put("dataSummary", null);
      stage.put("reopened", false);
      stage.put("reopenReason", null);
      items.add(stage);
    }
    Map<String, Object> payload = new java.util.LinkedHashMap<>();
    payload.put("projectId", 3L);
    payload.put("projectName", "项目3");
    payload.put("items", items);
    when(stageService.listStages(3L)).thenReturn(payload);

    Map<String, Object> result = tools.execute("stages.list", Map.of("projectId", 3, "limit", 100));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(30, data.get("total"));
    assertEquals(CopilotTools.MAX_ROWS, data.get("limit"), "limit 100 按上限 20 封顶");
    assertEquals(CopilotTools.MAX_ROWS, data.get("returned"));
    assertEquals(CopilotTools.MAX_ROWS, ((List<?>) data.get("stages")).size());
  }

  @Test
  void stagesList缺必填projectId时拒绝且不触达服务() {
    Map<String, Object> result = tools.execute("stages.list", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projectId"));
    verify(stageService, never()).listStages(anyLong());
  }

  @Test
  void stagesList跨租户项目NotFound可读() {
    when(stageService.listStages(9L)).thenThrow(new NotFoundException("项目不存在: 9"));

    Map<String, Object> result = tools.execute("stages.list", Map.of("projectId", 9));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("项目不存在: 9", result.get("error"), "越权与不存在同一句话，不泄露存在性");
    assertFalse(String.valueOf(result.get("error")).contains("Exception"), "不把栈丢给模型");
  }

  @Test
  void exceptionsList返回例外行并透传服务顺序() {
    when(exceptionService.list(3L)).thenReturn(new java.util.LinkedHashMap<>(Map.of(
        "projectId", 3L,
        "projectName", "项目3",
        "items", List.of(
            exceptionRow(1L, "ACTIVE", "嵌入式固件无法升级", "网络隔离补偿", "2027-06-30"),
            exceptionRow(2L, "EXPIRED", "旧证书无法更换", "已下线该组件", "2026-11-30")))));

    Map<String, Object> result = tools.execute("exceptions.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    verify(exceptionService).list(3L);
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertEquals(3L, data.get("projectId"));
    assertEquals("项目3", data.get("projectName"));
    assertEquals(2, data.get("total"));
    assertEquals(2, data.get("returned"));
    List<?> rows = (List<?>) data.get("exceptions");
    assertEquals(2, rows.size());
    Map<?, ?> active = (Map<?, ?>) rows.get(0);
    assertEquals(1L, active.get("id"));
    assertEquals("ACTIVE", active.get("status"), "ACTIVE 在前是服务层口径，工具不重排");
    assertEquals("嵌入式固件无法升级", active.get("reason"), "行字段全保留");
    assertEquals("2027-06-30", active.get("validUntil"));
    assertEquals(Boolean.FALSE, active.get("expired"));
    assertEquals("2026-12-19T00:00:00Z", active.get("createdAt"),
        "时间字段转字符串：工具载荷不含 java.time 对象，不依赖 mapper 的 jsr310 注册");
  }

  @Test
  void exceptionsList截断reason与compensation到120字符() {
    when(exceptionService.list(3L)).thenReturn(new java.util.LinkedHashMap<>(Map.of(
        "projectId", 3L,
        "projectName", "项目3",
        "items", List.of(exceptionRow(5L, "ACTIVE", "长".repeat(300), "补".repeat(300), "2027-01-31")))));

    Map<String, Object> result = tools.execute("exceptions.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, result.get("ok"));
    Map<?, ?> row = (Map<?, ?>) ((List<?>) ((Map<?, ?>) result.get("data")).get("exceptions")).get(0);
    assertEquals(120, String.valueOf(row.get("reason")).length(), "reason 截到 ~120 字符");
    assertEquals(120, String.valueOf(row.get("compensation")).length(), "compensation 截到 ~120 字符");
  }

  @Test
  void exceptionsList按limit封顶且无例外时给创建指引hint() {
    when(exceptionService.list(3L)).thenReturn(new java.util.LinkedHashMap<>(Map.of(
        "projectId", 3L, "projectName", "项目3", "items", List.of())));

    Map<String, Object> emptyResult = tools.execute("exceptions.list", Map.of("projectId", 3));

    assertEquals(Boolean.TRUE, emptyResult.get("ok"));
    Map<?, ?> emptyData = (Map<?, ?>) emptyResult.get("data");
    assertEquals(0, emptyData.get("total"));
    assertTrue(String.valueOf(emptyData.get("hint")).contains("例外"), "空态要给可操作提示");
  }

  @Test
  void exceptionsList缺必填projectId时拒绝且不触达服务() {
    Map<String, Object> result = tools.execute("exceptions.list", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projectId"));
    verify(exceptionService, never()).list(anyLong());
  }

  @Test
  void exceptionsList服务异常转可读失败() {
    when(exceptionService.list(9L)).thenThrow(new RuntimeException("tenant missing"));

    Map<String, Object> result = tools.execute("exceptions.list", Map.of("projectId", 9));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("exceptions.list", result.get("tool"), "失败时也要回写工具名");
    assertTrue(String.valueOf(result.get("error")).contains("tenant missing"), "异常信息转可读原因");
    assertFalse(String.valueOf(result.get("error")).contains("Exception"), "不把栈丢给模型");
  }

  @Test
  void stagesList与exceptionsList的定义与必填参数声明() {
    for (String toolName : List.of("stages.list", "exceptions.list")) {
      Map<String, Object> definition = null;
      for (Map<String, Object> item : CopilotTools.DEFINITIONS) {
        if (toolName.equals(item.get("name"))) {
          definition = item;
          break;
        }
      }
      assertTrue(definition != null, toolName + " 必须登记在 DEFINITIONS");
      @SuppressWarnings("unchecked")
      Map<String, Object> paramsMap = (Map<String, Object>) definition.get("params");
      @SuppressWarnings("unchecked")
      Map<String, Object> properties = (Map<String, Object>) paramsMap.get("properties");
      assertTrue(properties.containsKey("projectId"), toolName + " 必须声明 projectId");
      @SuppressWarnings("unchecked")
      Map<String, Object> projectParam = (Map<String, Object>) properties.get("projectId");
      assertEquals("integer", projectParam.get("type"), "projectId 是 integer");
      assertEquals(List.of("projectId"), paramsMap.get("required"), toolName + " 的 projectId 必填");
    }
  }
}
