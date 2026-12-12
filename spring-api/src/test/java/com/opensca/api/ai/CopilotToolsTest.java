package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.report.ReportService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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
  private CopilotTools tools;

  @BeforeEach
  void setUp() {
    findingService = mock(FindingService.class);
    scanService = mock(ScanService.class);
    assessmentService = mock(ChecklistAssessmentService.class);
    projectService = mock(ProjectService.class);
    licensePolicyService = mock(LicensePolicyService.class);
    reportService = mock(ReportService.class);
    // 用真实序列化：长度上限是按真实结果长度算的
    tools = new CopilotTools(findingService, scanService, assessmentService,
        projectService, licensePolicyService, reportService,
        new JsonSupport(new ObjectMapper()));
  }

  private static FindingDto finding(String severity, String status, String source) {
    return new FindingDto(1L, 1L, 1L, "标题", severity, "lodash", "4.17.20", status,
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
            "license.policy", "reports.list", "findings.top"), CopilotTools.names());
  }

  @Test
  void projectsSearchBlankKeywordFailsWithHint() {
    // 空白关键词没有检索语义，直接拒绝并提示（与其他工具的必填参数口径一致）
    Map<String, Object> result = tools.execute("projects.search", Map.of("keyword", "   "));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("keyword"));
  }
}
