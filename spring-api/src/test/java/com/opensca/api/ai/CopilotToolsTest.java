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
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Copilot 工具层的契约测试。
 *
 * <p>锁四条硬约束：
 * <ol>
 *   <li><b>只读</b>：只通过服务方法取数（本类不持有任何写入口）；</li>
 *   <li><b>有界</b>：条数按上限封顶（要 100 条也只给 MAX_ROWS）；参数缺失/非法一律拒绝；</li>
 *   <li><b>诚实</b>：被上限截断时同时给出命中总数与返回条数（不许假装看全）；</li>
 *   <li><b>失败可读</b>：服务层抛异常（含越权导致的 404）时返回 ok=false + 原因，不抛栈给模型。</li>
 * </ol>
 *
 * <p>另外锁「引擎/组件维度」这条链路：没有 {@code findings.list} 与 {@code findings.context}，
 * 模型就只能拿着聚合计数编内容——这正是本轮要修的问题。
 */
class CopilotToolsTest {

  private FindingService findingService;
  private ScanService scanService;
  private ChecklistAssessmentService assessmentService;
  private CopilotTools tools;

  @BeforeEach
  void setUp() {
    findingService = mock(FindingService.class);
    scanService = mock(ScanService.class);
    assessmentService = mock(ChecklistAssessmentService.class);
    // 用真实序列化：长度上限是按真实结果长度算的
    tools = new CopilotTools(findingService, scanService, assessmentService,
        new JsonSupport(new ObjectMapper()),
        new CopilotKnowledge());
  }

  private static FindingDto finding(long id, String severity, String status, String source,
      String component, String version) {
    return finding(id, severity, status, source, component, version, Map.of(), Map.of());
  }

  /**
   * 造一条发现，raw_json 分两层。
   *
   * <p>为什么分两层：平台口径读的是 {@code raw_json.extra_data}（来源串、修复版本、依赖路径、
   * 可达性都在里面），而描述/建议在 {@code raw_json} 顶层。混在一起测出来的结论是假的。
   *
   * @param extraData 写进 {@code raw_json.extra_data} 的字段（source 固定在其中）
   * @param rawFields 写进 {@code raw_json} 顶层的字段（rule_id/description/recommendation 等）
   */
  private static FindingDto finding(long id, String severity, String status, String source,
      String component, String version, Map<String, Object> extraData, Map<String, Object> rawFields) {
    Map<String, Object> extra = new LinkedHashMap<>();
    extra.put("source", source);
    extra.putAll(extraData);
    Map<String, Object> raw = new LinkedHashMap<>();
    raw.put("extra_data", extra);
    raw.putAll(rawFields);
    return new FindingDto(id, 1L, 1L, "标题" + id, severity, component, version, status,
        null, null, null, null, null, raw, List.of(), List.of(), null, null);
  }

  private static FindingDto finding(String severity, String status, String source) {
    return finding(1L, severity, status, source, "lodash", "4.17.20");
  }

  private static ScanTaskDto scan(long id, long projectId, String status) {
    return new ScanTaskDto(id, "b" + id, projectId, "项目" + projectId, "s" + id, "k", "p",
        "src", List.of("json"), status, 100, Map.of(), "r", List.of(), "", Instant.now(), Instant.now());
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> dataOf(Map<String, Object> result) {
    assertEquals(Boolean.TRUE, result.get("ok"), "工具应成功：" + result);
    return (Map<String, Object>) result.get("data");
  }

  // ── findings.stats ────────────────────────────────────────────────

  @Test
  void findingsStatsAggregatesBySeverityStatusAndEngine() {
    when(findingService.listFindings(3L, null, null)).thenReturn(List.of(
        finding("HIGH", "CONFIRMED", "trivy"),
        finding("HIGH", "CONFIRMED", "osv-scanner+trivy"),
        finding("LOW", "NEW", "trivy")));

    Map<String, Object> result = tools.execute("findings.stats", Map.of("projectId", 3));

    Map<String, Object> data = dataOf(result);
    assertEquals(3, data.get("total"));
    assertEquals(Map.of("HIGH", 2, "LOW", 1), data.get("bySeverity"));
    assertEquals(Map.of("CONFIRMED", 2, "NEW", 1), data.get("byStatus"));
    assertEquals(Map.of("trivy", 3, "osv-scanner", 1), data.get("byEngine"),
        "多引擎命中形如 a+b，要按 + 拆分统计");
  }

  /** 组件维度：回答"哪个组件问题最多"不能靠模型自己数，得由聚合给出。 */
  @Test
  @SuppressWarnings("unchecked")
  void findingsStatsRanksComponentsByCount() {
    when(findingService.listFindings(3L, null, null)).thenReturn(List.of(
        finding(1L, "HIGH", "OPEN", "trivy", "lodash", "4.17.20"),
        finding(2L, "HIGH", "OPEN", "trivy", "lodash", "4.17.20"),
        finding(3L, "LOW", "OPEN", "semgrep", "app.js", "1.0"),
        finding(4L, "LOW", "OPEN", "semgrep", "axios", "0.21.1")));

    Map<String, Object> data = dataOf(tools.execute("findings.stats", Map.of("projectId", 3)));

    Map<String, Integer> byComponent = (Map<String, Integer>) data.get("byComponent");
    assertEquals(List.of("lodash", "app.js", "axios"), List.copyOf(byComponent.keySet()),
        "按问题数降序；同数按名称升序，排名每次都要一样");
    assertEquals(2, byComponent.get("lodash"));
  }

  @Test
  void findingsStatsRequiresProjectId() {
    Map<String, Object> result = tools.execute("findings.stats", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projectId"));
  }

  // ── findings.list：按引擎/组件看明细 ───────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void findingsListFiltersByEngineAndReportsMatchedVersusReturned() {
    when(findingService.listFindings(3L, null, null, null)).thenReturn(List.of(
        finding(1L, "HIGH", "OPEN", "trivy", "lodash", "4.17.20"),
        finding(2L, "HIGH", "OPEN", "osv-scanner+trivy", "lodash", "4.17.20"),
        finding(3L, "LOW", "OPEN", "semgrep", "app.js", "1.0")));

    Map<String, Object> data = dataOf(
        tools.execute("findings.list", Map.of("projectId", 3, "engine", "trivy", "limit", 1)));

    assertEquals(2, data.get("matched"), "命中总数要按过滤后算（semgrep 那条不算）");
    assertEquals(1, data.get("returned"), "limit=1");
    assertTrue(String.valueOf(data.get("truncatedNote")).contains("命中 2 条"),
        "被上限截断必须显式说明还有多少没给");
    List<Map<String, Object>> rows = (List<Map<String, Object>>) data.get("findings");
    assertEquals(2L, rows.get(0).get("findingId"), "最近的在前（id 倒序）");
    assertEquals(List.of("osv-scanner", "trivy"), rows.get(0).get("engineSources"),
        "多引擎命中要拆开，供模型按引擎归因");
  }

  @Test
  @SuppressWarnings("unchecked")
  void findingsListFiltersByComponentIgnoringCase() {
    when(findingService.listFindings(3L, "high", null, 9L)).thenReturn(List.of(
        finding(1L, "high", "OPEN", "trivy", "lodash", "4.17.20"),
        finding(2L, "high", "OPEN", "trivy", "Lodash-ES", "1.0"),
        finding(3L, "high", "OPEN", "trivy", "axios", "0.21.1")));

    Map<String, Object> data = dataOf(tools.execute("findings.list",
        Map.of("projectId", 3, "scanTaskId", 9, "component", "lodash", "severity", "high")));

    assertEquals(2, data.get("matched"));
    List<Map<String, Object>> rows = (List<Map<String, Object>>) data.get("findings");
    assertEquals(2, rows.size());
    assertEquals("Lodash-ES@1.0", rows.get(0).get("component"), "组件名匹配忽略大小写");
    assertFalse(data.containsKey("truncatedNote"), "没超上限就不该出现截断提示");
  }

  /**
   * 行数太多撑爆单次返回长度上限时，必须逐行回退，而不是把整条结果置成"已截断"。
   *
   * <p>不这么做的话，用户问"这个引擎报了什么"、模型要了 10 条，得到的是四个字——什么都答不出。
   */
  @Test
  @SuppressWarnings("unchecked")
  void findingsListShrinksRowsInsteadOfReturningNothing() {
    List<FindingDto> many = new ArrayList<>();
    for (long id = 1; id <= 10; id++) {
      many.add(new FindingDto(id, 1L, 1L, "长".repeat(CopilotTools.MAX_FIELD_CHARS), "high",
          "lodash-log4j-core-risk", "4.17.20", "OPEN",
          null, null, null, null, null, Map.of("extra_data", Map.of("source", "trivy")),
          List.of(), List.of(), null, null));
    }
    when(findingService.listFindings(3L, null, null, null)).thenReturn(many);

    Map<String, Object> result = tools.execute("findings.list", Map.of("projectId", 3, "limit", 10));

    assertEquals(Boolean.TRUE, result.get("ok"), "撑爆上限时不能只回一句已截断：" + result);
    Map<String, Object> data = dataOf(result);
    List<?> rows = (List<?>) data.get("findings");
    assertFalse(rows.isEmpty(), "至少要给出前若干条");
    assertTrue(rows.size() < 10, "超长时要缩减行数：" + rows.size());
    assertEquals(rows.size(), data.get("returned"));
    assertTrue(String.valueOf(data.get("rowsReducedNote")).contains("缩减"),
        "连行数被缩减过都要说清：" + data);
    assertTrue(String.valueOf(data.get("truncatedNote")).contains("命中 10 条"));
  }

  @Test
  void findingsListRequiresProjectId() {
    Map<String, Object> result = tools.execute("findings.list", Map.of("engine", "trivy"));
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("projectId"));
  }

  // ── findings.context：单条问题的处置依据 ────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void findingsContextCarriesPlatformContext() {
    Map<String, Object> extra = new LinkedHashMap<>();
    extra.put("fixed_version", "4.17.21");
    extra.put("pkg_path", "node_modules/lodash");
    extra.put("reachability", Map.of("http://x/f.js", Map.of("is_reachable", false)));
    when(findingService.getFinding(42L)).thenReturn(finding(42L, "high", "OPEN", "trivy+depreach",
        "lodash", "4.17.20", extra, Map.of()));

    Map<String, Object> data = dataOf(tools.execute("findings.context", Map.of("findingId", 42)));

    assertEquals("lodash@4.17.20", data.get("component"));
    Map<String, Object> context = (Map<String, Object>) data.get("platformContext");
    assertEquals(List.of("trivy", "depreach"), context.get("engine_sources"));
    assertEquals(true, context.get("multi_engine"));
    assertEquals("UNREACHABLE", context.get("reachability"),
        "可达性口径必须由平台给出，不能让模型自己从字段名猜");
    assertEquals("4.17.21", context.get("fixed_version"));
    assertEquals("node_modules/lodash", context.get("dependency_path"));
    assertEquals(List.of("vex"), context.get("missing_fields"), "确实没有的事实要列进缺失清单");
  }

  /** 长文本按字段裁：整体裁会把结构一起丢掉，模型就拿不到组件与口径了。 */
  @Test
  @SuppressWarnings("unchecked")
  void findingsContextClipsLongFieldsButKeepsStructure() {
    when(findingService.getFinding(7L)).thenReturn(finding(7L, "high", "OPEN", "trivy", "lodash", "1.0",
        Map.of(), Map.of("description", "长".repeat(5000), "recommendation", "升级到安全版本")));

    Map<String, Object> data = dataOf(tools.execute("findings.context", Map.of("findingId", 7)));

    String description = String.valueOf(data.get("description"));
    assertTrue(description.endsWith("…（已截断）"), "被裁的字段要显式标注");
    assertEquals(CopilotTools.MAX_FIELD_CHARS + "…（已截断）".length(), description.length());
    assertEquals("升级到安全版本", data.get("recommendation"), "没超长的字段原样保留");
    assertTrue(data.containsKey("platformContext"), "结构不能被裁掉");
  }

  @Test
  void findingsContextTranslatesNotFoundToReadableError() {
    when(findingService.getFinding(404L)).thenThrow(new NotFoundException("风险发现不存在: 404"));

    Map<String, Object> result = tools.execute("findings.context", Map.of("findingId", 404));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertEquals("风险发现不存在: 404", result.get("error"), "越权/不存在要说人话，不能把栈丢给模型");
    assertFalse(String.valueOf(result.get("error")).contains("Exception"));
  }

  @Test
  void findingsContextRequiresFindingId() {
    Map<String, Object> result = tools.execute("findings.context", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("findingId"));
  }

  // ── checklist.summary / scans.recent ──────────────────────────────

  @Test
  void checklistSummaryReturnsSnapshot() {
    when(assessmentService.summarySnapshot(9L))
        .thenReturn(Map.of("overall", Map.of("earned", 80, "full", 105), "coverage", 0.95));
    Map<String, Object> result = tools.execute("checklist.summary", Map.of("assessmentId", 9));
    assertEquals(Boolean.TRUE, result.get("ok"));
    assertTrue(String.valueOf(result.get("data")).contains("coverage"));
  }

  @Test
  void scansRecentFiltersByProjectSortsDescAndCapsLimit() {
    List<ScanTaskDto> all = new ArrayList<>();
    for (long id = 1; id <= 30; id++) {
      all.add(scan(id, id <= 25 ? 7L : 8L, "COMPLETED"));
    }
    when(scanService.listTasks()).thenReturn(all);

    Map<String, Object> result = tools.execute("scans.recent", Map.of("projectId", 7, "limit", 100));

    Map<String, Object> data = dataOf(result);
    assertEquals(CopilotTools.MAX_ROWS, data.get("limit"), "limit 要按上限封顶");
    List<?> scans = (List<?>) data.get("scans");
    assertEquals(CopilotTools.MAX_ROWS, scans.size());
    Map<?, ?> first = (Map<?, ?>) scans.get(0);
    assertEquals(25L, first.get("scanTaskId"), "取该项目的最近几条（按 id 倒序）");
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
  void unknownToolIsRejectedWithAvailableList() {
    Map<String, Object> result = tools.execute("findings.delete", Map.of());
    assertEquals(Boolean.FALSE, result.get("ok"));
    String error = String.valueOf(result.get("error"));
    assertTrue(error.contains("未知工具"));
    assertTrue(error.contains("findings.stats"), "要告诉模型有哪些可用工具");
  }

  @Test
  void toolNamesMatchDefinitions() {
    assertEquals(
        List.of("findings.stats", "findings.list", "findings.context", "checklist.summary", "scans.recent",
            "knowledge.read"),
        CopilotTools.names());
  }

  // ── knowledge.read：知识库改成“常驻红线 + 按需取章节”后的取节入口 ────────────

  @Test
  void knowledgeReadListsSectionsWhenNoArgument() {
    Map<String, Object> result = tools.execute("knowledge.read", Map.of());

    assertEquals(Boolean.TRUE, result.get("ok"));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) result.get("data");
    @SuppressWarnings("unchecked")
    List<String> sections = (List<String>) data.get("sections");
    assertTrue(sections.stream().anyMatch(title -> title.startsWith("9.")),
        "要能列出章节（含界面地图）：" + sections);
  }

  @Test
  void knowledgeReadReturnsRequestedSection() {
    Map<String, Object> result = tools.execute("knowledge.read", Map.of("section", "5.4"));

    assertEquals(Boolean.TRUE, result.get("ok"));
    @SuppressWarnings("unchecked")
    Map<String, Object> data = (Map<String, Object>) result.get("data");
    assertTrue(String.valueOf(data.get("content")).contains("来源串"), "取到的应是 5.4 节正文");
    assertFalse(String.valueOf(data.get("version")).isBlank(), "带上知识库版本便于事后归因");
  }

  @Test
  void knowledgeReadUnknownSectionTellsWhatExists() {
    Map<String, Object> result = tools.execute("knowledge.read", Map.of("section", "不存在的章节"));

    assertEquals(Boolean.FALSE, result.get("ok"));
    assertTrue(String.valueOf(result.get("error")).contains("可用章节"),
        "取不到时要给出可用章节清单，而不是让模型瞎猜");
  }
}
