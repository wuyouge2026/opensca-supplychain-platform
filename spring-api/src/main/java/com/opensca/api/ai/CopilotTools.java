package com.opensca.api.ai;

import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Copilot 的只读查询工具（白名单）。
 *
 * <p>为什么放在 Java、而不是"让模型直接查库或发请求"：这些工具直接复用**带租户过滤**的服务
 * 方法，越权资源按不存在处理（服务层 404），不需要把租户上下文跨服务传递；而模型能自由发起的
 * 查询，恰恰是最容易出越权与越界拉数据的地方。
 *
 * <p>工具清单（名字与参数名是契约，改动要同步系统提示与测试）：
 * <ul>
 *   <li>{@code findings.stats}：项目维度的聚合计数（含按引擎、按组件 Top）；</li>
 *   <li>{@code findings.list}：按**引擎/组件**过滤的发现明细——回答"某个引擎/某个组件报了什么"；</li>
 *   <li>{@code findings.context}：单条发现的风险与处置依据（平台口径块）——回答"这条怎么修"；</li>
 *   <li>{@code checklist.summary}：检查表评估作业的得分与覆盖率；</li>
 *   <li>{@code scans.recent}：项目最近的扫描任务。</li>
 * </ul>
 *
 * <p>四条硬约束（同样写进系统提示）：
 * <ul>
 *   <li><b>只读</b>：只调查询方法，没有任何写操作；</li>
 *   <li><b>有界</b>：条数上限 {@link #MAX_ROWS}、序列化长度上限 {@link #MAX_CHARS}，超限即截断并说明；</li>
 *   <li><b>诚实</b>：被条数上限截断时**同时给出命中总数与返回条数**，让模型知道"没看完"而不是假装看全；</li>
 *   <li><b>失败可读</b>：任何异常都转成 ok=false + 原因，绝不把栈抛给模型。</li>
 * </ul>
 */
@Component
public class CopilotTools {

  /** 单次返回的最大条数；模型上下文有限，"一次拉全库"既慢又烧额度。 */
  static final int MAX_ROWS = 20;

  /** 单次返回的最大字符数（按序列化长度算）。 */
  static final int MAX_CHARS = 4000;

  /** 默认条数。 */
  static final int DEFAULT_ROWS = 5;

  /**
   * 单字段文本上限（标题/描述/建议）。
   *
   * <p>为什么按字段裁而不是只靠 {@link #MAX_CHARS} 整体裁：漏洞描述与官方建议动辄数千字符，
   * 整体截断会把整条结果替换成一句"已截断"，模型反而拿不到组件、严重度、平台口径这些结构；
   * 按字段裁可以保住结构，并在字段内显式标注被裁过。
   */
  static final int MAX_FIELD_CHARS = 600;

  private static final String STATS_TOOL = "findings.stats";
  private static final String LIST_TOOL = "findings.list";
  private static final String CONTEXT_TOOL = "findings.context";
  private static final String CHECKLIST_TOOL = "checklist.summary";
  private static final String SCANS_TOOL = "scans.recent";
  private static final String KNOWLEDGE_TOOL = "knowledge.read";

  /** 聚合里"按组件 Top"的条数：给排名，不给全量（全量是列表工具的活）。 */
  static final int TOP_COMPONENTS = 10;

  /** 工具清单：渲染进系统提示；名字与参数名是契约，改动要同步提示词与测试。 */
  public static final List<Map<String, Object>> DEFINITIONS = List.of(
      Map.of(
          "name", STATS_TOOL,
          "args", "projectId（必填）、severity（可选）、status（可选）",
          "desc", "按严重度 / 状态 / 来源引擎 / 组件（Top 10）聚合某个项目的风险计数"),
      Map.of(
          "name", LIST_TOOL,
          "args", "projectId（必填）、scanTaskId（可选）、engine（可选）、component（可选）、"
              + "severity（可选）、status（可选）、limit（可选，默认 5，上限 20）",
          "desc", "按来源引擎 / 组件等地过滤某个项目的风险明细（含命中总数与返回条数）；"
              + "engine 取来源串，如 trivy、osv-scanner、secret-builtin"),
      Map.of(
          "name", CONTEXT_TOOL,
          "args", "findingId（必填）",
          "desc", "取单条风险的处置依据：来源引擎、多引擎命中、可达性、VEX、修复版本、依赖路径与缺失字段"),
      Map.of(
          "name", CHECKLIST_TOOL,
          "args", "assessmentId（必填）",
          "desc", "某个检查表评估作业的得分、覆盖率、否决门与材料缺口"),
      Map.of(
          "name", SCANS_TOOL,
          "args", "projectId（必填）、limit（可选，默认 5，上限 20）",
          "desc", "某个项目最近的扫描任务及其状态"),
      Map.of(
          "name", KNOWLEDGE_TOOL,
          "args", "section（可选；不带则列出全部章节）",
          "desc", "取知识库章节正文（平台口径 / 引擎与检测器 / 处置套路 / 五段式 / 回答配方 / 界面地图）："
              + "系统消息里只常驻硬规则与平台口径，细节一律现取，不要凭记忆答"));

  private final FindingService findingService;
  private final ScanService scanService;
  private final ChecklistAssessmentService assessmentService;
  private final JsonSupport json;
  private final CopilotKnowledge knowledge;

  public CopilotTools(
      FindingService findingService,
      ScanService scanService,
      ChecklistAssessmentService assessmentService,
      JsonSupport json,
      CopilotKnowledge knowledge) {
    this.findingService = findingService;
    this.scanService = scanService;
    this.assessmentService = assessmentService;
    this.json = json;
    this.knowledge = knowledge;
  }

  /** 工具名清单（提示词与错误信息共用）。 */
  public static List<String> names() {
    return DEFINITIONS.stream().map(item -> String.valueOf(item.get("name"))).toList();
  }

  /**
   * 执行一次工具调用。
   *
   * @param tool 工具名（非白名单一律拒绝）
   * @param args 参数（键名与 DEFINITIONS 中的一致）
   * @return {@code {ok, tool, data}} 或 {@code {ok:false, tool, error}}
   */
  public Map<String, Object> execute(String tool, Map<String, Object> args) {
    Map<String, Object> safeArgs = args == null ? Map.of() : args;
    try {
      return switch (tool == null ? "" : tool.trim()) {
        case STATS_TOOL -> findingsStats(safeArgs);
        case LIST_TOOL -> findingsList(safeArgs);
        case CONTEXT_TOOL -> findingsContext(safeArgs);
        case CHECKLIST_TOOL -> checklistSummary(safeArgs);
        case SCANS_TOOL -> scansRecent(safeArgs);
        case KNOWLEDGE_TOOL -> knowledgeRead(safeArgs);
        default -> fail(tool, "未知工具；可用：" + String.join("、", names()));
      };
    } catch (RuntimeException e) {
      return fail(tool, readable(e));
    }
  }

  // ── 工具实现 ────────────────────────────────────────────────────────

  private Map<String, Object> findingsStats(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail(STATS_TOOL, "缺少必填参数 projectId");
    }
    String severity = text(args.get("severity"));
    String status = text(args.get("status"));
    List<FindingDto> findings = findingService.listFindings(projectId, severity, status);

    Map<String, Integer> bySeverity = new LinkedHashMap<>();
    Map<String, Integer> byStatus = new LinkedHashMap<>();
    Map<String, Integer> byEngine = new LinkedHashMap<>();
    Map<String, Integer> byComponent = new LinkedHashMap<>();
    for (FindingDto finding : findings) {
      bump(bySeverity, finding.severity());
      bump(byStatus, finding.status());
      bump(byComponent, finding.componentName());
      for (String token : engineSources(finding)) {
        bump(byEngine, token);
      }
    }
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("total", findings.size());
    data.put("bySeverity", bySeverity);
    data.put("byStatus", byStatus);
    data.put("byEngine", byEngine);
    data.put("byComponent", topEntries(byComponent, TOP_COMPONENTS));
    data.put("byComponentNote", "只给问题数最多的前 " + TOP_COMPONENTS + " 个组件；要看某个组件的明细用 "
        + LIST_TOOL + " 的 component 参数");
    data.put("filters", Map.of(
        "severity", severity == null ? "" : severity,
        "status", status == null ? "" : status));
    return ok(STATS_TOOL, data);
  }

  private Map<String, Object> findingsList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail(LIST_TOOL, "缺少必填参数 projectId");
    }
    Long scanTaskId = asLong(args.get("scanTaskId"));
    String severity = text(args.get("severity"));
    String status = text(args.get("status"));
    String engine = lower(text(args.get("engine")));
    String component = lower(text(args.get("component")));
    int limit = limit(args.get("limit"));

    List<FindingDto> findings = findingService.listFindings(projectId, severity, status, scanTaskId);
    List<FindingDto> matched = findings.stream()
        .filter(finding -> matchesEngine(finding, engine))
        .filter(finding -> matchesComponent(finding, component))
        // 最近的在前（id 越大越新），与 scans.recent 同一口径；排序在这里做，避免依赖底层查询顺序
        .sorted(Comparator.comparingLong(FindingDto::id).reversed())
        .toList();
    List<Map<String, Object>> rows = matched.stream().limit(limit).map(CopilotTools::findingRow).toList();
    // 先按 limit 取行，再按长度上限自适应回退：整体 clamp 的失败方式是把整条结果换成
    // 一句"已截断"，模型连命中了什么都看不到；逐行回退至少给出前若干条并说明被缩减了多少。
    List<Map<String, Object>> visible = new ArrayList<>(rows);

    Map<String, Object> filters = new LinkedHashMap<>();
    filters.put("projectId", projectId);
    filters.put("scanTaskId", scanTaskId == null ? "" : scanTaskId);
    filters.put("engine", engine == null ? "" : engine);
    filters.put("component", component == null ? "" : component);
    filters.put("severity", severity == null ? "" : severity);
    filters.put("status", status == null ? "" : status);

    Map<String, Object> data = new LinkedHashMap<>();
    data.put("matched", matched.size());
    data.put("limit", limit);
    data.put("filters", filters);
    data.put("returned", visible.size());
    data.put("findings", visible);
    Map<String, Object> body = ok(LIST_TOOL, data);
    // 自适应回退：撑爆上限时逐行回退，而不是把整条结果置成"已截断"
    while (Boolean.TRUE.equals(body.get("truncated")) && visible.size() > 1) {
      visible.remove(visible.size() - 1);
      data.put("returned", visible.size());
      data.put("findings", visible);
      body = ok(LIST_TOOL, data);
    }
    if (matched.size() > visible.size()) {
      // 不许假装看全：把"还有多少没给"和怎么缩小范围一并说清
      data.put("truncatedNote", "命中 " + matched.size() + " 条，本次只返回最近 " + visible.size()
          + " 条；要缩小范围请加 engine/component/severity/status，或减小 limit 后再查");
      if (visible.size() < rows.size()) {
        data.put("rowsReducedNote", "受单次返回长度上限约束，行数已从 " + rows.size() + " 条缩减到 "
            + visible.size() + " 条");
      }
      body = ok(LIST_TOOL, data);
    }
    return body;
  }

  private Map<String, Object> findingsContext(Map<String, Object> args) {
    Long findingId = asLong(args.get("findingId"));
    if (findingId == null) {
      return fail(CONTEXT_TOOL, "缺少必填参数 findingId");
    }
    FindingDto finding = findingService.getFinding(findingId);
    Map<String, Object> raw = finding.rawJson() == null ? Map.of() : finding.rawJson();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("findingId", finding.id());
    data.put("title", clip(finding.title()));
    data.put("severity", stringOrEmpty(finding.severity()));
    data.put("status", stringOrEmpty(finding.status()));
    data.put("component", stringOrEmpty(finding.componentName())
        + (isBlank(finding.componentVersion()) ? "" : "@" + finding.componentVersion()));
    data.put("projectId", finding.projectId());
    data.put("ruleId", clip(text(raw.get("rule_id"))));
    data.put("description", clip(text(raw.get("description"))));
    data.put("recommendation", clip(text(raw.get("recommendation"))));
    // 与修复建议链路共用同一份「平台口径」（AiService.buildPlatformContext）：
    // 口径只有一份，改一处两边一致，不会慢慢漂移。
    data.put("platformContext", AiService.buildPlatformContext(finding, raw));
    return ok(CONTEXT_TOOL, data);
  }

  private Map<String, Object> checklistSummary(Map<String, Object> args) {
    Long assessmentId = asLong(args.get("assessmentId"));
    if (assessmentId == null) {
      return fail(CHECKLIST_TOOL, "缺少必填参数 assessmentId");
    }
    Map<String, Object> snapshot = assessmentService.summarySnapshot(assessmentId);
    return ok(CHECKLIST_TOOL,
        snapshot == null ? Map.of("assessmentId", assessmentId) : snapshot);
  }

  private Map<String, Object> scansRecent(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail(SCANS_TOOL, "缺少必填参数 projectId");
    }
    int limit = limit(args.get("limit"));
    List<Map<String, Object>> rows = scanService.listTasks().stream()
        .filter(task -> task.projectId() != null && task.projectId().equals(projectId))
        .sorted(Comparator.comparingLong(ScanTaskDto::id).reversed())
        .limit(limit)
        .map(CopilotTools::scanRow)
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("scans", rows);
    return ok(SCANS_TOOL, data);
  }

  // ── 过滤与行构造 ────────────────────────────────────────────────────

  /**
   * 引擎过滤：与结果侧同一口径——来源串形如 {@code a+b}，任一 token 命中即算。
   *
   * @param engine 已小写的引擎名；为空表示不过滤
   */
  private static boolean matchesEngine(FindingDto finding, String engine) {
    if (isBlank(engine)) {
      return true;
    }
    for (String token : engineSources(finding)) {
      if (token.toLowerCase(Locale.ROOT).contains(engine)) {
        return true;
      }
    }
    return false;
  }

  /** 组件过滤：组件名包含即算（忽略大小写），与风险中心"搜索组件"的用法一致。 */
  private static boolean matchesComponent(FindingDto finding, String component) {
    if (isBlank(component)) {
      return true;
    }
    String name = finding.componentName();
    return name != null && name.toLowerCase(Locale.ROOT).contains(component);
  }

  private static Map<String, Object> findingRow(FindingDto finding) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("findingId", finding.id());
    row.put("title", clip(finding.title()));
    row.put("severity", stringOrEmpty(finding.severity()));
    row.put("status", stringOrEmpty(finding.status()));
    row.put("component", stringOrEmpty(finding.componentName())
        + (isBlank(finding.componentVersion()) ? "" : "@" + finding.componentVersion()));
    row.put("engineSources", engineSources(finding));
    return row;
  }

  private static Map<String, Object> scanRow(ScanTaskDto task) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("scanTaskId", task.id());
    row.put("status", task.status());
    row.put("projectName", task.projectName());
    row.put("createdAt", task.createdAt() == null ? "" : task.createdAt().toString());
    return row;
  }

  /** 从原始上报数据里取来源引擎；多引擎命中形如 {@code a+b}，与结果分块同一口径。 */
  private static List<String> engineSources(FindingDto finding) {
    Map<String, Object> raw = finding.rawJson() == null ? Map.of() : finding.rawJson();
    Object extra = raw.get("extra_data");
    if (!(extra instanceof Map<?, ?> map)) {
      return List.of();
    }
    String source = text(map.get("source"));
    if (isBlank(source)) {
      return List.of();
    }
    List<String> tokens = new ArrayList<>();
    for (String part : source.split("\\+")) {
      String token = part.trim();
      if (!token.isEmpty() && !"null".equals(token)) {
        tokens.add(token);
      }
    }
    return List.copyOf(tokens);
  }

  // ── 结果包装：只读、有界、可读 ──────────────────────────────────────

  private Map<String, Object> knowledgeRead(Map<String, Object> args) {
    // 注意先把 null 挡住：text(null) 会得到字符串 "null"（非空），会被当成“取名为 null 的章节”
    Object raw = args.get("section");
    String key = raw == null ? "" : text(raw);
    if (key.isBlank()) {
      return ok(KNOWLEDGE_TOOL, Map.of(
          "sections", new ArrayList<>(knowledge.sections().keySet()),
          "hint", "带 section 参数取该节正文：可用编号（如 5.4）或标题子串"));
    }
    String content = knowledge.section(key);
    if (content.isBlank()) {
      return fail(KNOWLEDGE_TOOL,
          "没有该章节；可用章节：" + String.join("、", knowledge.sections().keySet()));
    }
    return ok(KNOWLEDGE_TOOL, Map.of(
        "section", key, "content", content, "version", knowledge.version()));
  }

  private Map<String, Object> ok(String tool, Object data) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("ok", true);
    body.put("tool", tool);
    body.put("data", data);
    return clamp(body);
  }

  private Map<String, Object> fail(String tool, String reason) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("ok", false);
    body.put("tool", tool == null ? "" : tool.trim());
    body.put("error", reason == null || reason.isBlank() ? "查询失败" : reason);
    return body;
  }

  /** 超长即截断：与其把上下文撑爆，不如让模型知道"要缩小范围"。 */
  private Map<String, Object> clamp(Map<String, Object> body) {
    if (json.write(body).length() <= MAX_CHARS) {
      return body;
    }
    Map<String, Object> trimmed = new LinkedHashMap<>();
    trimmed.put("ok", body.get("ok"));
    trimmed.put("tool", body.get("tool"));
    trimmed.put("truncated", true);
    trimmed.put("error", "结果过大已截断；请缩小查询范围（指定 engine/component/severity/status，或降低 limit）");
    return trimmed;
  }

  private static void bump(Map<String, Integer> counter, String key) {
    String token = isBlank(key) ? "未知" : key.trim();
    counter.merge(token, 1, Integer::sum);
  }

  /** 计数降序、同数按名称升序取前 N（同数顺序必须稳定，否则每次回答的排名都在变）。 */
  private static Map<String, Integer> topEntries(Map<String, Integer> counter, int top) {
    Map<String, Integer> result = new LinkedHashMap<>();
    counter.entrySet().stream()
        .sorted(Map.Entry.<String, Integer>comparingByValue().reversed()
            .thenComparing(Map.Entry.comparingByKey()))
        .limit(top)
        .forEach(entry -> result.put(entry.getKey(), entry.getValue()));
    return result;
  }

  /** 单字段裁剪：超长时保留头部并显式标注，避免模型把截断当成原文结尾。 */
  private static String clip(String value) {
    if (value == null) {
      return "";
    }
    String text = value.trim();
    if (text.length() <= MAX_FIELD_CHARS) {
      return text;
    }
    return text.substring(0, MAX_FIELD_CHARS) + "…（已截断）";
  }

  private static int limit(Object value) {
    Long requested = asLong(value);
    int resolved = requested == null ? DEFAULT_ROWS : requested.intValue();
    return Math.max(1, Math.min(MAX_ROWS, resolved));
  }

  private static Long asLong(Object value) {
    if (value instanceof Number number) {
      return number.longValue();
    }
    String raw = text(value);
    if (isBlank(raw)) {
      return null;
    }
    try {
      return Long.valueOf(raw.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static String text(Object value) {
    return value == null ? null : String.valueOf(value);
  }

  private static String lower(String value) {
    return value == null ? null : value.trim().toLowerCase(Locale.ROOT);
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }

  private static String stringOrEmpty(String value) {
    return value == null ? "" : value;
  }

  private static String readable(RuntimeException e) {
    String message = e.getMessage();
    return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
  }
}
