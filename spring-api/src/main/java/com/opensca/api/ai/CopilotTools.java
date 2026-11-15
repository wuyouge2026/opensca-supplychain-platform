package com.opensca.api.ai;

import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Copilot 的只读查询工具（白名单）。
 *
 * <p>为什么放在 Java、而不是"让模型直接查库或发请求"：这些工具直接复用**带租户过滤**的服务
 * 方法，越权资源按不存在处理（服务层 404），不需要把租户上下文跨服务传递；而模型能自由发起的
 * 查询，恰恰是最容易出越权与越界拉数据的地方。
 *
 * <p>三条硬约束（同样写进系统提示）：
 * <ul>
 *   <li><b>只读</b>：只调查询方法，没有任何写操作；</li>
 *   <li><b>有界</b>：条数上限 {@link #MAX_ROWS}、序列化长度上限 {@link #MAX_CHARS}，超限即截断并说明；</li>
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

  /** 工具清单：渲染进系统提示；名字与参数名是契约，改动要同步提示词与测试。 */
  public static final List<Map<String, Object>> DEFINITIONS = List.of(
      Map.of(
          "name", "findings.stats",
          "args", "projectId（必填）、severity（可选）、status（可选）",
          "desc", "按严重度 / 状态 / 来源引擎聚合某个项目的风险计数"),
      Map.of(
          "name", "checklist.summary",
          "args", "assessmentId（必填）",
          "desc", "某个检查表评估作业的得分、覆盖率、否决门与材料缺口"),
      Map.of(
          "name", "scans.recent",
          "args", "projectId（必填）、limit（可选，默认 5，上限 20）",
          "desc", "某个项目最近的扫描任务及其状态"),
      Map.of(
          "name", "projects.search",
          "args", "keyword（必填：项目名称或编号的任意片段，如 \"ft-01\" 或 \"React\"）",
          "desc", "按名称 / 编号模糊搜索项目，返回 id、名称、编号、状态与所属客户；"
              + "用户只给出项目名称或编号而未给出 projectId 时，必须先用本工具解析出 id"));

  private final FindingService findingService;
  private final ScanService scanService;
  private final ChecklistAssessmentService assessmentService;
  private final ProjectService projectService;
  private final JsonSupport json;

  public CopilotTools(
      FindingService findingService,
      ScanService scanService,
      ChecklistAssessmentService assessmentService,
      ProjectService projectService,
      JsonSupport json) {
    this.findingService = findingService;
    this.scanService = scanService;
    this.assessmentService = assessmentService;
    this.projectService = projectService;
    this.json = json;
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
        case "findings.stats" -> findingsStats(safeArgs);
        case "checklist.summary" -> checklistSummary(safeArgs);
        case "scans.recent" -> scansRecent(safeArgs);
        case "projects.search" -> projectsSearch(safeArgs);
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
      return fail("findings.stats", "缺少必填参数 projectId");
    }
    String severity = text(args.get("severity"));
    String status = text(args.get("status"));
    List<FindingDto> findings = findingService.listFindings(projectId, severity, status);

    Map<String, Integer> bySeverity = new LinkedHashMap<>();
    Map<String, Integer> byStatus = new LinkedHashMap<>();
    Map<String, Integer> byEngine = new LinkedHashMap<>();
    for (FindingDto finding : findings) {
      bump(bySeverity, finding.severity());
      bump(byStatus, finding.status());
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
    data.put("filters", Map.of(
        "severity", severity == null ? "" : severity,
        "status", status == null ? "" : status));
    return ok("findings.stats", data);
  }

  private Map<String, Object> checklistSummary(Map<String, Object> args) {
    Long assessmentId = asLong(args.get("assessmentId"));
    if (assessmentId == null) {
      return fail("checklist.summary", "缺少必填参数 assessmentId");
    }
    Map<String, Object> snapshot = assessmentService.summarySnapshot(assessmentId);
    return ok("checklist.summary",
        snapshot == null ? Map.of("assessmentId", assessmentId) : snapshot);
  }

  private Map<String, Object> projectsSearch(Map<String, Object> args) {
    String keyword = text(args.get("keyword"));
    if (keyword == null || keyword.isBlank()) {
      return fail("projects.search", "缺少必填参数 keyword（项目名称或编号的片段）");
    }
    List<ProjectDto> matched = projectService.searchProjects(keyword, null);
    List<Map<String, Object>> rows = matched.stream()
        .limit(DEFAULT_ROWS * 2)
        .map(p -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", p.id());
          row.put("name", p.name());
          row.put("code", p.code() == null ? "" : p.code());
          row.put("status", p.status() == null ? "" : p.status());
          row.put("supplier", p.supplierName() == null ? "" : p.supplierName());
          row.put("customer", p.customerName() == null ? "" : p.customerName());
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("keyword", keyword);
    data.put("returned", rows.size());
    data.put("matched", matched.size());
    data.put("projects", rows);
    if (rows.isEmpty()) {
      data.put("hint", "未找到匹配项目；可尝试更短的关键词（如编号前缀）或引导用户到项目中心核对名称");
    }
    return ok("projects.search", data);
  }

  private Map<String, Object> scansRecent(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("scans.recent", "缺少必填参数 projectId");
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
    return ok("scans.recent", data);
  }

  // ── 结果包装：只读、有界、可读 ──────────────────────────────────────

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
    trimmed.put("error", "结果过大已截断；请缩小查询范围（指定 severity/status，或降低 limit）");
    return trimmed;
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
    if (source == null || source.isBlank()) {
      return List.of();
    }
    return List.of(source.split("\\+")).stream()
        .map(String::trim)
        .filter(token -> !token.isEmpty() && !"null".equals(token))
        .toList();
  }

  private static void bump(Map<String, Integer> counter, String key) {
    String token = key == null || key.isBlank() ? "未知" : key.trim();
    counter.merge(token, 1, Integer::sum);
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
    if (raw == null || raw.isBlank()) {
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

  private static String readable(RuntimeException e) {
    String message = e.getMessage();
    return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
  }
}
