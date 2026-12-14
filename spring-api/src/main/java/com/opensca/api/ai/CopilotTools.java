package com.opensca.api.ai;

import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.graph.GraphService;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.report.ReportDto;
import com.opensca.api.report.ReportService;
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
          "desc", "按严重度 / 状态 / 来源引擎聚合某个项目的风险计数",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "severity", string("严重度：critical/high/medium/low/info（可选）"),
              "status", string("风险状态（可选，如 OPEN/CONFIRMED/FIXED）")),
              List.of("projectId"))),
      Map.of(
          "name", "checklist.summary",
          "args", "assessmentId（必填）",
          "desc", "某个检查表评估作业的得分、覆盖率、否决门与材料缺口",
          "params", schema(props(
              "assessmentId", integer("检查表评估作业 id")),
              List.of("assessmentId"))),
      Map.of(
          "name", "scans.recent",
          "args", "projectId（必填）、limit（可选，默认 5，上限 20）",
          "desc", "某个项目最近的扫描任务及其状态",
          "params", schema(props(
              "projectId", integer("项目 id"),
              "limit", integer("返回条数（默认 5，上限 20）")),
              List.of("projectId"))),
      Map.of(
          "name", "projects.search",
          "args", "keyword（必填：项目名称或编号的任意片段，如 \"ft-01\" 或 \"React\"）",
          "desc", "按名称 / 编号模糊搜索项目，返回 id、名称、编号、状态与所属客户；"
              + "用户只给出项目名称或编号而未给出 projectId 时，必须先用本工具解析出 id",
          "params", schema(props(
              "keyword", string("项目名称或编号的任意片段，如 \"ft-01\" 或 \"React\"")),
              List.of("keyword"))),
      Map.of(
          "name", "license.policy",
          "args", "licenseId（可选：按许可证 ID 精确过滤，如 MIT、GPL-3.0）",
          "desc", "许可证合规策略清单：每个许可证的处置动作（允许/告警/禁止）、义务与备注；"
              + "回答许可证冲突、传染性、是否可用等问题时用本工具取判定依据",
          "params", schema(props(
              "licenseId", string("按许可证 ID 精确过滤（如 MIT、GPL-3.0）")),
              List.of())),
      Map.of(
          "name", "reports.list",
          "args", "customerId（可选）、scanTaskId（可选）、limit（可选，默认 10，上限 24）",
          "desc", "报告清单：返回报告 id、名称、格式、所属任务与生成时间；"
              + "回答「有哪些报告」「报告在哪下载」类问题时用本工具",
          "params", schema(props(
              "customerId", integer("按客户 id 过滤（可选）"),
              "scanTaskId", integer("按扫描任务 id 过滤（可选）"),
              "limit", integer("返回条数（默认 10，上限 24）")),
              List.of())),
      Map.of(
          "name", "findings.top",
          "args", "projectId（必填）、severity（可选）、limit（可选，默认 10，上限 20）",
          "desc", "某个项目按严重度排序的风险明细（组件名/版本/标题/状态），"
              + "用于回答「最严重的几个问题是什么」；只要计数用 findings.stats",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "severity", string("只取某个严重度（可选，如 high）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of("projectId"))),
      Map.of(
          "name", "scan.diagnose",
          "args", "scanTaskId（必填：扫描任务 id，可由 scans.recent 取得）",
          "desc", "扫描任务诊断：状态、进度、阶段提示、失败原因，并按已知错误模式"
              + "给出可操作的下一步建议；回答「扫描为什么失败 / 卡住了」时用本工具",
          "params", schema(props(
              "scanTaskId", integer("扫描任务 id（可由 scans.recent 取得）")),
              List.of("scanTaskId"))),
      Map.of(
          "name", "supplier.risk",
          "args", "supplier（可选：供应商名关键词）、limit（可选，默认 8，上限 20）",
          "desc", "供应商风险画像：按项目登记的供应商聚合项目数与风险计数（严重度分布）；"
              + "不带 supplier 时列出全部供应商排行，带 supplier 时给该供应商的项目明细",
          "params", schema(props(
              "supplier", string("供应商名关键词（可选；不带则给全量排行）"),
              "limit", integer("返回条数（默认 8，上限 20）")),
              List.of())),
      Map.of(
          "name", "assets.list",
          "args", "customerId（可选）、keyword（可选：组件名/生态/许可证片段）、limit（可选，默认 10，上限 20）",
          "desc", "资产（组件）清单：名称/版本/生态/许可证 + 该组件的漏洞数、严重数、评分；"
              + "按漏洞数倒序，用于回答「哪些组件风险最高」「某组件有哪些版本」",
          "params", schema(props(
              "customerId", integer("按客户 id 过滤（可选）"),
              "keyword", string("组件名 / 生态 / 许可证片段（可选）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of())),
      Map.of(
          "name", "graph.deps",
          "args", "projectId（必填）、component（组件名片段，如 lodash）、depth（可选 1~3，默认 1）",
          "desc", "组件依赖链路：该组件被谁依赖（上游）、它依赖谁（下游）、传递依赖层级；"
              + "回答「谁用了这个组件」「传递依赖有哪些」「哪个是单点依赖」时用本工具",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "component", string("组件名片段（如 lodash）"),
              "depth", integer("依赖层级 1~3（默认 1）")),
              List.of("projectId"))),
      Map.of(
          "name", "review.status",
          "args", "projectId（可选）、limit（可选，默认 10，上限 20）",
          "desc", "复核与整改进展：风险状态分布（待处置/已确认/误报/已修复/不修复）"
              + "与最近的人工整改草稿状态；回答「整改到哪了」「哪些还没复核」时用本工具",
          "params", schema(props(
              "projectId", integer("项目 id（可选；不带则只看整改草稿）"),
              "limit", integer("整改草稿返回条数（默认 10，上限 20）")),
              List.of())));

  private final FindingService findingService;
  private final ScanService scanService;
  private final ChecklistAssessmentService assessmentService;
  private final ProjectService projectService;
  private final LicensePolicyService licensePolicyService;
  private final ReportService reportService;
  private final AssetService assetService;
  private final RemediationDraftService remediationDraftService;
  private final GraphService graphService;
  private final JsonSupport json;

  public CopilotTools(
      FindingService findingService,
      ScanService scanService,
      ChecklistAssessmentService assessmentService,
      ProjectService projectService,
      LicensePolicyService licensePolicyService,
      ReportService reportService,
      AssetService assetService,
      RemediationDraftService remediationDraftService,
      GraphService graphService,
      JsonSupport json) {
    this.findingService = findingService;
    this.scanService = scanService;
    this.assessmentService = assessmentService;
    this.projectService = projectService;
    this.licensePolicyService = licensePolicyService;
    this.reportService = reportService;
    this.assetService = assetService;
    this.remediationDraftService = remediationDraftService;
    this.graphService = graphService;
    this.json = json;
  }

  /** 工具名清单（提示词与错误信息共用）。 */
  public static List<String> names() {
    return DEFINITIONS.stream().map(item -> String.valueOf(item.get("name"))).toList();
  }

  /**
   * 全部工具转成 OpenAI {@code tools} 数组（结构化 tool calling）。
   *
   * <p>名字用 {@link CopilotToolNames#toWire} 换成线上名（OpenAI function name 不允许点号）；
   * 参数用定义里的 {@code params}（JSON Schema 片段）。提示词里的人读文本 {@code args} 保留，
   * 两者的一致性由 {@code CopilotToolsTest} 守着。
   *
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools() {
    return openAiTools(name -> true);
  }

  /**
   * 按许可过滤后转成 OpenAI {@code tools} 数组。
   *
   * <p>过滤谓词与提示词里的工具清单用同一个（{@code CopilotAgents.allows}）：两侧列表一旦分叉，
   * 就会出现「提示里有、tools 里没有」或反过来的情况，模型必然选错。
   *
   * @param allow 工具名（内部点号名）是否下发；null 表示全部
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools(java.util.function.Predicate<String> allow) {
    List<Map<String, Object>> entries = new ArrayList<>();
    for (Map<String, Object> definition : DEFINITIONS) {
      String name = String.valueOf(definition.get("name"));
      if (allow != null && !allow.test(name)) {
        continue;
      }
      Map<String, Object> function = new LinkedHashMap<>();
      function.put("name", CopilotToolNames.toWire(name));
      function.put("description", String.valueOf(definition.get("desc")));
      function.put("parameters", definition.get("params"));
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("type", "function");
      entry.put("function", function);
      entries.add(entry);
    }
    return entries;
  }

  /**
   * 组装一个 JSON Schema object 片段（结构化参数定义）。
   *
   * <p>{@code required} 恒存在（可为空数组）：OpenAI 与 scanner 的 {@code parameters} 校验都接受
   * 它，而缺省时部分网关会拒绝整个工具定义。
   */
  private static Map<String, Object> schema(Map<String, Object> properties, List<String> required) {
    Map<String, Object> schema = new LinkedHashMap<>();
    schema.put("type", "object");
    schema.put("properties", properties);
    schema.put("required", required);
    return schema;
  }

  /** 按「名字, schema, 名字, schema…」成对给出属性表（保持与 {@code args} 文本同序）。 */
  private static Map<String, Object> props(Object... nameThenSchema) {
    Map<String, Object> properties = new LinkedHashMap<>();
    for (int i = 0; i + 1 < nameThenSchema.length; i += 2) {
      properties.put(String.valueOf(nameThenSchema[i]), nameThenSchema[i + 1]);
    }
    return properties;
  }

  private static Map<String, Object> integer(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "integer");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> string(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "string");
    property.put("description", description);
    return property;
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
        case "license.policy" -> licensePolicy(safeArgs);
        case "reports.list" -> reportsList(safeArgs);
        case "findings.top" -> findingsTop(safeArgs);
        case "scan.diagnose" -> scanDiagnose(safeArgs);
        case "supplier.risk" -> supplierRisk(safeArgs);
        case "assets.list" -> assetsList(safeArgs);
        case "review.status" -> reviewStatus(safeArgs);
        case "graph.deps" -> graphDeps(safeArgs);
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
    String keyword = textOrEmpty(args.get("keyword"));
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

  /**
   * 许可证策略清单（合规判定依据）。按 licenseId 可选过滤；
   * 未配置策略时返回空列表 + hint，而不是报错（空态是正常业务状态）。
   */
  private Map<String, Object> licensePolicy(Map<String, Object> args) {
    String wanted = text(args.get("licenseId"));
    List<LicensePolicyService.PolicyRow> all = licensePolicyService.listPolicies();
    List<Map<String, Object>> rows = all.stream()
        .filter(p -> wanted.isEmpty() || wanted.equalsIgnoreCase(p.licenseId()))
        .limit(MAX_ROWS)
        .map(p -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("licenseId", p.licenseId());
          row.put("action", p.action() == null ? "" : p.action().name());
          row.put("obligation", p.obligation());
          row.put("note", p.note());
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("total", all.size());
    data.put("returned", rows.size());
    data.put("policies", rows);
    if (rows.isEmpty()) {
      data.put("hint", wanted.isEmpty()
          ? "许可证策略尚未配置，请到「许可证策略」页维护判定口径"
          : "未找到该许可证的策略：" + wanted);
    }
    return ok("license.policy", data);
  }

  /**
   * 报告清单（可选按客户 / 扫描任务过滤）。
   *
   * <p>租户隔离由 ReportService 内部完成——本工具只做参数收敛与字段裁剪，
   * 不绕过服务层鉴权。
   */
  private Map<String, Object> reportsList(Map<String, Object> args) {
    Long customerId = asLong(args.get("customerId"));
    Long scanTaskId = asLong(args.get("scanTaskId"));
    int limit = limit(args.get("limit"));
    List<ReportDto> reports = reportService.listReports(scanTaskId, customerId);
    List<Map<String, Object>> rows = reports.stream()
        .limit(limit)
        .map(r -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", r.id());
          row.put("name", r.name());
          row.put("format", r.format());
          row.put("scanTaskId", r.scanTaskId());
          row.put("businessTaskId", r.businessTaskId());
          row.put("createdAt", String.valueOf(r.createdAt()));
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("total", reports.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("reports", rows);
    return ok("reports.list", data);
  }

  /**
   * 按严重度取 Top N 风险明细。
   *
   * <p>与 findings.stats 的分工：stats 只给计数（省 token），top 给明细
   * （用户问「最严重的几个是什么」时才用）。排序 critical&gt;high&gt;medium&gt;
   * low&gt;info，同级别按 id 倒序（近期优先）。
   */
  private Map<String, Object> findingsTop(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("findings.top", "缺少必填参数 projectId");
    }
    String severity = text(args.get("severity"));
    int limit = limit(args.get("limit"));
    List<FindingDto> findings = findingService.listFindings(projectId, severity, "");
    List<Map<String, Object>> rows = findings.stream()
        .sorted(Comparator
            .comparingInt((FindingDto f) -> severityRank(f.severity()))
            .thenComparing(Comparator.comparingLong(FindingDto::id).reversed()))
        .limit(limit)
        .map(f -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", f.id());
          row.put("title", f.title());
          row.put("severity", f.severity());
          row.put("componentName", f.componentName());
          row.put("componentVersion", f.componentVersion());
          row.put("status", f.status());
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("total", findings.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("findings", rows);
    return ok("findings.top", data);
  }

  /**
   * 扫描任务诊断：状态 + 进度 + 阶段提示 + 失败原因 + 可操作建议。
   *
   * <p>为什么有独立工具而不是复用 scans.recent：recent 只回状态（列表场景省
   * token），诊断需要 errorMessage / progress / stageMessage 全量字段，且要
   * 按错误模式给出下一步——这些逻辑集中在这里，助手只负责转述。
   */
  private Map<String, Object> scanDiagnose(Map<String, Object> args) {
    Long scanTaskId = asLong(args.get("scanTaskId"));
    if (scanTaskId == null) {
      return fail("scan.diagnose", "缺少必填参数 scanTaskId（可先用 scans.recent 取任务 id）");
    }
    ScanTaskDto task;
    try {
      task = scanService.getTask(scanTaskId);
    } catch (RuntimeException e) {
      // 越权/不存在都走这里：不向模型泄露「存在但不是你的」这类信息
      return fail("scan.diagnose", "未找到可访问的扫描任务：" + scanTaskId);
    }
    if (task == null) {
      return fail("scan.diagnose", "未找到可访问的扫描任务：" + scanTaskId);
    }

    String status = task.status() == null ? "" : task.status();
    String errorMessage = task.errorMessage() == null ? "" : task.errorMessage();
    String stage = "";
    if (task.summary() != null && task.summary().get("stageMessage") != null) {
      stage = String.valueOf(task.summary().get("stageMessage"));
    }

    Map<String, Object> data = new LinkedHashMap<>();
    data.put("scanTaskId", task.id());
    data.put("projectName", task.projectName());
    data.put("status", status);
    data.put("progress", task.progress());
    if (!stage.isEmpty()) {
      data.put("stageMessage", stage);
    }
    if (!errorMessage.isEmpty()) {
      data.put("errorMessage", errorMessage);
    }
    data.put("hint", diagnoseHint(status, errorMessage));

    // 已完成的任务顺带说明产物是否齐备（用户常问「扫完了但没报告」）
    if ("COMPLETED".equals(status)) {
      boolean hasReports = task.reportObjectKeys() != null && !task.reportObjectKeys().isEmpty();
      data.put("reportsReady", hasReports);
      if (!hasReports) {
        data.put("hint", "任务已完成但未生成报告文件；可到扫描详情页点「查看结果」，"
            + "若仍为空建议重新发起扫描");
      }
    }
    return ok("scan.diagnose", data);
  }

  /**
   * 按已知失败模式给出可操作的下一步。
   *
   * <p>这些模式来自 2026-12-09 的 FAILED 任务归因（8 个任务 4 类根因），
   * 是运维实际处理路径，不是凭空推测——助手照此转述即可，避免给出「请检查网络」
   * 这类无信息量的建议。
   */
  private static String diagnoseHint(String status, String errorMessage) {
    String lower = errorMessage.toLowerCase(Locale.ROOT);
    if ("RUNNING".equals(status) || "QUEUED".equals(status) || "CREATED".equals(status)) {
      return "任务尚未结束，进度以 progress 为准；超过 30 分钟无进展会被自动标记失败";
    }
    if (errorMessage.isEmpty()) {
      if ("FAILED".equals(status)) {
        return "任务失败但未记录原因（引擎中断或进程被杀）：建议重新发起扫描；"
            + "若反复失败，请运维查看扫描服务与 worker 日志";
      }
      return "任务状态正常，无失败信息";
    }
    if (lower.contains("长时间无进展") || lower.contains("超时")) {
      return "超时保护触发：输入体积过大或引擎耗时过长。建议拆分制品/缩小扫描范围后重试，"
          + "或联系运维调整超时阈值";
    }
    if (lower.contains("不在允许的工具目录内")) {
      return "引擎路径未通过白名单校验：到「系统设置 → 工具与引擎」核对对应引擎的路径配置，"
          + "确认容器内实际路径与配置一致后重试";
    }
    if (lower.contains("nosuchkey") || lower.contains("object does not exist")) {
      return "输入制品在对象存储中不存在：文件可能已被清理或上传中断。请重新上传再发起扫描";
    }
    if (lower.contains("traceback") || lower.contains("runtime_mode")
        || lower.contains("cannot access local variable")) {
      return "扫描引擎内部错误：属平台缺陷而非用户操作问题。建议把这个任务 id 报给平台维护方，"
          + "附上错误信息；同时可尝试裁剪输入后重新扫描";
    }
    if (lower.contains("拒绝请求") || lower.contains("bad_request")) {
      return "扫描服务拒绝了请求参数：核对扫描表单里的引擎开关与路径配置是否合法";
    }
    return "任务失败，原因见 errorMessage；可先重试一次，仍失败则把该任务 id 与错误信息报给维护方";
  }

  /**
   * 供应商风险画像。
   *
   * <p>为什么按项目聚合而不是查 supplier 表：supplier 表当前为空（供应商信息
   * 实际登记在 project.supplier_name），查表只会得到空结果误导用户。按项目
   * 维度聚合才能反映真实数据。
   *
   * <p>不带 supplier 参数时给排行榜（各供应商项目数）；带参数时给该供应商的
   * 项目明细与风险严重度分布——两种问法（「哪些供应商风险高」/「某供应商怎么样」）
   * 都能答，且后者需要项目级取数才能拿到严重度。
   */
  private Map<String, Object> supplierRisk(Map<String, Object> args) {
    String wanted = textOrEmpty(args.get("supplier"));
    int limit = limit(args.get("limit"));
    List<ProjectDto> projects = projectService.listProjects(null);

    // 按供应商名分组（空名归入「未登记供应商」）
    Map<String, List<ProjectDto>> bySupplier = new LinkedHashMap<>();
    for (ProjectDto p : projects) {
      String key = p.supplierName() == null || p.supplierName().isBlank()
          ? "未登记供应商" : p.supplierName().trim();
      bySupplier.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
    }

    Map<String, Object> data = new LinkedHashMap<>();
    if (wanted.isEmpty()) {
      // 排行榜：供应商 → 项目数（按项目数倒序）
      List<Map<String, Object>> ranking = bySupplier.entrySet().stream()
          .sorted((a, b) -> Integer.compare(b.getValue().size(), a.getValue().size()))
          .limit(limit)
          .map(e -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("supplier", e.getKey());
            row.put("projectCount", e.getValue().size());
            row.put("projects", e.getValue().stream().map(ProjectDto::name).limit(5).toList());
            return row;
          })
          .toList();
      data.put("total", bySupplier.size());
      data.put("returned", ranking.size());
      data.put("suppliers", ranking);
      return ok("supplier.risk", data);
    }

    // 指定供应商：项目 + 逐项目严重度分布（项目数有界，最多 MAX_ROWS 个）
    List<ProjectDto> matched = bySupplier.entrySet().stream()
        .filter(e -> e.getKey().toLowerCase(Locale.ROOT).contains(wanted.toLowerCase(Locale.ROOT)))
        .flatMap(e -> e.getValue().stream())
        .limit(MAX_ROWS)
        .toList();
    List<Map<String, Object>> rows = new ArrayList<>();
    for (ProjectDto p : matched) {
      Map<String, Integer> bySeverity = new LinkedHashMap<>();
      List<FindingDto> findings = findingService.listFindings(p.id(), null, null);
      for (FindingDto finding : findings) {
        bump(bySeverity, finding.severity());
      }
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("projectId", p.id());
      row.put("projectName", p.name());
      row.put("supplier", p.supplierName());
      row.put("findingCount", findings.size());
      row.put("bySeverity", bySeverity);
      rows.add(row);
    }
    data.put("supplier", wanted);
    data.put("matchedProjects", matched.size());
    data.put("projects", rows);
    if (rows.isEmpty()) {
      data.put("hint", "未找到供应商名包含「" + wanted + "」的项目；可用无参调用查看供应商排行榜");
    }
    return ok("supplier.risk", data);
  }

  /**
   * 资产（组件）清单，按漏洞数倒序。
   *
   * <p>AssetDto 自带 vulns/critical/score（扫描后同步的聚合值），因此不需要
   * 再查 finding——这也是「哪些组件风险最高」能一次回答的原因。
   */
  private Map<String, Object> assetsList(Map<String, Object> args) {
    Long customerId = asLong(args.get("customerId"));
    String keyword = textOrEmpty(args.get("keyword"));
    int limit = limit(args.get("limit"));
    List<AssetDto> assets = assetService.listAssets(customerId);

    List<AssetDto> filtered = assets.stream()
        .filter(a -> keyword.isEmpty() || String.valueOf(a.name()).toLowerCase(Locale.ROOT).contains(keyword.toLowerCase(Locale.ROOT))
            || String.valueOf(a.ecosystem()).toLowerCase(Locale.ROOT).contains(keyword.toLowerCase(Locale.ROOT))
            || String.valueOf(a.license()).toLowerCase(Locale.ROOT).contains(keyword.toLowerCase(Locale.ROOT)))
        .sorted(Comparator.comparingInt(AssetDto::vulns).reversed())
        .limit(limit)
        .toList();

    List<Map<String, Object>> rows = filtered.stream().map(a -> {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("assetId", a.id());
      row.put("name", a.name());
      row.put("version", a.version());
      row.put("ecosystem", a.ecosystem());
      row.put("license", a.license());
      row.put("vulns", a.vulns());
      row.put("critical", a.critical());
      row.put("score", a.score());
      row.put("projectId", a.projectId());
      return row;
    }).toList();

    Map<String, Object> data = new LinkedHashMap<>();
    data.put("total", assets.size());
    data.put("matched", filtered.size());
    data.put("returned", rows.size());
    data.put("assets", rows);
    if (rows.isEmpty()) {
      data.put("hint", keyword.isEmpty()
          ? "当前视角下没有资产记录；先发起扫描后组件会自动同步进资产中心"
          : "没有名称/生态/许可证匹配「" + keyword + "」的资产");
    }
    return ok("assets.list", data);
  }

  /**
   * 复核与整改进展。
   *
   * <p>两部分：风险状态分布（哪些还没复核、哪些已修复）与整改草稿列表
   * （人工写的整改方案，含状态）。整改草稿功能未启用时降级为只返回状态分布
   * ——不因为一个可选能力缺失让整个问题答不出来。
   */
  private Map<String, Object> reviewStatus(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    int limit = limit(args.get("limit"));

    Map<String, Object> data = new LinkedHashMap<>();
    if (projectId != null) {
      Map<String, Integer> byStatus = new LinkedHashMap<>();
      List<FindingDto> findings = findingService.listFindings(projectId, null, null);
      for (FindingDto finding : findings) {
        bump(byStatus, finding.status());
      }
      int pending = byStatus.getOrDefault("OPEN", 0);
      data.put("projectId", projectId);
      data.put("total", findings.size());
      data.put("byStatus", byStatus);
      data.put("pendingReview", pending);
      data.put("hint", pending > 0
          ? "还有 " + pending + " 条风险未复核：到「风险中心」逐条确认/误报/已修复，再发起复测"
          : "该项目的风险都已处置完毕");
    }

    // 整改草稿（可选能力：未启用时不阻断整轮回答）
    try {
      List<Map<String, Object>> drafts = remediationDraftService.listDrafts(null, limit);
      data.put("draftCount", drafts.size());
      data.put("drafts", drafts.stream().limit(limit).toList());
    } catch (RuntimeException e) {
      data.put("draftAvailable", false);
      data.put("draftNote", "整改草稿功能未启用或不可用（不影响风险状态分布）");
    }
    return ok("review.status", data);
  }

  /**
   * 组件依赖链路（供应链视角的核心能力：这个组件在依赖树的什么位置）。
   *
   * <p>与 assets.list 的分工：assets 答「有哪些组件/漏洞多少」，graph.deps 答
   * 「它被谁依赖、依赖谁」——后者是供应链风险传染路径判断的依据。
   */
  private Map<String, Object> graphDeps(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("graph.deps", "缺少必填参数 projectId（可先用 projects.search 解析）");
    }
    String component = textOrEmpty(args.get("component"));
    Long depthArg = asLong(args.get("depth"));
    int depth = depthArg == null ? 1 : depthArg.intValue();
    try {
      return ok("graph.deps",
          graphService.componentDependencies(projectId, component, depth));
    } catch (RuntimeException e) {
      // 越权/不存在/无拓扑数据都由此收敛为可读原因
      return fail("graph.deps", readable(e));
    }
  }

  /** 严重度排序权重（数值越小越严重）。未知值排在最后。 */
  private static int severityRank(String severity) {
    String key = severity == null ? "" : severity.trim().toLowerCase(Locale.ROOT);
    return switch (key) {
      case "critical" -> 0;
      case "high" -> 1;
      case "medium" -> 2;
      case "low" -> 3;
      case "info" -> 4;
      default -> 5;
    };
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

  /**
   * 取字符串参数，缺失时返回空串。
   *
   * <p>为什么需要：{@link #text} 对 null 返回 null（把「未提供」与「空串」区分开
   * 给服务层判断），但工具内部做 isEmpty 判断前必须保证非 null——直接对 null
   * 调 isEmpty 会被 execute 的 catch 转成一条失败，用户看到的是「工具执行失败」
   * 而不是正常结果。
   */
  private static String textOrEmpty(Object value) {
    String raw = text(value);
    return raw == null ? "" : raw.trim();
  }

  private static String readable(RuntimeException e) {
    String message = e.getMessage();
    return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
  }
}
