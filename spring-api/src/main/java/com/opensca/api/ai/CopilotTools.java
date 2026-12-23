package com.opensca.api.ai;

import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.compliance.ComplianceService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.evidence.EvidenceService;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectExceptionService;
import com.opensca.api.graph.GraphService;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.project.ProjectStageService;
import com.opensca.api.report.ReportDto;
import com.opensca.api.report.ReportService;
import com.opensca.api.scan.RecentUploadDto;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.score.ProjectRiskScoreDto;
import com.opensca.api.score.ProjectRiskScoreHistoryDto;
import com.opensca.api.score.ProjectRiskScoreService;
import com.opensca.api.sbom.SbomDto;
import com.opensca.api.sbom.SbomService;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriUtils;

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
          "name", "scans.recentUploads",
          "args", "projectId（可选）、q（可选：文件名片段）",
          "desc", "列出已上传到对象存储、可直接再次发起扫描的制品（含 objectKey/项目/上次扫描状态）；"
              + "用户引用历史制品重扫时先用本工具查 objectKey",
          "params", schema(props(
              "projectId", integer("项目 id（可选；不带则列当前租户全部项目的上传制品）"),
              "q", string("文件名片段过滤（可选，大小写不敏感）")),
              List.of())),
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
          "args", "customerId（可选）、projectId（可选）、keyword（可选：组件名/生态/许可证片段）、limit（可选，默认 10，上限 20）",
          "desc", "资产（组件）清单：名称/版本/生态/许可证 + 该组件的漏洞数、严重数、评分；"
              + "按漏洞数倒序，行内含 assetId（可接 findings.byAsset 查该资产的风险明细）；"
              + "用于回答「哪些组件风险最高」「某组件有哪些版本」",
          "params", schema(props(
              "customerId", integer("按客户 id 过滤（可选）"),
              "projectId", integer("按项目 id 过滤（可选）"),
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
              List.of())),
      Map.of(
          "name", "compliance.baselines",
          "args", "无参数",
          "desc", "可选合规基线清单（id/名称/描述）：compliance.controls 与 compliance.check "
              + "的 baseline 取值先从这里确认，不要凭空猜基线 id",
          "params", schema(props(), List.of())),
      Map.of(
          "name", "compliance.controls",
          "args", "baseline（可选：基线 id，缺省为等保通用基线）、limit（可选，默认 20，上限 71）",
          "desc", "某合规基线的控制项清单（id/名称/严重度/状态/说明）：回答「这条基线查什么」"
              + "时用本工具；约 61 条控制项无扫描器自动映射，状态「未覆盖」属预期设计而非数据缺失",
          "params", schema(props(
              "baseline", string("基线 id（可由 compliance.baselines 查得；缺省 dengbao_general）"),
              "limit", integer("返回条数（默认 20，上限 71）")),
              List.of())),
      Map.of(
          "name", "compliance.check",
          "args", "scanTaskId（必填：本平台扫描任务 id，可由 scans.recent 取得）、baseline（可选：基线 id）",
          "desc", "对某次扫描执行合规检查：按基线逐项判定并返回符合/不符合/未覆盖结果；"
              + "判定读持久化发现，历史扫描同样可用",
          "params", schema(props(
              "scanTaskId", integer("本平台扫描任务 id（可由 scans.recent 取得）"),
              "baseline", string("基线 id（可由 compliance.baselines 查得；缺省用扫描服务默认）")),
              List.of("scanTaskId"))),
      Map.of(
          "name", "risk.score",
          "args", "projectId（必填）",
          "desc", "项目统一风险评分：0-100 分（越大越危险）、等级、评分依据（BOTH/TECHNICAL_ONLY/"
              + "MANAGEMENT_ONLY/NONE）与技术（发现加权）、管理（检查表得分率反转）两维度分解；"
              + "回答「这个项目风险多大」用本工具",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）")),
              List.of("projectId"))),
      Map.of(
          "name", "risk.scoreHistory",
          "args", "projectId（必填）、limit（可选，默认 10，上限 200）",
          "desc", "项目统一风险评分的历史趋势（最近 N 次评分快照，时间倒序）；"
              + "回答「风险在变好还是变坏」「整改有没有效果」用本工具",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "limit", integer("返回快照条数（默认 10，上限 200）")),
              List.of("projectId"))),
      Map.of(
          "name", "sbom.list",
          "args", "projectId（可选）、limit（可选，默认 10，上限 20）",
          "desc", "SBOM 记录清单：id、格式、组件数、风险等级、所属项目与生成时间；"
              + "回答「有没有 SBOM」「SBOM 是什么格式」时用本工具",
          "params", schema(props(
              "projectId", integer("按项目 id 过滤（可选）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of())),
      Map.of(
          "name", "evidence.list",
          "args", "projectId（可选）、limit（可选，默认 10，上限 20）",
          "desc", "证据清单：按项目汇总已产出的报告与 SBOM（数量 + 最新时间 + 样例）；"
              + "不带 projectId 时列最近有证据的项目；回答「证据齐不齐」「能不能交付」用本工具",
          "params", schema(props(
              "projectId", integer("按项目 id 过滤（可选）"),
              "limit", integer("返回项目数（默认 10，上限 20）")),
              List.of())),
      Map.of(
          "name", "remediation.list",
          "args", "projectId（可选）、status（可选：DRAFT/APPROVED/REJECTED/SUPERSEDED）、limit（可选，默认 10，上限 20）",
          "desc", "AI 修复建议草稿清单（仅本人可见）：组件/严重度/标题/状态，可按状态过滤；"
              + "回答「修复建议写了哪些」「草稿采纳了没有」用本工具",
          "params", schema(props(
              "projectId", integer("按项目 id 过滤（可选）"),
              "status", string("草稿状态过滤（可选：DRAFT/APPROVED/REJECTED/SUPERSEDED）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of())),
      Map.of(
          "name", "findings.byAsset",
          "args", "assetId（可选：资产 id，可由 assets.list 取得）、projectId（可选）、componentName（可选：组件名片段）",
          "desc", "某个资产（组件）关联的风险明细：优先传 assetId（由 assets.list 取得，比按组件名"
              + "过滤更准）；没有 assetId 时改传 projectId+componentName 组合",
          "params", schema(props(
              "assetId", integer("资产 id（可由 assets.list 取得）"),
              "projectId", integer("项目 id（与 componentName 搭配，替代 assetId）"),
              "componentName", string("组件名片段（与 projectId 搭配，替代 assetId）")),
              List.of())),
      Map.of(
          "name", "stages.list",
          "args", "projectId（必填）、limit（可选，默认 10，上限 20）",
          "desc", "某项目七阶段评估编排的状态与门禁结果：各阶段状态/数据摘要/回环标记（reopened）；"
              + "回答『评估走到哪一步』『哪个阶段被门禁卡住』『要不要补证据』用本工具",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of("projectId"))),
      Map.of(
          "name", "exceptions.list",
          "args", "projectId（必填）、limit（可选，默认 10，上限 20）",
          "desc", "某项目的例外审批清单（对应发现/风险级别/原因/补偿措施/审批人/有效期/状态，ACTIVE 在前）："
              + "回答『有哪些例外豁免』『例外的有效期到什么时候』用本工具；"
              + "本工具只读，起草例外提案用 exception.create 动作（管理员确认执行有效，非管理员引导找管理员）",
          "params", schema(props(
              "projectId", integer("项目 id（可由 projects.search 解析）"),
              "limit", integer("返回条数（默认 10，上限 20）")),
              List.of("projectId"))),
      Map.of(
          "name", "skill",
          "args", "name（必填：技能名，如 dengbao-baseline-guide）",
          "desc", "加载一个技能的完整操作手册（正文 + 分节 + 附件清单）：系统提示里的"
              + "「可用技能」目录只给了一行摘要，需要详细步骤时先用本工具加载再按指令执行",
          "params", schema(props(
              "name", string("技能名（系统提示技能目录里列出的名字）")),
              List.of("name"))),
      Map.of(
          "name", "skill.script",
          "args", "skill（必填：技能名）、script（必填：scripts/ 目录下的脚本相对路径）、args（可选：传给脚本的参数列表）",
          "desc", "执行某技能自带的诊断脚本（.py/.ps1/.sh/.bat/.cmd）：脚本在服务端沙箱内运行"
              + "（120s 超时、输出截断、环境变量白名单、并发上限 2），结果回灌供分析；"
              + "只运行技能目录里的脚本，不接受任意路径",
          "params", schema(props(
              "skill", string("技能名"),
              "script", string("scripts/ 目录下的脚本相对路径（如 scripts/check_env.py）"),
              "args", array("传给脚本的参数（可选，字符串数组）")),
              List.of("skill", "script"))));

  private final FindingService findingService;
  private final ScanService scanService;
  private final ChecklistAssessmentService assessmentService;
  private final ProjectService projectService;
  private final LicensePolicyService licensePolicyService;
  private final ReportService reportService;
  private final AssetService assetService;
  private final RemediationDraftService remediationDraftService;
  private final GraphService graphService;
  private final ScannerBusinessClient scanner;
  private final ComplianceService complianceService;
  private final ProjectRiskScoreService riskScoreService;
  private final EvidenceService evidenceService;
  private final SbomService sbomService;
  private final ProjectStageService projectStageService;
  private final ProjectExceptionService projectExceptionService;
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
      ScannerBusinessClient scanner,
      ComplianceService complianceService,
      ProjectRiskScoreService riskScoreService,
      EvidenceService evidenceService,
      SbomService sbomService,
      ProjectStageService projectStageService,
      ProjectExceptionService projectExceptionService,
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
    this.scanner = scanner;
    this.complianceService = complianceService;
    this.riskScoreService = riskScoreService;
    this.evidenceService = evidenceService;
    this.sbomService = sbomService;
    this.projectStageService = projectStageService;
    this.projectExceptionService = projectExceptionService;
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

  /** 字符串数组参数（{@code skill_script} 的 args）。 */
  private static Map<String, Object> array(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "array");
    property.put("description", description);
    property.put("items", Map.of("type", "string"));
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
        case "scans.recentUploads" -> scansRecentUploads(safeArgs);
        case "projects.search" -> projectsSearch(safeArgs);
        case "license.policy" -> licensePolicy(safeArgs);
        case "reports.list" -> reportsList(safeArgs);
        case "findings.top" -> findingsTop(safeArgs);
        case "scan.diagnose" -> scanDiagnose(safeArgs);
        case "supplier.risk" -> supplierRisk(safeArgs);
        case "assets.list" -> assetsList(safeArgs);
        case "review.status" -> reviewStatus(safeArgs);
        case "graph.deps" -> graphDeps(safeArgs);
        case "compliance.baselines" -> complianceBaselines(safeArgs);
        case "compliance.controls" -> complianceControls(safeArgs);
        case "compliance.check" -> complianceCheck(safeArgs);
        case "risk.score" -> riskScore(safeArgs);
        case "risk.scoreHistory" -> riskScoreHistory(safeArgs);
        case "sbom.list" -> sbomList(safeArgs);
        case "evidence.list" -> evidenceList(safeArgs);
        case "remediation.list" -> remediationList(safeArgs);
        case "findings.byAsset" -> findingsByAsset(safeArgs);
        case "stages.list" -> stagesList(safeArgs);
        case "exceptions.list" -> exceptionsList(safeArgs);
        case "skill" -> skillTool(safeArgs);
        case "skill.script" -> skillScriptTool(safeArgs);
        default -> fail(tool, "未知工具；可用：" + String.join("、", names()));
      };
    } catch (RuntimeException e) {
      return fail(tool, readable(e));
    }
  }

  // ── 工具实现 ────────────────────────────────────────────────────────

  /**
   * 技能协作者（渐进式披露）：由 {@code CopilotService} 构造后注入（setter，
   * 不改本类 15 参构造器）。
   *
   * <p>为什么是可选注而不是构造依赖：CopilotTools 是 24 个只读查询工具的家（含
   * stages.list / exceptions.list，2026-12-19），技能机制是批次后加的横切面；把它做成
   * 可空协作者（setter，不改本类 17 参构造器），所有既有测试（mock CopilotTools 的）不受影响，
   * 未注入时工具返回「不可用」而不是 NPE。
   */
  private CopilotSkillService skillService;
  private CopilotSkillStats skillStats;
  private CopilotSkillScriptRunner skillScriptRunner;

  /** 注入技能协作者（CopilotService 在装配时调用；测试可单独注入）。 */
  public void setSkillCollaborators(CopilotSkillService skillService,
      CopilotSkillScriptRunner skillScriptRunner, CopilotSkillStats skillStats) {
    this.skillService = skillService;
    this.skillScriptRunner = skillScriptRunner;
    this.skillStats = skillStats;
  }

  /** {@code skill} 工具：返回完整技能包（manifest/正文/分节/文件清单），并记统计。 */
  private Map<String, Object> skillTool(Map<String, Object> args) {
    String name = textOrEmpty(args.get("name"));
    if (name.isEmpty()) {
      return fail("skill", "缺少必填参数 name（技能名，见系统提示的可用技能目录）");
    }
    if (skillService == null) {
      return fail("skill", "技能机制未装配，请联系管理员检查部署");
    }
    try {
      Map<String, Object> full = skillService.get(name);
      if (skillStats != null) {
        skillStats.touch(name, true);
      }
      return ok("skill", full);
    } catch (com.opensca.api.common.NotFoundException ex) {
      if (skillStats != null) {
        skillStats.touch(name, false);
      }
      return fail("skill", ex.getMessage() == null ? "技能不存在" : ex.getMessage());
    } catch (IllegalArgumentException ex) {
      if (skillStats != null) {
        skillStats.touch(name, false);
      }
      return fail("skill", ex.getMessage());
    }
  }

  /** {@code skill_script} 工具：委托脚本执行器（闸门在执行器内）。 */
  private Map<String, Object> skillScriptTool(Map<String, Object> args) {
    String skill = textOrEmpty(args.get("skill"));
    String script = textOrEmpty(args.get("script"));
    if (skill.isEmpty()) {
      return fail("skill_script", "缺少必填参数 skill（技能名）");
    }
    if (script.isEmpty()) {
      return fail("skill_script", "缺少必填参数 script（scripts/ 目录下的脚本相对路径）");
    }
    if (skillScriptRunner == null) {
      return fail("skill_script", "技能脚本执行器未装配，请联系管理员检查部署");
    }
    List<String> scriptArgs = new ArrayList<>();
    Object rawArgs = args.get("args");
    if (rawArgs instanceof List<?> list) {
      for (Object item : list) {
        if (item != null) {
          scriptArgs.add(String.valueOf(item));
        }
      }
    } else if (rawArgs instanceof String value && !value.isBlank()) {
      scriptArgs.add(value.trim());
    }
    Map<String, Object> result = skillScriptRunner.execute(skill, script, scriptArgs);
    Map<String, Object> wrapped = new LinkedHashMap<>();
    wrapped.putAll(result);
    wrapped.put("tool", "skill.script");
    return wrapped;
  }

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
   * {@code scans.recentUploads}（历史制品重扫，2026-12-18）：最近上传过的可用制品清单。
   *
   * <p>为什么直接复用 {@link ScanService#recentUploads}（与 {@code GET /api/scans/recent-uploads}
   * 同一条服务路径）而不是另写查询：租户过滤（{@code tenant_id = 当前会话租户}）在服务层完成，
   * Copilot 通道自带 TenantContext，绕过它等于绕过租户隔离。去重口径（同一 objectKey 一行、
   * 保留最新一次扫描）与上限 20 都是服务层契约，工具只做参数收敛与行裁剪。
   *
   * <p>为什么行内不回传 {@code lastScanTaskId}：本工具的唯一用途是「为重扫提案取 objectKey」，
   * 任务 id 是 scans.recent/scan.diagnose 的取数路径——省掉它，每行少一个字段，20 行的
   * 上下文成本更低。行里必须保留 objectKey 原文：模型要逐字引用它生成 scan.create.upload
   * 提案，禁止拼造的约束靠「键只来自本工具结果」兑现。
   */
  private Map<String, Object> scansRecentUploads(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    String q = text(args.get("q"));
    List<RecentUploadDto> uploads = scanService.recentUploads(projectId, q);
    List<Map<String, Object>> rows = uploads.stream()
        .limit(MAX_ROWS)
        .map(u -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("objectKey", u.objectKey());
          row.put("fileName", u.fileName() == null ? "" : u.fileName());
          row.put("projectId", u.projectId());
          row.put("projectName", u.projectName() == null ? "" : u.projectName());
          row.put("lastScanStatus", u.lastScanStatus() == null ? "" : u.lastScanStatus());
          row.put("uploadedAt", String.valueOf(u.uploadedAt()));
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("items", rows);
    data.put("count", rows.size());
    if (rows.isEmpty()) {
      data.put("hint", "没有匹配的历史制品；请用户点输入框左侧 📎 重新上传后说「请评估我刚上传的制品」");
    }
    return ok("scans.recentUploads", data);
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
      return "任务尚未结束，进度以 progress 为准；超过 70 分钟无进展会被自动标记失败";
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
    Long projectId = asLong(args.get("projectId"));
    String keyword = textOrEmpty(args.get("keyword"));
    int limit = limit(args.get("limit"));
    List<AssetDto> assets = assetService.listAssets(customerId);

    List<AssetDto> filtered = assets.stream()
        .filter(a -> projectId == null || projectId.equals(a.projectId()))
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
      // 未关闭口径：CONFIRMED（已确认漏洞）仍是开放风险，不能因为 pendingReview=0
      // 就向用户宣称“都已处置完毕”。已关闭集合复用 FindingService.RESOLVED_STATUSES。
      int unresolved = (int) findings.stream()
          .map(f -> f.status() == null ? "" : f.status().trim().toUpperCase(Locale.ROOT))
          .filter(status -> !FindingService.RESOLVED_STATUSES.contains(status))
          .count();
      data.put("projectId", projectId);
      data.put("total", findings.size());
      data.put("byStatus", byStatus);
      data.put("pendingReview", pending);
      data.put("unresolved", unresolved);
      data.put("hint", pending > 0
          ? "还有 " + pending + " 条风险未复核：到「风险中心」逐条确认/误报/已修复，再发起复测"
          : unresolved > 0
              ? "还有 " + unresolved + " 条风险未关闭（已确认/复测中等），请到「风险中心」推进整改与复测"
              : "该项目的风险都已关闭（已修复/误报/不修复）");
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

  // ── 安全作业扩展工具（批次 ①，全部只读）─────────────────────────────

  /**
   * 可选合规基线清单。原样代理扫描服务（静态定义，不含租户数据）；
   * 上游不可用时经 execute 统一转成可读失败。
   */
  private Map<String, Object> complianceBaselines(Map<String, Object> args) {
    List<Map<String, Object>> baselines = scanner.getList("/compliance/baselines");
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("total", baselines.size());
    data.put("returned", Math.min(baselines.size(), MAX_ROWS));
    data.put("baselines", baselines.stream().limit(MAX_ROWS).toList());
    return ok("compliance.baselines", data);
  }

  /**
   * 某基线的控制项清单（代理扫描服务，条数截断）。
   *
   * <p>为什么不逐字段裁剪：控制项的形状由扫描服务定义（不同基线字段有差异），
   * 原样透传 + 条数/长度截断最不容易把上游新字段丢掉。
   */
  private Map<String, Object> complianceControls(Map<String, Object> args) {
    String baseline = textOrEmpty(args.get("baseline"));
    String effective = baseline.isEmpty() ? DEFAULT_COMPLIANCE_BASELINE : baseline;
    int limit = controlLimit(args.get("limit"));
    List<Map<String, Object>> controls =
        scanner.getList("/compliance/controls?baseline="
            + UriUtils.encodeQueryParam(effective, StandardCharsets.UTF_8));
    List<Map<String, Object>> rows = controls.stream().limit(limit).toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("baseline", effective);
    data.put("total", controls.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("controls", rows);
    data.put("note", "约 " + UNMAPPED_CONTROLS + " 条控制项无扫描器自动映射，"
        + "状态「未覆盖」属预期设计，不代表扫描遗漏");
    return ok("compliance.controls", data);
  }

  /**
   * 对某次扫描执行合规检查（与 ComplianceController.check 同一条取数路径）。
   *
   * <p>复用 Spring 侧持久化路径：{@link ComplianceService#findingsPayloadForTenant} 先按
   * 租户校验任务再读持久化 finding（历史扫描也能判定），baseline 透传给扫描服务
   * （别名如 dbll→dbll_v2、未知基线的 400 都由上游按既有口径处理）。任务跨租户/不存在
   * 时服务层抛 NotFoundException → execute 统一转 ok=false，不泄露存在性。
   */
  private Map<String, Object> complianceCheck(Map<String, Object> args) {
    Long scanTaskId = asLong(args.get("scanTaskId"));
    if (scanTaskId == null) {
      return fail("compliance.check", "缺少必填参数 scanTaskId（可先用 scans.recent 取任务 id）");
    }
    String baseline = textOrEmpty(args.get("baseline"));
    Map<String, Object> payload = complianceService.findingsPayloadForTenant(scanTaskId);
    if (!baseline.isEmpty()) {
      payload.put("baseline", baseline);
    }
    Map<String, Object> result = scanner.postMap("/compliance/check-findings", payload);
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("scanTaskId", scanTaskId);
    data.put("baseline", baseline);
    data.put("result", result);
    return ok("compliance.check", data);
  }

  /** 项目统一风险评分（复用 {@link ProjectRiskScoreService}，租户校验在服务层）。 */
  private Map<String, Object> riskScore(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("risk.score", "缺少必填参数 projectId（可先用 projects.search 解析）");
    }
    ProjectRiskScoreDto dto = riskScoreService.getProjectRiskScore(projectId);
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", dto.projectId());
    data.put("score", dto.score());
    data.put("level", dto.level());
    data.put("basis", dto.basis());
    if (dto.technical() != null) {
      Map<String, Object> technical = new LinkedHashMap<>();
      technical.put("score", dto.technical().score());
      technical.put("counts", Map.of(
          "critical", dto.technical().counts().critical(),
          "high", dto.technical().counts().high(),
          "medium", dto.technical().counts().medium(),
          "low", dto.technical().counts().low()));
      technical.put("resolved", dto.technical().resolved());
      technical.put("total", dto.technical().total());
      data.put("technical", technical);
    }
    if (dto.management() != null) {
      Map<String, Object> management = new LinkedHashMap<>();
      management.put("score", dto.management().score());
      management.put("scoreRate", dto.management().scoreRate());
      management.put("assessmentId", dto.management().assessmentId());
      management.put("conclusion", dto.management().conclusion() == null ? "" : dto.management().conclusion());
      data.put("management", management);
    }
    return ok("risk.score", data);
  }

  /**
   * 项目统一风险评分历史趋势。
   *
   * <p>为什么不用服务层默认条数：服务默认 30、本工具口径是 10（趋势问题 usually
   * 看最近几次就够，省 token），缺省时显式传 10，不依赖服务默认。
   */
  private Map<String, Object> riskScoreHistory(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("risk.scoreHistory", "缺少必填参数 projectId（可先用 projects.search 解析）");
    }
    int limit = historyLimit(args.get("limit"));
    ProjectRiskScoreHistoryDto dto =
        riskScoreService.getProjectRiskScoreHistory(projectId, limit);
    List<Map<String, Object>> rows = dto.items().stream()
        .map(item -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("score", item.score());
          row.put("level", item.level());
          row.put("basis", item.basis());
          row.put("technicalScore", item.technicalScore());
          row.put("managementScore", item.managementScore());
          row.put("computedAt", item.computedAt() == null ? "" : item.computedAt().toString());
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", dto.projectId());
    data.put("total", rows.size());
    data.put("limit", limit);
    data.put("history", rows);
    if (rows.isEmpty()) {
      data.put("hint", "该项目还没有评分快照：首次查看评分/重新计算后会出现趋势点");
    }
    return ok("risk.scoreHistory", data);
  }

  /** SBOM 记录清单（租户/客户范围由 {@link SbomService#listSboms} 内部完成）。 */
  private Map<String, Object> sbomList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    int limit = limitOf(args.get("limit"), DEFAULT_ROWS * 2);
    List<SbomDto> sboms = sbomService.listSboms(projectId, null, null);
    List<Map<String, Object>> rows = sboms.stream()
        .limit(limit)
        .map(s -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", s.id());
          row.put("projectId", s.projectId());
          row.put("project", s.project());
          row.put("scanTaskId", s.scanTaskId());
          row.put("format", s.format());
          row.put("components", s.components());
          row.put("level", s.level());
          row.put("createdAt", s.createdAt() == null ? "" : s.createdAt().toString());
          return row;
        })
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("total", sboms.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("sboms", rows);
    if (rows.isEmpty()) {
      data.put("hint", "没有 SBOM 记录：SBOM 随扫描产出或由 SBOM 中心上传，先完成扫描/上传");
    }
    return ok("sbom.list", data);
  }

  /**
   * 证据清单（复用 {@link EvidenceService#summary()} 的租户过滤与汇总口径）。
   *
   * <p>为什么按项目聚合而不是逐条列报告：证据中心的语义就是「每个项目齐不齐」，
   * 逐条明细报告/报告清单已覆盖；这里给计数 + 样例（各取前 3 条，省 token）。
   */
  private Map<String, Object> evidenceList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    int limit = limitOf(args.get("limit"), DEFAULT_ROWS * 2);
    List<Map<String, Object>> summary = evidenceService.summary();
    List<Map<String, Object>> matched = summary.stream()
        .filter(p -> projectId == null || projectId.equals(p.get("projectId")))
        .toList();
    List<Map<String, Object>> rows = matched.stream()
        .limit(limit)
        .map(CopilotTools::evidenceRow)
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("total", matched.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("projects", rows);
    if (rows.isEmpty()) {
      data.put("hint", projectId == null
          ? "当前还没有任何证据产出：完成扫描并在报告中心生成报告后这里会有内容"
          : "该项目当前没有可用的证据（报告与 SBOM 都未产出）；先完成扫描再生成报告");
    }
    return ok("evidence.list", data);
  }

  /** 证据行裁剪：计数 + 最新时间 + 每类样例前 3 条（去掉 objectKey 等长字段）。 */
  private static Map<String, Object> evidenceRow(Map<String, Object> project) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("projectId", project.get("projectId"));
    row.put("projectName", project.get("projectName"));
    row.put("reportCount", project.get("reportCount"));
    row.put("sbomCount", project.get("sbomCount"));
    row.put("latestAt", project.get("latestAt"));
    row.put("reports", sampleOf(project.get("reports")));
    row.put("sboms", sampleOf(project.get("sboms")));
    return row;
  }

  /** 取样例列表前 3 条，只保留 id/name/format/createdAt 四个短字段。 */
  private static List<Map<String, Object>> sampleOf(Object items) {
    if (!(items instanceof List<?> list)) {
      return List.of();
    }
    return list.stream()
        .limit(3)
        .map(item -> {
          if (!(item instanceof Map<?, ?> map)) {
            return Map.<String, Object>of();
          }
          Map<String, Object> slim = new LinkedHashMap<>();
          for (String key : List.of("id", "name", "format", "createdAt")) {
            if (map.containsKey(key)) {
              slim.put(key, map.get(key));
            }
          }
          return slim;
        })
        .toList();
  }

  /**
   * AI 修复建议草稿清单（复用 {@link RemediationDraftService#listDrafts}：仅本人可见，
   * 状态过滤与功能开关校验都在服务层）。projectId 是工具侧的附加过滤（草稿查询本身
   * 按 tenant+user 圈定范围），非法 status 抛出的异常由 execute 统一转可读失败。
   */
  private Map<String, Object> remediationList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    String status = text(args.get("status"));
    int limit = limitOf(args.get("limit"), DEFAULT_ROWS * 2);
    List<Map<String, Object>> drafts = remediationDraftService.listDrafts(status, limit);
    List<Map<String, Object>> matched = drafts.stream()
        .filter(d -> projectId == null || projectId.equals(d.get("projectId")))
        .limit(limit)
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", projectId);
    data.put("status", status == null ? "" : status);
    data.put("total", matched.size());
    data.put("returned", matched.size());
    data.put("limit", limit);
    data.put("drafts", matched);
    if (matched.isEmpty()) {
      data.put("hint", projectId == null
          ? "没有" + (status == null || status.isBlank() ? "" : status + " ")
              + "状态的修复建议草稿；草稿在风险详情页由 AI 生成"
          : "该项目没有修复建议草稿；草稿仅创建者本人可见");
    }
    return ok("remediation.list", data);
  }

  /**
   * 资产关联的风险明细。
   *
   * <p>优先 assetId（{@link FindingService} 的 V26 资产过滤，比组件名比对更准且
   * 租户范围在服务层已限定）；没有 assetId 时退回 projectId+componentName 组合
   * （组件名大小写不敏感的包含匹配）。两种入参都不给时直接拒绝并说清要求。
   */
  private Map<String, Object> findingsByAsset(Map<String, Object> args) {
    Long assetId = asLong(args.get("assetId"));
    Long projectId = asLong(args.get("projectId"));
    String componentName = textOrEmpty(args.get("componentName"));
    if (assetId == null && (projectId == null || componentName.isEmpty())) {
      return fail("findings.byAsset", "缺少参数：传 assetId，或同时传 projectId 与 componentName");
    }
    List<FindingDto> findings = assetId != null
        ? findingService.listFindings(null, null, null, null, null, assetId)
        : findingService.listFindings(projectId, null, null).stream()
            .filter(f -> componentNameMatches(f.componentName(), componentName))
            .toList();
    List<Map<String, Object>> rows = findings.stream()
        .limit(MAX_ROWS)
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
    if (assetId != null) {
      data.put("assetId", assetId);
    }
    if (projectId != null) {
      data.put("projectId", projectId);
    }
    if (!componentName.isEmpty()) {
      data.put("componentName", componentName);
    }
    data.put("total", findings.size());
    data.put("returned", rows.size());
    data.put("findings", rows);
    if (rows.isEmpty()) {
      data.put("hint", "该资产没有关联的风险发现：可能是未检出问题，或发现尚未关联到资产"
          + "（文件/配置级发现没有资产归属）");
    }
    return ok("findings.byAsset", data);
  }

  /** 组件名匹配：大小写不敏感的包含匹配；空模式视为不匹配（避免退化成全量）。 */
  private static boolean componentNameMatches(String actual, String wanted) {
    if (actual == null || wanted == null || wanted.isEmpty()) {
      return false;
    }
    return actual.toLowerCase(Locale.ROOT).contains(wanted.toLowerCase(Locale.ROOT));
  }

  /**
   * 七阶段评估编排清单（复用 {@link ProjectStageService#listStages}：租户隔离在服务层，
   * 跨租户按不存在 404）。
   *
   * <p>行字段只保留「回答评估走到哪一步」所需的最小集：stageNo/stageKey/stageName/status/
   * reopened/reopenReason/dataSummary；owner/note 是管理留痕字段，行内省掉省 token。
   * dataSummary 若为 null 放空 Map（模型读到 null 值容易臆造阶段数据）。limit 缺省
   * DEFAULT_ROWS*2；七阶段固定 7 行，封顶只是防服务契约变化的兜底。
   */
  private Map<String, Object> stagesList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("stages.list", "缺少必填参数 projectId（可先用 projects.search 解析）");
    }
    int limit = limitOf(args.get("limit"), DEFAULT_ROWS * 2);
    Map<String, Object> payload = projectStageService.listStages(projectId);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) payload.getOrDefault("items", List.of());
    List<Map<String, Object>> rows = items.stream()
        .limit(limit)
        .map(CopilotTools::stageRow)
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", payload.getOrDefault("projectId", projectId));
    data.put("projectName", payload.get("projectName"));
    data.put("total", items.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("stages", rows);
    if (rows.isEmpty()) {
      data.put("hint", "项目尚无阶段记录：首次查看阶段面板时会自动补齐");
    }
    return ok("stages.list", data);
  }

  /** 阶段行裁剪：只保留状态/门禁判定所需字段（owner/note 可省略省 token）。 */
  private static Map<String, Object> stageRow(Map<String, Object> item) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("stageNo", item.get("stageNo"));
    row.put("stageKey", item.get("stageKey"));
    row.put("stageName", item.get("stageName"));
    row.put("status", item.get("status"));
    row.put("reopened", item.get("reopened"));
    row.put("reopenReason", item.get("reopenReason"));
    Object summary = item.get("dataSummary");
    row.put("dataSummary", summary instanceof Map<?, ?> ? summary : Map.of());
    return row;
  }

  /**
   * 例外审批清单（复用 {@link ProjectExceptionService#list}：租户隔离与惰性到期复核都在
   * 服务层，跨租户按不存在 404；ACTIVE 在前是服务层排序口径，工具不重排）。
   *
   * <p>行字段全保留（模型要答「有效期到什么时候」），但 reason/compensation 是登记文案、
   * 服务层最长 500 字符，这里截到约 120 字符防长文案撑爆上下文；截断后模型要全文可引导
   * 用户到项目详情页看例外登记。
   */
  private Map<String, Object> exceptionsList(Map<String, Object> args) {
    Long projectId = asLong(args.get("projectId"));
    if (projectId == null) {
      return fail("exceptions.list", "缺少必填参数 projectId（可先用 projects.search 解析）");
    }
    int limit = limitOf(args.get("limit"), DEFAULT_ROWS * 2);
    Map<String, Object> payload = projectExceptionService.list(projectId);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) payload.getOrDefault("items", List.of());
    List<Map<String, Object>> rows = items.stream()
        .limit(limit)
        .map(CopilotTools::exceptionRowCopy)
        .toList();
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("projectId", payload.getOrDefault("projectId", projectId));
    data.put("projectName", payload.get("projectName"));
    data.put("total", items.size());
    data.put("returned", rows.size());
    data.put("limit", limit);
    data.put("exceptions", rows);
    if (rows.isEmpty()) {
      data.put("hint", "该项目没有登记例外审批；管理员可在对话内起草例外提案（exception.create），或在项目详情页创建");
    }
    return ok("exceptions.list", data);
  }

  /** 例外行裁剪：字段全保留，reason/compensation 截到 ~120 字符，时间字段转字符串。 */
  private static Map<String, Object> exceptionRowCopy(Map<String, Object> item) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.putAll(item);
    row.put("reason", clipped(item.get("reason"), 120));
    row.put("compensation", clipped(item.get("compensation"), 120));
    // createdAt 服务层给 Instant：转成 ISO 字符串（与 scanRow/sbom.list 同款惯例），
    // 工具载荷不含 java.time 对象，不依赖注入 mapper 是否注册 jsr310 模块
    row.put("createdAt", item.get("createdAt") == null ? "" : String.valueOf(item.get("createdAt")));
    return row;
  }

  /** 把字符串截到 maxChars（按 code point 计），null/非字符串原样返回。 */
  private static Object clipped(Object value, int maxChars) {
    if (!(value instanceof String raw) || raw.length() <= maxChars) {
      return value;
    }
    return raw.substring(0, Math.min(raw.offsetByCodePoints(0, maxChars), raw.length()));
  }

  /** 控制项清单的默认基线（与扫描服务历史默认映射一致）。 */
  static final String DEFAULT_COMPLIANCE_BASELINE = "dengbao_general";

  /** 控制项清单的单次返回上限（任务说明：默认 20，最大 71）。 */
  static final int MAX_CONTROL_ROWS = 71;

  /** 无扫描器自动映射的控制项数量口径（写进返回说明，避免模型误判为数据缺失）。 */
  static final int UNMAPPED_CONTROLS = 61;

  /** 评分历史快照的返回上限（与 ProjectRiskScoreService 的 MAX_HISTORY_LIMIT 一致）。 */
  static final int MAX_HISTORY_ROWS = 200;

  /** 控制项条数：缺省 20，夹取 1~71。 */
  private static int controlLimit(Object value) {
    Long requested = asLong(value);
    int resolved = requested == null ? 20 : requested.intValue();
    return Math.max(1, Math.min(MAX_CONTROL_ROWS, resolved));
  }

  /** 评分历史条数：缺省 10，夹取 1~200。 */
  private static int historyLimit(Object value) {
    Long requested = asLong(value);
    int resolved = requested == null ? 10 : requested.intValue();
    return Math.max(1, Math.min(MAX_HISTORY_ROWS, resolved));
  }

  /** 通用条数：缺省 defaultRows，夹取 1~MAX_ROWS。 */
  private static int limitOf(Object value, int defaultRows) {
    Long requested = asLong(value);
    int resolved = requested == null ? defaultRows : requested.intValue();
    return Math.max(1, Math.min(MAX_ROWS, resolved));
  }

  /** 严重度排序权重（数值越小越严重）。未知值排在最后。 */
  private static int severityRank(String severity) {    String key = severity == null ? "" : severity.trim().toLowerCase(Locale.ROOT);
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
