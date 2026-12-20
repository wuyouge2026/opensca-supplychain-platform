package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotToolNames;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Copilot 可执行动作注册表（v1，纯逻辑）。
 *
 * <p><b>唯一真相（R2）：</b>本类是「哪个智能体能提案哪个动作」的唯一声明处。
 * {@code CopilotAgents} 只定义角色提示与只读工具，不再重复声明可用动作——若两边各写一份，
 * 迟早出现「提示词说能做、服务端拒绝」的分叉，而写操作上的分叉意味着用户点了确认才发现
 * 提案非法。提示词里的动作清单由 {@link #all()} + {@link #belongsToAgent} 现算。
 *
 * <p>为什么是纯逻辑：动作清单、角色收敛、状态白名单都不依赖数据库或配置，因此这里没有
 * Spring 注入、没有状态、没有 IO。提案落库与确认执行分别由 CopilotActionService 负责。
 *
 * <p>为什么未知动作返回 {@code null} 而不是回退默认：角色回退默认是安全的（只读问答，最多
 * 答偏），动作回退默认不安全——会把「删除 / 拼错的意图」当成某个合法动作去改数据。调用方
 * 必须显式处理 null 并拒绝提案；这里不提供任何默认动作。
 *
 * <p>为什么复核状态要在这里拦：{@code FindingService.submitReview} 的 switch 对未知状态走
 * default 分支、静默保留旧状态。模型若输出 DELETED，用户会看到「已提交」但数据没变。在提案
 * 前抛 {@link IllegalArgumentException}，让失败发生在用户确认之前。
 */
public final class CopilotActionRegistry {

  /** 复核动作 id：v1 唯一开放的写动作。 */
  public static final String FINDING_REVIEW = "finding.review";

  /** v1 只允许这两个角色提案复核：修复助手给整改建议，跟踪助手看复核进度。 */
  private static final Set<String> FINDING_REVIEW_AGENTS = Set.of("remediation", "tracking");

  /** 复测动作 id（v2）。 */
  public static final String FINDING_RETEST = "finding.retest";

  /**
   * 允许提案复测的角色：修复与跟踪。
   *
   * <p>2026-12-19 扩入 stages（阶段编排助手）：阶段门禁复核需要沿评估主线发起复测；
   * 原授权角色不变。
   */
  private static final Set<String> FINDING_RETEST_AGENTS =
      Set.of("remediation", "tracking", "stages");

  /** 报告生成动作 id（批次②）：标准报告 / 综合报告共用一个动作，按 reportType 路由。 */
  public static final String REPORT_GENERATE = "report.generate";

  /**
   * 允许提案报告生成的角色：报告解读助手。
   *
   * <p>为什么只给 report：报告属于「解读/产出证据」的职责面，风险/合规助手提案报告会把
   * 「解释评分」误变成「生成文件」；上传扫描没有对应的动作（聊天上下文没有文件上传），
   * 综合报告的评估作业也只在报告助手的工具清单里有 reports.list 可解析。
   *
   * <p>2026-12-19 扩入 stages（阶段编排助手）：门禁复核材料按「最近扫描→报告」取证，
   * 报告是其主线的产出物；原授权角色不变。
   */
  private static final Set<String> REPORT_GENERATE_AGENTS = Set.of("report", "stages");

  /** 按仓库发起扫描动作 id（批次②）：上传制品走 scan.create.upload（附件对话通道）。 */
  public static final String SCAN_CREATE_REPO = "scan.create.repo";

  /**
   * 允许提案仓库扫描的角色：扫描诊断助手与风险评估助手。
   *
   * <p>为什么扩到 risk（2026-12-18）：risk 是对话的默认入口，用户在默认会话里说「帮我执行扫描」
   * 时，此前只能答「我的写动作仅限建档」并让用户切换助手——这是被实测卡住的路径。发起扫描与
   * 建档同属「评估全流程的第一步」，与 risk 既有建档动作（{@link #CUSTOMER_CREATE}）同一职责面；
   * scan 保留：扫描诊断仍是发起/取消扫描的主责助手，两者并列。
   *
   * <p>2026-12-19 扩入 stages（阶段编排助手）：阶段门禁复核按评估主线推进（扫描→报告→复测），
   * 与 {@link #FINDING_RETEST_AGENTS} 的扩权理由一致；原授权角色不变。
   */
  private static final Set<String> SCAN_CREATE_REPO_AGENTS = Set.of("scan", "risk", "stages");

  /**
   * 上传制品扫描动作 id（附件对话通道）。
   *
   * <p>为什么现在有了上传扫描动作：附件端点把文件落进与扫描制品相同的 uploads/ 键约定后，
   * 聊天里就存在一个「已上传对象」——本动作只是把它登记成扫描任务（与扫描中心
   * 「已直传对象登记」同一服务路径），配额 / 权限 / 审计口径与 {@link #SCAN_CREATE_REPO}
   * 完全一致；没有附件端点时聊天上下文没有文件，此前上传扫描不可提案的结论仍然成立。
   */
  public static final String SCAN_CREATE_UPLOAD = "scan.create.upload";

  /**
   * 允许提案上传制品扫描的角色：与仓库扫描同为扫描诊断与风险评估助手（发起扫描是同一职责面）。
   *
   * <p>risk 同步扩入（2026-12-18）：附件对话入口在所有助手里都存在，risk 的工具清单带
   * {@code scans.recentUploads} 后能按「之前上传过的制品」查到真实 objectKey 再提案；
   * 没有该工具时 risk 只能拒绝口头引用，扩动作不扩工具反而会卡住用户。
   *
   * <p>2026-12-19 扩入 stages（阶段编排助手）：评估主线推进同样经附件通道上传制品后扫描；
   * 原授权角色不变。
   */
  private static final Set<String> SCAN_CREATE_UPLOAD_AGENTS =
      Set.of("scan", "risk", "stages");

  /** 取消扫描动作 id（批次②）。 */
  public static final String SCAN_CANCEL = "scan.cancel";

  /** 允许提案取消扫描的角色：扫描诊断助手与风险评估助手（与发起扫描同一批扩展，2026-12-18）。 */
  private static final Set<String> SCAN_CANCEL_AGENTS = Set.of("scan", "risk");

  /**
   * 客户建档动作 id（批次③）。
   *
   * <p><b>权限映射说明（批次③决定，零新迁移）：</b>权限表（V23）没有 {@code customer:edit} 码，
   * 客户创建复用 {@code project:edit}——客户与项目同属「建档」语义域（客户是被评估单位、
   * 项目是其下软件），把「能建项目」扩大到「能建客户」在评估业务里是同一职责面，可接受；
   * 因此不为这一个动作新增 V31 迁移。若将来客户管理出现独立的细粒度权限需求（如客户门户
   * 管理员只能建客户不能建项目），再补迁移与动作改码即可，动作 id 保持稳定。
   */
  public static final String CUSTOMER_CREATE = "customer.create";

  /**
   * 允许提案客户建档的角色：风险评估助手（默认角色）。
   *
   * <p>为什么是 risk：建档（客户/项目）是评估全流程的第一步，而 risk 是对话的默认入口，
   * 「帮我建个客户」最可能发生在默认会话里；供应商/资产等专题助手不承担建档职责。
   */
  private static final Set<String> CUSTOMER_CREATE_AGENTS = Set.of("risk");

  /** 项目建档动作 id（批次③）：同 {@link #CUSTOMER_CREATE} 的权限映射与角色说明。 */
  public static final String PROJECT_CREATE = "project.create";

  /** 允许提案项目建档的角色：风险评估助手（默认角色）。 */
  private static final Set<String> PROJECT_CREATE_AGENTS = Set.of("risk");

  /** 修复建议草稿生成动作 id（批次③）：走 {@code RemediationDraftService} 的 AI 生成路径。 */
  public static final String REMEDIATION_GENERATE = "remediation.generate";

  /** 允许提案草稿生成的角色：修复建议助手（草稿是其职责面；跟踪助手只看草稿不生成）。 */
  private static final Set<String> REMEDIATION_GENERATE_AGENTS = Set.of("remediation");

  /** 资产创建动作 id（批次③）：资产中心存在手动建档入口（AssetService#createAsset），照实接入。 */
  public static final String ASSET_CREATE = "asset.create";

  /** 允许提案资产创建的角色：资产组件助手（本就负责 assets.list / findings.byAsset）。 */
  private static final Set<String> ASSET_CREATE_AGENTS = Set.of("asset");

  /** 阶段流转动作 id（阶段编排批次）：推进/标卡/解卡七阶段评估编排中的某个阶段。 */
  public static final String STAGE_TRANSITION = "stage.transition";

  /**
   * 允许提案阶段流转的角色：阶段编排助手（2026-12-19 新增）。
   *
   * <p>阶段编排是它的专属职责面；其余助手提案改阶段状态会把「查看进度」误变成「改进度」，
   * 且 COMPLETED 会触发服务端门禁校验，越权提案等于绕过门禁的入口。
   */
  private static final Set<String> STAGE_TRANSITION_AGENTS = Set.of("stages");

  /** 阶段证据登记动作 id（阶段编排批次）：链接登记或把本轮附件落位为阶段证据。 */
  public static final String EVIDENCE_ADD = "evidence.add";

  /** 允许提案阶段证据登记的角色：阶段编排助手（证据归属阶段编排职责面，理由同上）。 */
  private static final Set<String> EVIDENCE_ADD_AGENTS = Set.of("stages");

  /** 例外审批提案动作 id（阶段编排批次）：起草门禁例外（豁免闭环阶段门禁，不改风险事实）。 */
  public static final String EXCEPTION_CREATE = "exception.create";

  /**
   * 允许提案例外审批的角色：阶段编排助手与例外与 VEX 助手（2026-12-19 新增）。
   *
   * <p>vex 的职责就是例外与 VEX 处置（查 VEX 情报、起草例外）；stages 在编排会话里起草
   * 例外、引导用户找管理员。ADMIN 身份闸门在服务层确认时判定（本批次只登记动作与授权）。
   */
  private static final Set<String> EXCEPTION_CREATE_AGENTS = Set.of("stages", "vex");

  /** 例外撤销动作 id（2026-12-20 收尾批）：撤销一个 ACTIVE 的例外审批（对话内闭环）。 */
  public static final String EXCEPTION_REVOKE = "exception.revoke";

  /**
   * 允许提案例外撤销的角色：例外与 VEX 助手（2026-12-20 收尾批）。
   *
   * <p>起草与撤销同属例外处置职责面（vex 本就持 exceptions.list 工具，能查到例外 id）；
   * stages 在编排会话里起草例外并引导用户找管理员，撤销是管理员在例外页面的收口动作，
   * 不再向 stages 扩权——动作面继续膨胀会挤压提示词余量（stages 距 cap 仅 230）。
   * ADMIN 身份闸门在服务层 {@code ProjectExceptionService.revoke} 的 AdminGuard 判定。
   */
  private static final Set<String> EXCEPTION_REVOKE_AGENTS = Set.of("vex");

  /** 合法复核状态：与 FindingService.submitReview 的四个 case 严格对应。 */
  private static final Set<String> VALID_REVIEW_STATUSES =
      Set.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX");

  /** 合法报告格式：与 ReportGenerationService（html/json/pdf）以及扫描器渲染服务一致。 */
  private static final Set<String> VALID_REPORT_FORMATS = Set.of("html", "json", "pdf");

  /** 不指定 formats 时的默认值：与报告中心 POST /api/projects/{id}/reports 的默认一致。 */
  private static final List<String> DEFAULT_REPORT_FORMATS = List.of("html", "json");

  /** 单批最多影响的条数：超出即拒绝，不截断（截断会让用户误以为全部改完）。 */
  private static final int MAX_BATCH = 5;

  /** 参数说明（随动作清单进系统提示，告诉模型该给哪些字段）。 */
  private static final String FINDING_REVIEW_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "projectId":{"type":"integer","description":"项目 id，与 projectKeyword 二选一"},
        "severity":{"type":"string","enum":["critical","high","medium","low","info"],"description":"按严重度缩小范围（可选）"},
        "status":{"type":"string","enum":["CONFIRMED","FALSE_POSITIVE","FIXED","WONT_FIX"]},
        "comment":{"type":"string","description":"复核备注（可选）"}
      },"required":["status"]}
      """;

  /**
   * 复核动作的结构化参数 schema（发给模型用）。
   *
   * <p>与 {@link #FINDING_REVIEW_ARGS_SCHEMA} 是同一份语义的两种形态：文本形态进系统提示（人读、
   * 省 token），结构化形态进 {@code tools[].function.parameters}（模型照它填参数）。
   * {@code CopilotActionRegistryTest} 断言两者的参数名/必填集合一致——写错一处就会让模型按
   * 另一个名字填参数，实测表现是「提案总是命中 0 条」。
   */
  private static final Map<String, Object> FINDING_REVIEW_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "projectId", integerProperty("项目 id，与 projectKeyword 二选一"),
          "severity", enumProperty(
              List.of("critical", "high", "medium", "low", "info"), "按严重度缩小范围（可选）"),
          "status", enumProperty(
              List.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX"), "目标复核状态（必填）"),
          "comment", stringProperty("复核备注（可选）")),
      "required", List.of("status"));

  /** 复测动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> FINDING_RETEST_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id（可由 projects.search 解析）"),
          "severity", enumProperty(
              List.of("critical", "high", "medium", "low", "info"), "按严重度缩小范围（可选）"),
          "comment", stringProperty("复测说明（可选）")),
      "required", List.of("projectId"));

  /** 报告生成动作的参数说明（随动作清单进系统提示）。 */
  private static final String REPORT_GENERATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "projectId":{"type":"integer","description":"项目 id，与 projectKeyword 二选一"},
        "formats":{"type":"array","items":{"type":"string","enum":["html","json","pdf"]},"description":"报告格式，缺省 html+json"},
        "reportType":{"type":"string","enum":["standard","composite"],"description":"standard=标准报告（默认）；composite=综合报告（基于检查表评估作业）"},
        "assessmentId":{"type":"integer","description":"综合报告的检查表评估作业 id；reportType=composite 且未给时自动取该项目最新作业"}
      },"required":[]}
      """;

  /** 报告生成动作的结构化参数 schema。 */
  private static final Map<String, Object> REPORT_GENERATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "projectId", integerProperty("项目 id，与 projectKeyword 二选一"),
          "formats", arrayProperty(
              List.of("html", "json", "pdf"), "报告格式，缺省 html+json"),
          "reportType", enumProperty(
              List.of("standard", "composite"),
              "standard=标准报告（默认）；composite=综合报告（基于检查表评估作业）"),
          "assessmentId", integerProperty(
              "综合报告的检查表评估作业 id；reportType=composite 且未给时自动取该项目最新作业")),
      "required", List.of());

  /** 仓库扫描动作的参数说明（随动作清单进系统提示）。 */
  private static final String SCAN_CREATE_REPO_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "projectId":{"type":"integer","description":"项目 id，与 projectKeyword 二选一"},
        "repoUrl":{"type":"string","description":"仓库地址（https/git，扫描器将 clone 该仓库）"},
        "repoBranch":{"type":"string","description":"分支，缺省用仓库默认分支"},
        "preview":{"type":"boolean","description":"true=PR/分支预览扫描，不计入风险统计（可选）"},
        "formats":{"type":"array","items":{"type":"string","enum":["html","json","pdf"]},"description":"报告格式（可选）"}
      },"required":["repoUrl"]}
      """;

  /** 仓库扫描动作的结构化参数 schema。 */
  private static final Map<String, Object> SCAN_CREATE_REPO_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "projectId", integerProperty("项目 id，与 projectKeyword 二选一"),
          "repoUrl", stringProperty("仓库地址（https/git，扫描器将 clone 该仓库）"),
          "repoBranch", stringProperty("分支，缺省用仓库默认分支"),
          "preview", booleanProperty("true=PR/分支预览扫描，不计入风险统计（可选）"),
          "formats", arrayProperty(List.of("html", "json", "pdf"), "报告格式（可选）")),
      "required", List.of("repoUrl"));

  /** 取消扫描动作的参数说明（随动作清单进系统提示）。 */
  private static final String SCAN_CANCEL_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "scanTaskId":{"type":"integer","description":"要取消的扫描任务 id（可由 scans.recent 查询）"}
      },"required":["scanTaskId"]}
      """;

  /** 取消扫描动作的结构化参数 schema。 */
  private static final Map<String, Object> SCAN_CANCEL_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "scanTaskId", integerProperty("要取消的扫描任务 id（可由 scans.recent 查询）")),
      "required", List.of("scanTaskId"));

  /** 上传制品扫描动作的参数说明（随动作清单进系统提示）。 */
  private static final String SCAN_CREATE_UPLOAD_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"目标项目 id，与 projectKeyword 二选一（必填）"},
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "objectKey":{"type":"string","description":"已上传制品的对象键（来自本轮对话附件，逐字使用，不要自行拼造）"},
        "sourceObjectName":{"type":"string","description":"制品原始文件名（来自附件声明，可选）"},
        "sizeBytes":{"type":"integer","description":"制品大小（字节，来自附件声明，可选）"},
        "formats":{"type":"array","items":{"type":"string","enum":["html","json","pdf"]},"description":"报告格式（可选）"}
      },"required":["projectId","objectKey"]}
      """;

  /** 上传制品扫描动作的结构化参数 schema。 */
  private static final Map<String, Object> SCAN_CREATE_UPLOAD_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("目标项目 id，与 projectKeyword 二选一（必填）"),
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "objectKey", stringProperty(
              "已上传制品的对象键（来自本轮对话附件，逐字使用，不要自行拼造）"),
          "sourceObjectName", stringProperty("制品原始文件名（来自附件声明，可选）"),
          "sizeBytes", integerProperty("制品大小（字节，来自附件声明，可选）"),
          "formats", arrayProperty(List.of("html", "json", "pdf"), "报告格式（可选）")),
      "required", List.of("projectId", "objectKey"));

  /** 客户建档动作的参数说明（随动作清单进系统提示）。 */
  private static final String CUSTOMER_CREATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "name":{"type":"string","description":"客户名称（必填）"},
        "code":{"type":"string","description":"客户编号（可选，缺省自动生成）"},
        "description":{"type":"string","description":"客户描述/背景（可选）"}
      },"required":["name"]}
      """;

  /** 客户建档动作的结构化参数 schema。 */
  private static final Map<String, Object> CUSTOMER_CREATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "name", stringProperty("客户名称（必填）"),
          "code", stringProperty("客户编号（可选，缺省自动生成）"),
          "description", stringProperty("客户描述/背景（可选）")),
      "required", List.of("name"));

  /** 项目建档动作的参数说明（随动作清单进系统提示）。 */
  private static final String PROJECT_CREATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "name":{"type":"string","description":"项目（软件）名称（必填）"},
        "customerId":{"type":"integer","description":"归属客户 id，与 customerKeyword 二选一（可不填=暂不挂客户）"},
        "customerKeyword":{"type":"string","description":"客户名关键字，与 customerId 二选一（可选）"},
        "code":{"type":"string","description":"项目编号（可选，缺省按名称生成）"}
      },"required":["name"]}
      """;

  /** 项目建档动作的结构化参数 schema。 */
  private static final Map<String, Object> PROJECT_CREATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "name", stringProperty("项目（软件）名称（必填）"),
          "customerId", integerProperty("归属客户 id，与 customerKeyword 二选一（可不填=暂不挂客户）"),
          "customerKeyword", stringProperty("客户名关键字，与 customerId 二选一（可选）"),
          "code", stringProperty("项目编号（可选，缺省按名称生成）")),
      "required", List.of("name"));

  /** 修复建议草稿生成动作的参数说明（随动作清单进系统提示）。 */
  private static final String REMEDIATION_GENERATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "findingId":{"type":"integer","description":"风险发现 id（可由 findings.top / findings.stats 查询）"}
      },"required":["findingId"]}
      """;

  /** 修复建议草稿生成动作的结构化参数 schema。 */
  private static final Map<String, Object> REMEDIATION_GENERATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "findingId", integerProperty("风险发现 id（可由 findings.top / findings.stats 查询）")),
      "required", List.of("findingId"));

  /** 资产创建动作的参数说明（随动作清单进系统提示）。 */
  private static final String ASSET_CREATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"所属项目 id，与 projectKeyword 二选一"},
        "projectKeyword":{"type":"string","description":"项目名关键字，与 projectId 二选一"},
        "name":{"type":"string","description":"资产（组件）名称（必填）"},
        "version":{"type":"string","description":"版本（可选）"}
      },"required":["name"]}
      """;

  /** 资产创建动作的结构化参数 schema。 */
  private static final Map<String, Object> ASSET_CREATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("所属项目 id，与 projectKeyword 二选一"),
          "projectKeyword", stringProperty("项目名关键字，与 projectId 二选一"),
          "name", stringProperty("资产（组件）名称（必填）"),
          "version", stringProperty("版本（可选）")),
      "required", List.of("name"));

  /** 阶段流转动作的参数说明（随动作清单进系统提示）。 */
  private static final String STAGE_TRANSITION_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"项目 id"},
        "stageNo":{"type":"integer","description":"阶段号 1-7"},
        "status":{"type":"string","enum":["PENDING","IN_PROGRESS","COMPLETED","BLOCKED"],"description":"目标状态：开始/完成/标卡(BLOCKED)/解卡(→IN_PROGRESS)"},
        "owner":{"type":"string","description":"负责人（可选，≤120 字符）"},
        "note":{"type":"string","description":"备注（可选，≤500 字符；BLOCKED 时写明卡住原因）"}
      },"required":["projectId","stageNo","status"]}
      """;

  /** 阶段流转动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> STAGE_TRANSITION_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id"),
          "stageNo", integerProperty("阶段号 1-7"),
          "status", enumProperty(
              List.of("PENDING", "IN_PROGRESS", "COMPLETED", "BLOCKED"),
              "目标状态：开始/完成/标卡(BLOCKED)/解卡(→IN_PROGRESS)"),
          "owner", stringProperty("负责人（可选，≤120 字符）"),
          "note", stringProperty("备注（可选，≤500 字符；BLOCKED 时写明卡住原因）")),
      "required", List.of("projectId", "stageNo", "status"));

  /** 阶段证据登记动作的参数说明（随动作清单进系统提示）。 */
  private static final String EVIDENCE_ADD_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"项目 id"},
        "stageNo":{"type":"integer","description":"阶段号 1-7"},
        "kind":{"type":"string","enum":["link","file"],"description":"证据类型：link=登记链接；file=把本轮已上传附件落位为阶段证据"},
        "linkUrl":{"type":"string","description":"证据链接 URL（kind=link 必填）"},
        "objectKey":{"type":"string","description":"本轮对话附件的对象键（uploads/ 前缀，必须逐字引用附件声明，禁止拼造；kind=file 必填）"},
        "description":{"type":"string","description":"证据说明（≤300 字符）"}
      },"required":["projectId","stageNo","kind"]}
      """;

  /** 阶段证据登记动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> EVIDENCE_ADD_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id"),
          "stageNo", integerProperty("阶段号 1-7"),
          "kind", enumProperty(
              List.of("link", "file"),
              "证据类型：link=登记链接；file=把本轮已上传附件落位为阶段证据"),
          "linkUrl", stringProperty("证据链接 URL（kind=link 必填）"),
          "objectKey", stringProperty(
              "本轮对话附件的对象键（uploads/ 前缀，必须逐字引用附件声明，禁止拼造；kind=file 必填）"),
          "description", stringProperty("证据说明（≤300 字符）")),
      "required", List.of("projectId", "stageNo", "kind"));

  /** 例外审批提案动作的参数说明（随动作清单进系统提示）。 */
  private static final String EXCEPTION_CREATE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"项目 id"},
        "findingId":{"type":"integer","description":"关联的发现 id（可由 findings.top 取得）"},
        "riskLevel":{"type":"string","enum":["critical","high","medium","low"],"description":"例外对应的风险等级"},
        "reason":{"type":"string","description":"例外原因（≤500 字符）"},
        "compensation":{"type":"string","description":"补偿措施（≤500 字符）"},
        "approver":{"type":"string","description":"审批人（≤80 字符）"},
        "validUntil":{"type":"string","description":"有效期截止日 YYYY-MM-DD（含当日，≥今天）"}
      },"required":["projectId","riskLevel","reason","compensation","approver","validUntil"]}
      """;

  /** 例外审批提案动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> EXCEPTION_CREATE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id"),
          "findingId", integerProperty("关联的发现 id（可由 findings.top 取得）"),
          "riskLevel", enumProperty(
              List.of("critical", "high", "medium", "low"),
              "例外对应的风险等级"),
          "reason", stringProperty("例外原因（≤500 字符）"),
          "compensation", stringProperty("补偿措施（≤500 字符）"),
          "approver", stringProperty("审批人（≤80 字符）"),
          "validUntil", stringProperty("有效期截止日 YYYY-MM-DD（含当日，≥今天）")),
      "required", List.of("projectId", "riskLevel", "reason", "compensation",
          "approver", "validUntil"));

  /** 例外撤销动作的参数说明（随动作清单进系统提示）。 */
  private static final String EXCEPTION_REVOKE_ARGS_SCHEMA =
      """
      {"type":"object","properties":{
        "projectId":{"type":"integer","description":"项目 id"},
        "exceptionId":{"type":"integer","description":"要撤销的例外审批 id（可用 exceptions.list 工具查询）"}
      },"required":["projectId","exceptionId"]}
      """;

  /** 例外撤销动作的结构化参数 schema（与 {@code argsSchema} 文本同义）。 */
  private static final Map<String, Object> EXCEPTION_REVOKE_PARAMS = Map.of(
      "type", "object",
      "properties", orderedMap(
          "projectId", integerProperty("项目 id"),
          "exceptionId", integerProperty(
              "要撤销的例外审批 id（可用 exceptions.list 工具查询）")),
      "required", List.of("projectId", "exceptionId"));

  /**
   * 动作定义。
   *
   * @param id 稳定标识（模型输出与提案表 action_id 都用它）
   * @param name 展示名（确认卡片标题）
   * @param riskLevel 风险等级：LOW / MEDIUM / HIGH（进入提示词，帮助模型谨慎使用——
   *     HIGH 目前只有例外审批提案：例外会豁免阶段门禁，模型应最克制地使用）
   * @param maxBatch 单批最多影响的条数
   * @param permission 确认执行所需的动作权限码（permission 表的 code；提案与确认同码）
   * @param description 给模型看的语义说明
   * @param argsSchema 参数说明（进入提示词，人读）
   * @param params 结构化参数 schema（JSON Schema object，进入 {@code tools[].function.parameters}）
   */
  public record ActionDef(
      String id,
      String name,
      String riskLevel,
      int maxBatch,
      String permission,
      String description,
      String argsSchema,
      Map<String, Object> params) {}

  private static final List<ActionDef> ACTIONS =
      List.of(
          new ActionDef(
              FINDING_REVIEW,
              "风险复核",
              "LOW",
              MAX_BATCH,
              "finding:review",
              "把符合筛选条件的一批风险复核为确认 / 误报 / 已修复 / 不修复，并附备注；"
                  + "单批最多 5 条，超出应缩小范围而不是自动截断。",
              FINDING_REVIEW_ARGS_SCHEMA,
              FINDING_REVIEW_PARAMS),
          new ActionDef(
              FINDING_RETEST,
              "发起复测",
              "LOW",
              MAX_BATCH,
              "finding:retest",
              "对一批已处置的风险发起复测验证（复测中心跟踪进度）；单批最多 5 条。"
                  + "只能对已处置（确认/已修复/不修复）的风险发起，未处置的会被跳过。",
              "{projectId（必填）、severity（可选）、comment（可选：复测说明）}",
              FINDING_RETEST_PARAMS),
          new ActionDef(
              REPORT_GENERATE,
              "生成报告",
              "LOW",
              1,
              "report:export",
              "基于项目最近一次已完成的扫描生成报告；reportType=composite 时改为按检查表评估"
                  + "作业生成综合报告（作业 id 不给就自动取该项目最新作业）。每次一个项目一份。",
              REPORT_GENERATE_ARGS_SCHEMA,
              REPORT_GENERATE_PARAMS),
          new ActionDef(
              SCAN_CREATE_REPO,
              "发起仓库扫描",
              "MEDIUM",
              1,
              "scan:create",
              "按仓库地址发起一次代码扫描（扫描器 clone 仓库；上传制品扫描不在此列，请到扫描中心上传）。"
                  + "注意：每项目并发仓库扫描上限 2（超限 429），内网仓库地址需在扫描器白名单内。",
              SCAN_CREATE_REPO_ARGS_SCHEMA,
              SCAN_CREATE_REPO_PARAMS),
          new ActionDef(
              SCAN_CANCEL,
              "取消扫描",
              "MEDIUM",
              1,
              "scan:cancel",
              "取消一个排队中/运行中的扫描任务；已结束（完成/失败/已取消）的任务不可取消。"
                  + "任务 id 可用 scans.recent 工具查询。",
              SCAN_CANCEL_ARGS_SCHEMA,
              SCAN_CANCEL_PARAMS),
          new ActionDef(
              SCAN_CREATE_UPLOAD,
              "发起上传制品扫描",
              "MEDIUM",
              1,
              "scan:create",
              "基于用户在对话中上传的制品（附件已存入对象存储）发起一次扫描：objectKey 必须逐字"
                  + "使用本轮附件声明给出的对象键，绝不自行拼造或猜路径。"
                  + "注意：消耗扫描配额（平台并发上限 3，超限 429），创建后须用户确认才执行。",
              SCAN_CREATE_UPLOAD_ARGS_SCHEMA,
              SCAN_CREATE_UPLOAD_PARAMS),
          new ActionDef(
              CUSTOMER_CREATE,
              "创建客户",
              "LOW",
              1,
              "project:edit",
              "为客户建档（被评估单位）：只需名称，编号缺省自动生成。"
                  + "注意：本动作复用项目维护权限（project:edit），建档后可到客户中心补录联系人等字段。",
              CUSTOMER_CREATE_ARGS_SCHEMA,
              CUSTOMER_CREATE_PARAMS),
          new ActionDef(
              PROJECT_CREATE,
              "创建项目",
              "LOW",
              1,
              "project:edit",
              "创建项目（软件评估对象），可指定归属客户（customerId 或客户名关键字，服务端解析，"
                  + "关键字命中多个客户会拒绝）。创建后到扫描中心发起扫描。",
              PROJECT_CREATE_ARGS_SCHEMA,
              PROJECT_CREATE_PARAMS),
          new ActionDef(
              REMEDIATION_GENERATE,
              "生成修复建议草稿",
              "LOW",
              1,
              "remediation:draft",
              "针对一条风险发现调用 AI 生成修复建议草稿（进入草稿箱，需人工审核后才会推进）。"
                  + "AI 大模型未配置时无法生成；同一风险的旧草稿会被标记为已替代。",
              REMEDIATION_GENERATE_ARGS_SCHEMA,
              REMEDIATION_GENERATE_PARAMS),
          new ActionDef(
              ASSET_CREATE,
              "创建资产",
              "LOW",
              1,
              "asset:edit",
              "在项目下手动登记一条资产（组件名 + 版本）；扫描同步也会合并同名同版本组件，"
                  + "不会覆盖人工维护的字段。组件清单本身用 assets.list 查询。",
              ASSET_CREATE_ARGS_SCHEMA,
              ASSET_CREATE_PARAMS),
          new ActionDef(
              STAGE_TRANSITION,
              "阶段流转",
              "MEDIUM",
              1,
              "project:edit",
              "推进/标卡七阶段评估编排中的某个阶段（提案后需用户确认执行）；"
                  + "阶段完成（COMPLETED）时服务端执行门禁校验，门禁不过则确认失败、阶段状态不变。"
                  + "阶段号与当前状态可用 stages.list 工具查询。",
              STAGE_TRANSITION_ARGS_SCHEMA,
              STAGE_TRANSITION_PARAMS),
          new ActionDef(
              EVIDENCE_ADD,
              "登记阶段证据",
              "LOW",
              1,
              "project:edit",
              "为某阶段登记评估证据：链接型直接登记；文件型把用户本轮上传的附件落位到阶段证据目录"
                  + "（≤20MB）。objectKey 必须逐字来自本轮附件声明，绝不自行拼造或猜路径"
                  + "（提案后需用户确认执行）。",
              EVIDENCE_ADD_ARGS_SCHEMA,
              EVIDENCE_ADD_PARAMS),
          new ActionDef(
              EXCEPTION_CREATE,
              "起草例外审批",
              "HIGH",
              1,
              "project:edit",
              "起草例外审批提案（仅管理员身份确认执行有效；非管理员引导找管理员）。"
                  + "例外只豁免闭环阶段门禁，不改变风险事实；有效期过后门禁恢复拦截。",
              EXCEPTION_CREATE_ARGS_SCHEMA,
              EXCEPTION_CREATE_PARAMS),
          new ActionDef(
              EXCEPTION_REVOKE,
              "撤销例外审批",
              "MEDIUM",
              1,
              "project:edit",
              "撤销一个 ACTIVE 的例外审批（提案后需用户确认执行，且仅管理员身份确认有效）。"
                  + "撤销后闭环阶段门禁立即恢复拦截；用 exceptions.list 工具先查例外 id。",
              EXCEPTION_REVOKE_ARGS_SCHEMA,
              EXCEPTION_REVOKE_PARAMS));

  private CopilotActionRegistry() {}

  /**
   * 全部动作转成 OpenAI {@code tools} 数组（结构化 tool calling）。
   *
   * <p>动作与只读工具**同处一个 tools 列表**：模型只发一次 {@code tool_calls}，Spring 侧按名字
   * 分派——命中本注册表即动作提案（终态），否则才执行只读工具。因此动作的 name 也必须换成
   * 线上名（{@link CopilotToolNames#toWire}），回来时再还原。
   *
   * <p>描述里显式写明「用户确认后才执行」：写动作与只读工具混在一个列表里，若不点明这一点，
   * 模型很容易把提案说成「已执行」，而这是本功能最不能出的错。
   *
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools() {
    return openAiTools(id -> true);
  }

  /**
   * 按许可过滤后转成 OpenAI {@code tools} 数组（过滤条件即 {@link #belongsToAgent}）。
   *
   * @param allow 动作 id 是否下发；null 表示全部
   * @return 形如 {@code [{type:"function", function:{name, description, parameters}}]}
   */
  public static List<Map<String, Object>> openAiTools(Predicate<String> allow) {
    List<Map<String, Object>> entries = new ArrayList<>();
    for (ActionDef action : ACTIONS) {
      if (allow != null && !allow.test(action.id())) {
        continue;
      }
      Map<String, Object> function = new LinkedHashMap<>();
      function.put("name", CopilotToolNames.toWire(action.id()));
      function.put(
          "description",
          "写动作「" + action.name() + "」（风险等级 " + action.riskLevel()
              + "，单批最多 " + action.maxBatch() + " 条）：" + action.description()
              + " 调用后本轮结束、等待用户在界面上确认，不要声称已经执行。");
      function.put("parameters", action.params());
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("type", "function");
      entry.put("function", function);
      entries.add(entry);
    }
    return entries;
  }

  /** 保持参数出现顺序的 map（与 argsSchema 的字段顺序一致，便于人读与测试比对）。 */
  private static Map<String, Object> orderedMap(Object... nameThenSchema) {
    Map<String, Object> properties = new LinkedHashMap<>();
    for (int i = 0; i + 1 < nameThenSchema.length; i += 2) {
      properties.put(String.valueOf(nameThenSchema[i]), nameThenSchema[i + 1]);
    }
    return properties;
  }

  private static Map<String, Object> stringProperty(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "string");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> integerProperty(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "integer");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> enumProperty(List<String> values, String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "string");
    property.put("enum", values);
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> booleanProperty(String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "boolean");
    property.put("description", description);
    return property;
  }

  private static Map<String, Object> arrayProperty(List<String> values, String description) {
    Map<String, Object> property = new LinkedHashMap<>();
    property.put("type", "array");
    property.put("items", Map.of("type", "string", "enum", values));
    property.put("description", description);
    return property;
  }

  /**
   * 全部动作定义（供提示词与 /status 暴露）。
   *
   * @return 不可变列表；v1 只有 {@code finding.review}
   */
  public static List<ActionDef> all() {
    return ACTIONS;
  }

  /**
   * 按 id 查找动作。
   *
   * <p>未知（含 null）一律返回 {@code null}，绝不回退到某个默认动作：动作会改数据，猜错的
   * 代价是「用户以为在复核、实际执行了别的写操作」，不可接受。调用方必须显式判空并拒绝。
   *
   * @param id 模型输出的动作 id
   * @return 命中定义；未知或 null 时为 {@code null}
   */
  public static ActionDef find(String id) {
    if (id == null) {
      return null;
    }
    String key = id.trim();
    for (ActionDef action : ACTIONS) {
      if (action.id().equals(key)) {
        return action;
      }
    }
    return null;
  }

  /**
   * 该角色是否允许提案该动作（角色收敛）。
   *
   * <p>v1 只有 {@code finding.review}：仅 remediation / tracking 可以提案。其余八个角色只做
   * 只读问答——让风险 / 合规助手提案复核，会把「解释风险」误变成「改风险状态」。
   *
   * <p>动作 id 必须是已登记的那一个；未知动作不属于任何角色，不能靠角色名单蒙混过关。
   *
   * @param agentId 角色 id（大小写与首尾空白不敏感，与 {@code CopilotAgents.find} 一致）
   * @param actionId 动作 id
   * @return 允许提案为 true；未知角色、未知动作或角色无权均为 false
   */
  public static boolean belongsToAgent(String agentId, String actionId) {
    if (agentId == null || actionId == null) {
      return false;
    }
    String key = actionId.trim();
    Set<String> allowed =
        FINDING_REVIEW.equals(key) ? FINDING_REVIEW_AGENTS
        : FINDING_RETEST.equals(key) ? FINDING_RETEST_AGENTS
        : REPORT_GENERATE.equals(key) ? REPORT_GENERATE_AGENTS
        : SCAN_CREATE_REPO.equals(key) ? SCAN_CREATE_REPO_AGENTS
        : SCAN_CREATE_UPLOAD.equals(key) ? SCAN_CREATE_UPLOAD_AGENTS
        : SCAN_CANCEL.equals(key) ? SCAN_CANCEL_AGENTS
        : CUSTOMER_CREATE.equals(key) ? CUSTOMER_CREATE_AGENTS
        : PROJECT_CREATE.equals(key) ? PROJECT_CREATE_AGENTS
        : REMEDIATION_GENERATE.equals(key) ? REMEDIATION_GENERATE_AGENTS
        : ASSET_CREATE.equals(key) ? ASSET_CREATE_AGENTS
        : STAGE_TRANSITION.equals(key) ? STAGE_TRANSITION_AGENTS
        : EVIDENCE_ADD.equals(key) ? EVIDENCE_ADD_AGENTS
        : EXCEPTION_CREATE.equals(key) ? EXCEPTION_CREATE_AGENTS
        : EXCEPTION_REVOKE.equals(key) ? EXCEPTION_REVOKE_AGENTS
        : null;
    return allowed != null && allowed.contains(agentId.trim().toLowerCase(Locale.ROOT));
  }

  /**
   * 规范化报告格式参数：接受数组 / CSV 字符串 / null，统一成小写列表并校验白名单。
   *
   * <p>为什么在这里而不是服务层校验：这是纯值域问题（html/json/pdf 之外没有第五种格式），
   * 与项目、租户无关，纯静态可测；而且必须在提案阶段拦住——确认后才发现格式非法，用户会
   * 拿到一张点下去必然失败的卡片。
   *
   * @param raw 模型给出的 formats 参数；null / 空串 / 空数组都按缺省（html+json）处理
   * @return 规范化后的小写格式列表（不含空白，不含重复）
   * @throws IllegalArgumentException 出现白名单之外的格式（错误信息列出合法取值）
   */
  public static List<String> normalizeFormats(Object raw) {
    List<String> requested = new ArrayList<>();
    if (raw instanceof String value && !value.isBlank()) {
      // 模型可能把数组写成 CSV 字符串："html,json"（XML 协议/兜底 JSON 都会出现这种形态）
      for (String part : value.split("[,，]")) {
        if (!part.isBlank()) {
          requested.add(part.strip());
        }
      }
    } else if (raw instanceof List<?> items) {
      for (Object item : items) {
        if (item == null || String.valueOf(item).isBlank()) {
          throw new IllegalArgumentException(
              "报告格式不能为空，仅支持 html/json/pdf");
        }
        requested.add(String.valueOf(item).strip());
      }
    }
    if (requested.isEmpty()) {
      return DEFAULT_REPORT_FORMATS;
    }
    List<String> normalized = new ArrayList<>(requested.size());
    for (String format : requested) {
      String key = format.toLowerCase(Locale.ROOT);
      if (!VALID_REPORT_FORMATS.contains(key)) {
        throw new IllegalArgumentException(
            "不支持的报告格式：\"" + format + "\"，仅支持 html/json/pdf");
      }
      if (!normalized.contains(key)) {
        normalized.add(key);
      }
    }
    return normalized;
  }

  /**
   * 校验复核状态是否合法，非法即抛 {@link IllegalArgumentException}。
   *
   * <p>白名单与 {@code FindingService.submitReview} 的四个 case 严格一致。之所以要在提案阶段
   * 拦截：下游 switch 对未知值走 default、静默保留旧状态，用户会以为复核成功。
   *
   * <p>大小写不敏感（"confirmed" 合法）：下游自己会 {@code toUpperCase()}，这里对齐的是
   * 「大小写不构成非法值」。但本方法**比下游更严格**——不做 {@code trim}，任何首尾空白一律
   * 拒绝。原因是下游 {@code toUpperCase()} 不 trim："CONFIRMED " 会错过全部 case、落到 default
   * 分支，finding 状态不变，而原始带空格的值照旧写进 finding_review 与审计。校验层若先把
   * 空白规范化掉，就等于放行一次「用户看到已提交、数据却没变」的静默失败；且本方法返回 void，
   * 无法把规范化后的值交还调用方。宁可在这里拒绝并让用户去掉空白。
   *
   * @param status 模型给出的复核状态（原样校验，不做空白规范化）
   * @throws IllegalArgumentException 状态为 null / 仅空白 / 不在白名单内（含首尾空白）
   */
  public static void requireValidReviewStatus(String status) {
    if (status == null || status.isBlank()) {
      throw new IllegalArgumentException(
          "复核状态不能为空，必须是 CONFIRMED / FALSE_POSITIVE / FIXED / WONT_FIX 之一");
    }
    String normalized = status.toUpperCase(Locale.ROOT);
    if (!VALID_REVIEW_STATUSES.contains(normalized)) {
      throw new IllegalArgumentException(
          "不支持的复核状态：\""
              + status
              + "\"，必须是 CONFIRMED / FALSE_POSITIVE / FIXED / WONT_FIX 之一");
    }
  }
}
