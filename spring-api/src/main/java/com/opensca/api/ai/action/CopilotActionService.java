package com.opensca.api.ai.action;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.ai.RemediationDraftService;
import com.opensca.api.asset.AssetController;
import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.GateRejectedException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerService;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionGuard;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectController;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectExceptionService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.project.ProjectStageController;
import com.opensca.api.project.ProjectStageEvidenceService;
import com.opensca.api.project.ProjectStageService;
import com.opensca.api.report.ReportCompositeService;
import com.opensca.api.report.ReportGenerationService;
import com.opensca.api.scan.ScanController;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.security.TenantContext;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Copilot 写动作的提案服务：把模型输出的「意图」解析成具体目标并冻结成一行提案。
 *
 * <p><b>安全模型（R1）：模型永远不写数据。</b>模型只能表达「想把某些风险复核成某个状态」，
 * 服务端负责把意图解析成具体 id、检查批次上限、把结果冻结进 {@code copilot_action_proposal}；
 * 用户确认时（Task 4）执行的是这一行里的冻结快照，而不是重新读取模型后来给出的任何参数。
 * 若在确认时重新解析，模型（或提示注入）就有机会在「用户看过预览」和「真正执行」之间换掉目标。
 *
 * <p><b>为什么超限要拒绝而不是截断：</b>命中 9 条只处理前 5 条，用户会看到「已复核 5 条」
 * 却以为 9 条都处理了。截断是静默的部分成功，比重试更危险；因此这里直接抛错并要求缩小范围。
 *
 * <p><b>为什么先校验角色再碰数据库：</b>角色收敛失败属于「这个请求根本不该发生」，在读取
 * 任何业务数据之前就拒绝，避免越权意图顺带触发查询（也避免在日志里留下"查了但没写"的歧义）。
 *
 * <p>本类负责提案的三段生命周期：{@code propose}（把意图解析并冻结成行）、
 * {@code confirm / cancel}（用户确认后执行或撤回）、{@code pending}（刷新后重取待确认卡片）。
 */
@Service
public class CopilotActionService {

  private static final Logger log =
      LoggerFactory.getLogger(CopilotActionService.class);

  /** 提案有效期：10 分钟。过期后确认接口拒绝，避免陈旧快照被执行。 */
  private static final Duration PROPOSAL_TTL = Duration.ofMinutes(10);

  /**
   * 提案所需动作权限码：按动作取自 {@link CopilotActionRegistry.ActionDef#permission()}，
   * 不再是单个常量——批次②起同一服务要处理 finding:review / report:export / scan:create /
   * scan:cancel 四种码，确认端点也随之改为在 {@link #confirm} 内逐动作判权
   * （见 CopilotController#confirmAction 的注释）。提案与确认必须同一口径，
   * 都走 {@code PermissionGuard.allows}（ADMIN 恒定放行）。
   */

  /**
   * 落库语句。{@code args_json} / {@code preview_json} 用 {@code CAST(? AS JSON)} 显式转换，
   * 不依赖连接参数 {@code characterEncoding} 或 MySQL 的隐式转换——JSON 列收到非法文本必须报错，
   * 而不是存成字符串。
   */
  private static final String INSERT_PROPOSAL =
      """
      INSERT INTO copilot_action_proposal
        (id, tenant_id, user_id, conversation_id, action_id, args_json, preview_json, target_count, expires_at)
      VALUES (?, ?, ?, ?, ?, CAST(? AS JSON), CAST(? AS JSON), ?, ?)
      """;

  private final JdbcTemplate jdbcTemplate;
  private final FindingService findingService;
  private final ProjectService projectService;
  private final JsonSupport json;
  private final AuditService auditService;
  private final PermissionService permissionService;
  private final ScanService scanService;
  private final ReportGenerationService reportGenerationService;
  private final ReportCompositeService reportCompositeService;
  private final ChecklistAssessmentService assessmentService;
  private final CustomerService customerService;
  private final AssetService assetService;
  private final RemediationDraftService remediationDraftService;
  /**
   * 阶段编排三服务（stage.transition / evidence.add / exception.create 提案预检与执行用）。
   *
   * <p>Task 3 时 {@code projectStageService} 走的是 Setter 注入——当时的改动范围只允许动
   * 提案侧，避免一次性波及六个共用构造签名的测试类。Task 4 执行侧要同时引入
   * {@code ProjectStageEvidenceService} 与 {@code ProjectExceptionService}，继续走 Setter
   * 会让「可选依赖」从 1 个变成 3 个（装配缺失的失败点分散且都推迟到首次调用），因此一并
   * 收编进构造参数：三个服务都是 Spring 单例 Bean，无循环依赖；六个测试类同批更新。
   */
  private final ProjectStageService projectStageService;
  private final ProjectStageEvidenceService projectStageEvidenceService;
  private final ProjectExceptionService projectExceptionService;

  /**
   * 执行后往会话历史补一条记录。
   *
   * <p>要不要写（历史关闭 / 无会话 id / 消息数达上限）全部由 {@link
   * CopilotConversationService#appendMessage} 内部判断并返回 boolean——这里不再重复判断，
   * 两处判断会漂移。
   */
  private final CopilotConversationService conversationService;
  /**
   * 过期终态回写用（2026-12-20 过期灰态）：confirm 在 409 之前要把过期行置为 EXPIRED，
   * 但该写必须独立提交——外层 {@code @Transactional} 会随 StateConflictException 回滚。
   * {@link TransactionTemplate}（REQUIRES_NEW）不经 AOP 代理，规避 this 自调用失效；
   * 缺省 null（纯单测直调无事务基建时退化直跑，语义由集成测试验证）。
   */
  private final PlatformTransactionManager transactionManager;

  public CopilotActionService(
      JdbcTemplate jdbcTemplate,
      FindingService findingService,
      ProjectService projectService,
      JsonSupport json,
      AuditService auditService,
      PermissionService permissionService,
      CopilotConversationService conversationService,
      ScanService scanService,
      ReportGenerationService reportGenerationService,
      ReportCompositeService reportCompositeService,
      ChecklistAssessmentService assessmentService,
      CustomerService customerService,
      AssetService assetService,
      RemediationDraftService remediationDraftService,
      ProjectStageService projectStageService,
      ProjectStageEvidenceService projectStageEvidenceService,
      ProjectExceptionService projectExceptionService) {
    this.jdbcTemplate = jdbcTemplate;
    this.findingService = findingService;
    this.projectService = projectService;
    this.json = json;
    this.auditService = auditService;
    this.permissionService = permissionService;
    this.conversationService = conversationService;
    this.scanService = scanService;
    this.reportGenerationService = reportGenerationService;
    this.reportCompositeService = reportCompositeService;
    this.assessmentService = assessmentService;
    this.customerService = customerService;
    this.assetService = assetService;
    this.remediationDraftService = remediationDraftService;
    this.projectStageService = projectStageService;
    this.projectStageEvidenceService = projectStageEvidenceService;
    this.projectExceptionService = projectExceptionService;
    this.transactionManager = null;
  }

  /**
   * 测试专用重载：显式提供事务管理器（过期终态回写的 REQUIRES_NEW 需要）。
   * 17 参 {@code @Autowired} 主构造器仍是 Spring 的唯一注入入口（ScanService 双构造器
   * 回归的先例：多公共构造器必须显式标注，故保持 {@code @Autowired} 在主构造器上）。
   */
  public CopilotActionService(
      JdbcTemplate jdbcTemplate,
      FindingService findingService,
      ProjectService projectService,
      JsonSupport json,
      AuditService auditService,
      PermissionService permissionService,
      CopilotConversationService conversationService,
      ScanService scanService,
      ReportGenerationService reportGenerationService,
      ReportCompositeService reportCompositeService,
      ChecklistAssessmentService assessmentService,
      CustomerService customerService,
      AssetService assetService,
      RemediationDraftService remediationDraftService,
      ProjectStageService projectStageService,
      ProjectStageEvidenceService projectStageEvidenceService,
      ProjectExceptionService projectExceptionService,
      PlatformTransactionManager transactionManager) {
    this.jdbcTemplate = jdbcTemplate;
    this.findingService = findingService;
    this.projectService = projectService;
    this.json = json;
    this.auditService = auditService;
    this.permissionService = permissionService;
    this.conversationService = conversationService;
    this.scanService = scanService;
    this.reportGenerationService = reportGenerationService;
    this.reportCompositeService = reportCompositeService;
    this.assessmentService = assessmentService;
    this.customerService = customerService;
    this.assetService = assetService;
    this.remediationDraftService = remediationDraftService;
    this.projectStageService = projectStageService;
    this.projectStageEvidenceService = projectStageEvidenceService;
    this.projectExceptionService = projectExceptionService;
    this.transactionManager = transactionManager;
  }

  /**
   * 把一个动作意图解析成具体目标、冻结参数并落库。
   *
   * <p>解析顺序（顺序本身就是安全边界，改动前先读类注释）：
   * <ol>
   *   <li>{@link CopilotActionRegistry#find(String)} —— 未知动作直接拒绝（不回退默认动作）；</li>
   *   <li>{@link CopilotActionRegistry#belongsToAgent(String, String)} —— 角色收敛，失败时不碰库；</li>
   *   <li>当前用户是否被授予该动作的权限码（{@link CopilotActionRegistry.ActionDef#permission()}，
   *       经 {@link PermissionGuard#allows}）：{@code /chat} 本身不需要权限，而确认端点需要。
   *       提案阶段不查，用户就会拿到一张点下去必然 403 的卡片；</li>
   *   <li>按动作分派解析（各 {@code proposeXxx}）：复核/复测把 {@code projectId}（或
   *       {@code projectKeyword}）解析成候选并冻结 {@code findingIds}，命中 0 条拒绝、超过
   *       上限<b>立即拒绝、不截断</b>；报告生成冻结 formats 与（综合报告的）assessmentId
   *       ——没给就解析项目最新作业，一个都没有则可读拒绝；仓库扫描冻结 repoUrl/分支/preview；
   *       取消扫描冻结 scanTaskId 与提案时状态（租户校验就是 {@code getTask} 的租户过滤）；</li>
   *   <li>把解析后的参数冻结成 {@code args_json}（不留关键词），逐目标写 {@code preview_json}，
   *       批次②动作另冻结一句人话 {@code summary}（确认卡片与执行记录共用）；</li>
   *   <li>写入提案行，{@code expires_at = now + 10min}。</li>
   * </ol>
   *
   * <p>所有拒绝信息都直接面向用户：包含命中条数、上限或匹配到的项目名，便于用户改条件重试。
   *
   * @param agentId 提案的智能体 id（用于角色收敛）
   * @param conversationId 关联会话 id（可空：无会话的批量/脚本入口）
   * @param actionId 模型给出的动作 id
   * @param rawArgs 模型给出的原始参数
   * @return {@code {proposalId, actionId, actionName, targetCount, projectName, summary,
   *     status?, comment?, preview, expiresAt}}（status/comment 仅复核动作；summary 仅批次②起的动作）
   * @throws IllegalArgumentException 动作不存在 / 角色无权 / 当前用户没有该动作的权限码 /
   *     状态或格式非法 / 项目无法唯一解析 / 命中 0 条 / 命中超过单批上限 / 缺 repoUrl 或
   *     scanTaskId / 综合报告无可用评估作业
   * @throws com.opensca.api.common.NotFoundException 取消扫描的任务不属于当前租户或不存在
   * @throws IllegalStateException 无登录态或账号无租户归属（不应由 HTTP 路径触发）
   */
  public Map<String, Object> propose(
      String agentId, Long conversationId, String actionId, Map<String, Object> rawArgs) {
    return propose(agentId, conversationId, actionId, rawArgs, true);
  }

  /**
   * 把动作意图解析成目标并冻结（带 HITL 语义，V36）。
   *
   * <p><b>人机协同（hitl）语义：</b>
   * <ul>
   *   <li>{@code hitl=true}（默认）：与改造前完全一致——只提案，等用户确认；</li>
   *   <li>{@code hitl=false}：动作在 {@code HITL_AUTO_CONFIRM_ACTIONS} 安全清单内时，
   *       提案落库后<b>立即自动确认一次</b>（复用 {@link #confirm} 的同一执行与审计路径，
   *       不重写第二份执行逻辑），返回值带 {@code executed:true, autoConfirmed:true}；
   *       审计 detail 带 {@code autoConfirmed:true}。硬底线动作（scan.create.repo/upload、
   *       customer/project/asset.create、finding.retest）**不受 hitl 影响**，仍走提案闸门；
   *   <li>权限校验在自动确认之前已经由 {@link #confirm} 逐动作重判：无权用户的「自动确认」
   *       会抛 {@code ForbiddenException}，但提案行已落库（与人工确认的失败路径一致——
   *       卡片仍在，用户可再试或联系管理员）。</li>
   * </ul>
   *
   * @param agentId 提案的智能体 id（用于角色收敛）
   * @param conversationId 关联会话 id（可空：无会话的批量/脚本入口）
   * @param actionId 模型给出的动作 id
   * @param rawArgs 模型给出的原始参数
   * @param hitl 人机协同开关（true=默认确认闸门；false=安全清单动作自动确认一次）
   * @return 提案卡片载荷；自动确认时改为执行结果（含 {@code autoConfirmed:true}）
   * @throws IllegalArgumentException 动作不存在 / 角色无权 / 当前用户没有该动作的权限码 /
   *     状态或格式非法 / 项目无法唯一解析 / 命中 0 条 / 命中超过单批上限 / 缺 repoUrl 或
   *     scanTaskId / 综合报告无可用评估作业
   * @throws com.opensca.api.common.NotFoundException 取消扫描的任务不属于当前租户或不存在
   * @throws IllegalStateException 无登录态或账号无租户归属（不应由 HTTP 路径触发）
   */
  public Map<String, Object> propose(
      String agentId, Long conversationId, String actionId, Map<String, Object> rawArgs,
      boolean hitl) {
    Map<String, Object> args = rawArgs == null ? Map.of() : rawArgs;

    // 1. 动作必须已登记：未登记的动作会改错数据，绝不回退默认。
    CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find(actionId);
    if (action == null) {
      throw new IllegalArgumentException("不支持的动作：" + actionId + "；请刷新页面后重试");
    }

    // 2. 角色收敛：失败时还没有任何数据库交互。
    if (!CopilotActionRegistry.belongsToAgent(agentId, action.id())) {
      throw new IllegalArgumentException(
          "当前智能体（" + agentId + "）无权提案动作 " + action.id() + "；请换用修复助手或跟踪助手");
    }

    // 3. 身份与租户：提案必须能独立校验「属于当前租户 / 当前用户」。
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null) {
      throw new IllegalStateException("未登录，无法创建动作提案");
    }
    Long tenantId = actor.tenantId();
    if (tenantId == null) {
      throw new NoTenantException("当前账号没有租户归属，无法创建动作提案");
    }

    // 4. 权限前置：/chat 不需要动作权限，若这里不查，「角色有权但用户没权」的用户会拿到一张
    //    点下去必然 403 的卡片。按动作取权限码（批次②起不再只有 finding:review），
    //    与确认端点同一口径：PermissionGuard.allows（ADMIN 恒定放行）。仍在任何业务数据
    //    查询之前，越权意图不触发查库。迁移后按**角色集合**判定：多角色用户的授权是并集，
    //    只取主角色会漏掉第二个角色给的权限。
    if (!PermissionGuard.allows(
        actor.roles(), action.permission(), permissionService.grantedTo(actor.roles()))) {
      throw new IllegalArgumentException(
          "当前账号没有「"
              + action.name()
              + "」权限（"
              + action.permission()
              + "），无法创建动作提案；请联系管理员授予该权限，或到对应页面直接操作");
    }

    // 5. 按动作分派解析与冻结：每个动作自己决定「参数怎么解析、目标怎么冻结」，
    //    但身份/角色/权限校验只有上面这一份——分叉的只能是参数处理，不能是安全边界。
    Map<String, Object> proposal = switch (action.id()) {
      case CopilotActionRegistry.FINDING_REVIEW, CopilotActionRegistry.FINDING_RETEST ->
          proposeFinding(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.REPORT_GENERATE ->
          proposeReport(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.SCAN_CREATE_REPO ->
          proposeRepoScan(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.SCAN_CREATE_UPLOAD ->
          proposeUploadScan(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.SCAN_CANCEL ->
          proposeScanCancel(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.CUSTOMER_CREATE ->
          proposeCustomerCreate(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.PROJECT_CREATE ->
          proposeProjectCreate(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.REMEDIATION_GENERATE ->
          proposeRemediationGenerate(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.ASSET_CREATE ->
          proposeAssetCreate(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.STAGE_TRANSITION ->
          proposeStageTransition(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.EVIDENCE_ADD ->
          proposeEvidenceAdd(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.EXCEPTION_CREATE ->
          proposeExceptionCreate(action, conversationId, tenantId, actor, args);
      case CopilotActionRegistry.EXCEPTION_REVOKE ->
          proposeExceptionRevoke(action, conversationId, tenantId, actor, args);
      default -> throw new IllegalArgumentException(
          "不支持的动作：" + actionId + "；请刷新页面后重试");
    };
    // 6. HITL 关闭 + 动作在安全清单内 → 自动确认一次（复用 confirm 的执行与审计路径）。
    //    硬底线动作不在清单里，无论 hitl 与否都停在这一步等用户点确认。
    if (!hitl && HITL_AUTO_CONFIRM_ACTIONS.contains(action.id())) {
      return autoConfirm(proposal, action);
    }
    return proposal;
  }

  /**
   * HITL 关闭态的自动确认：提案落库后立即执行并合并结果。
   *
   * <p>复用 {@link #confirm}：权限重判、冻结参数自检、事务执行、审计都在那里，
   * 这里**绝不**重写第二份执行逻辑（两份执行逻辑迟早会分叉出「提案能确认、自动确认走了
   * 另一条没有权限校验的路径」这种事故）。执行成功后把 {@code executed/autoConfirmed}
   * 合并进原提案载荷返回——前端拿到的是「已执行的结果」而不是「待确认的卡片」。
   *
   * <p>confirm 失败（409 过期/并发、403 权限降级）不吞：异常向上抛，与人工点确认的
   * 失败表现一致；此时提案行保持 PENDING，用户仍能在待确认列表里看到它。
   */
  private Map<String, Object> autoConfirm(
      Map<String, Object> proposal, CopilotActionRegistry.ActionDef action) {
    String proposalId = String.valueOf(proposal.get("proposalId"));
    autoConfirmFlag.set(true);
    try {
      Map<String, Object> executed = confirm(proposalId);
      Map<String, Object> merged = new LinkedHashMap<>(proposal);
      merged.put("executed", Boolean.TRUE.equals(executed.get("executed")));
      merged.put("targetCount", executed.getOrDefault("targetCount", proposal.get("targetCount")));
      merged.put("results", executed.get("results"));
      merged.put("autoConfirmed", true);
      log.info("HITL 关闭：动作提案自动确认（安全清单内） proposalId={} action={}",
          proposalId, action.id());
      return merged;
    } finally {
      autoConfirmFlag.remove();
    }
  }

  /**
   * 自动确认旗标（请求内 ThreadLocal）：{@link #confirm} 的审计 detail 读取它写
   * {@code autoConfirmed:true}——审计行与人工确认共用同一条写入路径，只在旗标立起时多一个键。
   *
   * <p>ThreadLocal 而不是参数：confirm 的公开签名被动作端点与批量入口共用，
   * 加参数会波及所有既有调用点；旗标只由 {@link #autoConfirm} 在同一请求线程内立起与清除。
   */
  private static final ThreadLocal<Boolean> autoConfirmFlag = new ThreadLocal<>();

  /**
   * 复核 / 复测提案：解析目标项目与候选风险、按上限拒绝而不是截断、冻结 findingIds。
   *
   * <p>流程与批次①逐字一致（含状态白名单在落库前的拦截、关键词不进执行参数），只是搬进了
   * 按动作分派的方法里。改动前先读 {@link #propose} 的顺序注释。
   */
  private Map<String, Object> proposeFinding(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    // 状态白名单。原样传入：requireValidReviewStatus 不做 trim，服务层也不做。
    //    仅复核动作有「复核状态」；复测没有状态可言，对它传 status 属于参数错误，直接跳过。
    String status = CopilotActionRegistry.FINDING_REVIEW.equals(action.id())
        ? text(args.get("status"))
        : null;  // 复测没有状态；后续引用都在 FINDING_REVIEW 分支内
    if (CopilotActionRegistry.FINDING_REVIEW.equals(action.id())) {
      CopilotActionRegistry.requireValidReviewStatus(status);
    }

    // 解析目标项目与候选风险。
    long projectId = resolveProjectId(args);
    String severity = text(args.get("severity"));
    List<FindingDto> candidates = findingService.listFindings(projectId, severity, null);

    if (candidates.isEmpty()) {
      throw new IllegalArgumentException(
          "项目 "
              + projectId
              + " 下没有命中任何风险"
              + (severity == null || severity.isBlank() ? "" : "（severity=" + severity + "）")
              + "；请放宽筛选条件后重试");
    }

    // 批次上限：拒绝而不是截断。静默截断会让用户以为全部生效。
    int cap = action.maxBatch();
    if (candidates.size() > cap) {
      throw new IllegalArgumentException(
          "本次筛选命中 "
              + candidates.size()
              + " 条，超过单批上限 "
              + cap
              + " 条；系统不会只处理前 "
              + cap
              + " 条，请缩小范围（例如指定 severity）后重试");
    }

    // 冻结：只留具体 id，绝不把 projectKeyword 写进执行参数。
    List<Long> findingIds = candidates.stream().map(FindingDto::id).toList();
    String comment = text(args.get("comment"));
    // 项目名是展示字段，但必须在提案时**连同参数一起冻结**：刷新恢复的卡片读快照，
    // 项目之后改名/删除都不会让「用户当时看到的」与「卡片重绘的」不一致。
    // 放在 INSERT 之前取：取不到（NotFoundException）只是空串，不能反过来影响已落库的提案。
    String projectName = resolveProjectName(projectId);

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("findingIds", findingIds);
    // R8：校验对大小写不敏感，冻结值统一上浮。下游 submitReview 只把 finding.status 上浮成大写，
    // 却把原值写进 finding_review.status——不归一的话复核历史里会出现 fixed/FIXED 两种读法。
    // 只上浮、不 trim：带空白的状态在校验器那里已经被拒绝，这里 trim 会重新放行静默失败。
    if (CopilotActionRegistry.FINDING_REVIEW.equals(action.id())) {
      frozen.put("status", status.toUpperCase(Locale.ROOT));
    }
    frozen.put("comment", comment == null ? "" : comment);

    List<Map<String, Object>> preview =
        candidates.stream()
            .map(
                finding -> {
                  Map<String, Object> row = new LinkedHashMap<>();
                  row.put("findingId", finding.id());
                  row.put("title", finding.title());
                  row.put("severity", finding.severity());
                  row.put("componentName", finding.componentName());
                  return row;
                })
            .toList();

    String proposalId = insertProposal(
        conversationId, tenantId, actor, action.id(), frozen, preview, findingIds.size());

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", findingIds.size());
    // 确认卡片要能回答「改成什么状态、哪个项目、什么备注」；只加字段，不动前面的校验与冻结。
    result.put("projectName", projectName);
    if (CopilotActionRegistry.FINDING_REVIEW.equals(action.id())) {
      result.put("status", status.toUpperCase(Locale.ROOT));
    }
    result.put("comment", comment == null ? "" : comment);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 报告生成提案：冻结 projectId、formats 与（综合报告的）assessmentId。
   *
   * <p>路由：{@code reportType=composite}（或显式给了 assessmentId）走综合报告，
   * 否则标准报告。综合报告需要检查表评估作业 id——用户没给就解析该项目**最新**作业并冻结，
   * 一个作业都没有时给可读拒绝：沉默降级成标准报告等于替用户换了货。
   */
  private Map<String, Object> proposeReport(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    long projectId = resolveProjectId(args);
    String reportType = normalizeReportType(text(args.get("reportType")));
    List<String> formats = CopilotActionRegistry.normalizeFormats(args.get("formats"));
    Long assessmentId = asLong(args.get("assessmentId"));
    String projectName = resolveProjectName(projectId);

    String summary;
    if ("composite".equals(reportType)) {
      if (assessmentId == null) {
        List<Map<String, Object>> assessments = assessmentService.list(projectId);
        if (assessments.isEmpty()) {
          String subject = projectName.isBlank() ? "项目 " + projectId : "项目「" + projectName + "」";
          throw new IllegalArgumentException(
              subject
                  + "还没有检查表评估作业，无法生成综合报告；请先在合规中心创建评估作业，"
                  + "或改用标准报告（reportType=standard）");
        }
        Object id = assessments.get(0).get("assessmentId");
        if (!(id instanceof Number number)) {
          // 作业行的 assessmentId 不是数字属于坏数据：拒绝而不是拿它去执行
          throw new IllegalArgumentException("评估作业数据异常，无法解析最新作业 id；请人工核对后重试");
        }
        assessmentId = number.longValue();
      }
      summary =
          "将基于项目「"
              + orEmpty(projectName)
              + "」的检查表评估作业 #"
              + assessmentId
              + " 生成综合报告（Word）。";
    } else {
      summary =
          "将基于项目「"
              + orEmpty(projectName)
              + "」最近一次已完成的扫描生成 "
              + formatLabel(formats)
              + " 标准报告（报告须有已完成的扫描与 report.json）。";
    }

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("reportType", reportType);
    frozen.put("formats", formats);
    if ("composite".equals(reportType)) {
      frozen.put("assessmentId", assessmentId);
    }
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("reportType", reportType);
    if ("composite".equals(reportType)) {
      previewRow.put("assessmentId", assessmentId);
    } else {
      previewRow.put("formats", formats);
    }
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("reportType", reportType);
    if ("composite".equals(reportType)) {
      result.put("assessmentId", assessmentId);
    }
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 仓库扫描提案：冻结 repoUrl / 分支 / preview，摘要带配额与白名单提示。
   *
   * <p>为什么摘要必须带提示：仓库扫描是三个新动作里唯一会「确认后必然失败」的——项目并发
   * 超限（429）或内网地址不在扫描器白名单。这两条失败模式只有用户确认前看到，提示才有价值。
   */
  private Map<String, Object> proposeRepoScan(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    long projectId = resolveProjectId(args);
    String repoUrl = text(args.get("repoUrl"));
    if (repoUrl == null || repoUrl.isBlank()) {
      throw new IllegalArgumentException(
          "缺少仓库地址：请提供 repoUrl（https/git 地址，扫描器将 clone 该仓库）");
    }
    String repoBranch = text(args.get("repoBranch"));
    boolean preview = Boolean.TRUE.equals(asBoolean(args.get("preview")));
    List<String> formats = CopilotActionRegistry.normalizeFormats(args.get("formats"));
    String projectName = resolveProjectName(projectId);

    String summary =
        "将对项目「"
            + orEmpty(projectName)
            + "」发起仓库扫描（"
            + repoUrl
            + (repoBranch == null || repoBranch.isBlank() ? "" : "，分支 " + repoBranch)
            + "）：每项目并发仓库扫描 ≤ 2（超出会返回 429），内网仓库地址需在扫描器白名单内，"
            + "否则扫描器会拒绝 clone；结果默认计入风险统计"
            + (preview ? "，本次已按预览（preview）处理" : "")
            + "。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("repoUrl", repoUrl);
    frozen.put("repoBranch", repoBranch == null ? "" : repoBranch);
    frozen.put("preview", preview);
    frozen.put("formats", formats);
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("repoUrl", repoUrl);
    previewRow.put("repoBranch", repoBranch == null ? "" : repoBranch);
    previewRow.put("preview", preview);
    List<Map<String, Object>> previewRows = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 上传制品扫描提案：冻结 objectKey 与制品名（附件端点已把文件存进 uploads/ 键约定）。
   *
   * <p>为什么 objectKey 必填且原样冻结：对象键来自**服务端**的附件存储回执（经 done 事件
   * 回给前端、随对话上下文给模型）——它不是用户输入，也不是模型可以拼造的路径。模型给不出
   * 真实键就在提案阶段拒绝，绝不猜；确认时按快照执行，不再重新解析。
   */
  private Map<String, Object> proposeUploadScan(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    long projectId = resolveProjectId(args);
    String objectKey = text(args.get("objectKey"));
    if (objectKey == null || objectKey.isBlank()) {
      throw new IllegalArgumentException(
          "缺少已上传制品的对象键：请提供 objectKey（来自本轮对话附件的对象键，"
              + "例如 uploads/<id>/<文件名>）");
    }
    String sourceObjectName = text(args.get("sourceObjectName"));
    if (sourceObjectName == null || sourceObjectName.isBlank()) {
      // 对象键的最后一段就是存储时的规范化文件名；缺声明时回填，摘要不至于说「未知制品」
      int slash = objectKey.lastIndexOf('/');
      sourceObjectName = slash >= 0 ? objectKey.substring(slash + 1) : objectKey;
    }
    long sizeBytes = asLong(args.get("sizeBytes")) == null ? 0L : asLong(args.get("sizeBytes"));
    List<String> formats = CopilotActionRegistry.normalizeFormats(args.get("formats"));
    String projectName = resolveProjectName(projectId);

    String summary =
        "将基于上传制品「"
            + sourceObjectName
            + "」"
            + (sizeBytes > 0 ? "(" + com.opensca.api.ai.CopilotChatUploadService.megabytes(sizeBytes)
                + " MB) " : "")
            + "为项目「"
            + orEmpty(projectName)
            + "」发起扫描（结果计入风险统计；平台上传扫描并发上限 3，超限返回 429）。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("objectKey", objectKey);
    frozen.put("sourceObjectName", sourceObjectName);
    frozen.put("sizeBytes", sizeBytes);
    frozen.put("formats", formats);
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("objectKey", objectKey);
    previewRow.put("sourceObjectName", sourceObjectName);
    List<Map<String, Object>> previewRows = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 取消扫描提案：冻结 scanTaskId 与提案时的任务状态。
   *
   * <p>租户校验就是 {@link ScanService#getTask} 本身（SQL 按 tenant_id 收窄）：他人的任务
   * 查不到，提案直接失败。提案时先读状态是为了让用户确认前就知道「要取消的是什么状态」；
   * 确认时终态与否以执行那一刻为准（见 {@link #confirm} 的 SCAN_CANCEL 分支）。
   */
  private Map<String, Object> proposeScanCancel(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    Long scanTaskId = asLong(args.get("scanTaskId"));
    if (scanTaskId == null) {
      throw new IllegalArgumentException(
          "缺少要取消的扫描任务 id：请提供 scanTaskId（可用 scans.recent 工具查询）");
    }
    ScanTaskDto task = scanService.getTask(scanTaskId);
    String summary =
        "将取消项目「"
            + orEmpty(task.projectName())
            + "」的扫描任务 #"
            + task.id()
            + "（当前状态 "
            + task.status()
            + "；仅排队中/运行中的任务可取消）。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("scanTaskId", scanTaskId);
    frozen.put("scanStatus", task.status());
    frozen.put("projectName", task.projectName());
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("scanTaskId", task.id());
    previewRow.put("status", task.status());
    previewRow.put("projectName", task.projectName());
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", task.projectName());
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 客户建档提案：冻结 name / code / description（纯创建动作，无 id 需要解析）。
   *
   * <p>权限说明见 {@link CopilotActionRegistry} 的 CUSTOMER_CREATE 注释：复用 {@code project:edit}。
   * 名称必填在提案阶段拦截（客户名是建档的最小信息）；编号缺省由 CustomerService 自动生成，
   * 这里不预生成——生成规则（CUST-时间戳）属于底层服务，复述一份只会分叉。
   */
  private Map<String, Object> proposeCustomerCreate(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    String name = text(args.get("name"));
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("缺少客户名称：请提供 name（建档后可在客户中心补录其它字段）");
    }
    String code = text(args.get("code"));
    String description = text(args.get("description"));

    String summary =
        "将创建客户「"
            + name.strip()
            + "」"
            + (code == null || code.isBlank() ? "" : "（编号 " + code.strip() + "）")
            + "。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("name", name.strip());
    frozen.put("code", orEmpty(code));
    frozen.put("description", orEmpty(description));
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("name", name.strip());
    previewRow.put("code", orEmpty(code));
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 项目建档提案：解析归属客户并冻结 customerId（与项目名一起）。
   *
   * <p>客户解析规则：customerId 显式给出时经 {@link CustomerService#get} 校验归属（SQL 按租户
   * 收窄，跨租户/不存在统一 404）；customerKeyword 由 {@link CustomerService#list()}（本身就是
   * 租户内清单）按名称包含匹配——命中多个**拒绝**而不是随便挑一个，建档挂错客户比挂不上更难纠正；
   * 两者都没给则项目暂不挂客户（合法：创建后可在客户详情里登记）。
   */
  private Map<String, Object> proposeProjectCreate(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    String name = text(args.get("name"));
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("缺少项目名称：请提供 name");
    }
    String code = text(args.get("code"));

    Long customerId = asLong(args.get("customerId"));
    String customerKeyword = text(args.get("customerKeyword"));
    String customerName = "";
    if (customerId != null) {
      // get 按租户过滤：跨租户的客户查不到，统一 404（不泄露存在性）
      Map<String, Object> customer = customerService.get(customerId);
      customerName = orEmpty(text(customer.get("name")));
    } else if (customerKeyword != null && !customerKeyword.isBlank()) {
      customerId = resolveCustomerIdByKeyword(customerKeyword.strip());
      customerName = orEmpty(text(customerService.get(customerId).get("name")));
    }

    String summary =
        "将创建项目「"
            + name.strip()
            + "」"
            + (customerId == null
                ? "（暂不挂客户，建档后可在客户详情登记）"
                : "并挂到客户「" + customerName + "」下")
            + "。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("name", name.strip());
    frozen.put("code", orEmpty(code));
    if (customerId != null) {
      frozen.put("customerId", customerId);
      frozen.put("customerName", customerName);
    }
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("name", name.strip());
    previewRow.put("code", orEmpty(code));
    if (customerId != null) {
      previewRow.put("customerId", customerId);
      previewRow.put("customerName", customerName);
    }
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    if (customerId != null) {
      result.put("customerId", customerId);
      result.put("customerName", customerName);
    }
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 按名称关键字解析唯一客户（服务端解析，关键字不进执行参数）。
   *
   * <p>客户清单本身按租户收窄（{@link CustomerService#list}），所以这里不存在跨租户命中；
   * 要拒绝的只有「匹配不到」与「匹配到多个」——写操作按模糊匹配随便挑一个客户，
   * 等于让用户确认了他没看过的归属关系。
   */
  private long resolveCustomerIdByKeyword(String keyword) {
    List<Map<String, Object>> matched =
        customerService.list().stream()
            .filter(
                customer -> {
                  Object name = customer.get("name");
                  return name != null
                      && String.valueOf(name).toLowerCase(Locale.ROOT)
                          .contains(keyword.toLowerCase(Locale.ROOT));
                })
            .toList();
    if (matched.isEmpty()) {
      throw new IllegalArgumentException(
          "没有找到名称匹配「" + keyword + "」的客户，请确认客户名后重试，或不挂客户直接建档");
    }
    if (matched.size() > 1) {
      String names =
          matched.stream()
              .limit(5)
              .map(
                  customer ->
                      customer.get("name") + "(" + customer.get("id") + ")")
              .collect(Collectors.joining("、"));
      throw new IllegalArgumentException(
          "关键字「"
              + keyword
              + "」匹配到 "
              + matched.size()
              + " 个客户（"
              + names
              + "），请提供更精确的关键字或直接给出 customerId");
    }
    Object id = matched.get(0).get("id");
    if (!(id instanceof Number number)) {
      // 客户行 id 不是数字属于坏数据：拒绝而不是拿它去建项目
      throw new IllegalArgumentException("客户数据异常，无法解析客户 id；请人工核对后重试");
    }
    return number.longValue();
  }

  /**
   * 修复建议草稿生成提案：冻结 findingId 与风险摘要，并在提案阶段预检 AI 可用性。
   *
   * <p>为什么提案就要查 {@code status()}：草稿生成是四个新动作里唯一「确认后大概率失败」的——
   * AI 大模型未配置时 503。失败模式只有用户确认前看到，提示才有价值（与批次②仓库扫描的
   * 配额提示同一思路）。确认时的 503/429/502 仍原样透出（见 {@link #executeRemediationGenerate}）：
   * 预检与执行之间配置可能变化，执行侧以底层服务为准。
   */
  private Map<String, Object> proposeRemediationGenerate(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    Long findingId = asLong(args.get("findingId"));
    if (findingId == null) {
      throw new IllegalArgumentException(
          "缺少风险 id：请提供 findingId（可用 findings.top / findings.stats 查询）");
    }
    // getFinding 按租户过滤：跨租户/不存在统一 404，不泄露存在性
    FindingDto finding = findingService.getFinding(findingId);

    Map<String, Object> draftStatus = remediationDraftService.status();
    if (!Boolean.TRUE.equals(draftStatus.get("enabled"))) {
      throw new IllegalArgumentException(
          "修复建议草稿功能已关闭（OPENSCA_REMEDIATION_ENABLED=false），无法生成草稿");
    }
    if (!Boolean.TRUE.equals(draftStatus.get("llmAvailable"))) {
      throw new IllegalArgumentException(
          "AI 大模型未启用或未配置：请在「AI 大模型配置」中启用 LLM 并填写 Endpoint 与 API Key 后重试");
    }

    String title = finding.title() == null ? "" : finding.title();
    String summary =
        "将为风险「"
            + title
            + "」（#"
            + findingId
            + "）生成 AI 修复建议草稿（生成后进入草稿箱，需人工审核）。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("findingId", findingId);
    frozen.put("findingTitle", title);
    frozen.put("severity", finding.severity() == null ? "" : finding.severity());
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("findingId", findingId);
    previewRow.put("title", title);
    previewRow.put("severity", finding.severity());
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 资产创建提案：解析目标项目（显式 id 也先做租户校验）并冻结 name / version。
   *
   * <p>与复核动作不同，这里显式 projectId 也要先 {@code getProject}：资产创建的租户校验在
   * {@link AssetService#createAsset} 里是确认时的 ForbiddenException，提案时不校验的话用户会
   * 拿到一张点下去必然 403 的卡片——正好与 propose 的权限前置是同一条原则。
   */
  private Map<String, Object> proposeAssetCreate(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    long projectId = resolveProjectId(args);
    ProjectDto project = projectService.getProject(projectId);
    String name = text(args.get("name"));
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("缺少资产名称：请提供 name（组件名）");
    }
    String version = text(args.get("version"));
    String projectName = project.name() == null ? "" : project.name();

    String summary =
        "将在项目「"
            + orEmpty(projectName)
            + "」下创建资产「"
            + name.strip()
            + (version == null || version.isBlank() ? "" : "@" + version.strip())
            + "」（扫描同步会合并同名同版本组件，不覆盖人工维护的字段）。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("name", name.strip());
    frozen.put("version", orEmpty(version));
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("name", name.strip());
    previewRow.put("version", orEmpty(version));
    List<Map<String, Object>> preview = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, preview, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 阶段流转提案：转移合法性预检复用 {@link ProjectStageService#validateTransition}，绝不复制规则。
   *
   * <p>两道校验的语义不同，必须分开：
   * <ul>
   *   <li><b>跳步 / 回退 / 非法状态 → 可读拒绝（不产出提案）</b>：{@code validateTransition}
   *       抛出的 {@code StateConflictException} 原样透出——那是同一份状态机给人看的文案，
   *       这里包一层只会丢信息（与简报的「透出文案」约束逐字一致）；</li>
   *   <li><b>COMPLETED 数据门禁 → 提案放行，失败清单进 preview</b>（设计决定）：用户应当先看到
   *       「缺什么证据」再决定是补证据、提例外还是强行确认——confirm 时 {@code changeStatus}
   *       还会再拦一次，这里放行不会变成「门禁被绕过」。</li>
   * </ul>
   *
   * <p>为什么当前状态读 {@code listStages}：它是既有的租户隔离读路径（跨租户 404），
   * 每阶段带 status；为预检再写一条只查单阶段的 SQL 就是第二份口径。越界 stageNo
   * 在任何数据库交互之前拒绝（与 {@link #propose} 的「先校验后查库」同序）。
   */
  private Map<String, Object> proposeStageTransition(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    Long stageNoBoxed = asLong(args.get("stageNo"));
    int stageNo = stageNoBoxed == null ? 0 : stageNoBoxed.intValue();
    if (stageNo < 1 || stageNo > ProjectStageService.STAGE_KEYS.length) {
      throw new IllegalArgumentException(
          "阶段号必须是 1-7 的整数（收到 " + (stageNoBoxed == null ? "缺省" : stageNo)
              + "）；可用 stages.list 工具查询当前阶段");
    }
    String target = text(args.get("status"));
    // 注册表四值白名单：NOT_STARTED 等在查库前就拒绝。原始值进文案，不替模型纠正拼写。
    if (target == null || target.isBlank()
        || !STAGE_TARGET_STATUSES.contains(target)) {
      throw new IllegalArgumentException(
          "目标状态仅支持 PENDING/IN_PROGRESS/COMPLETED/BLOCKED（收到 \""
              + orEmpty(target) + "\"）");
    }

    long projectId = resolveProjectId(args);
    // M1 归属预检：显式 projectId 跨租户时提案期可读拒绝，不发确认时必然 404 的死卡。
    // 在阶段清单读取之前：跨租户项目连「阶段列表」都不该查（stageListItems 在生产路径会被
    // 租户过滤折叠成空，产出误导性的「没有阶段 N」）。
    requireProjectOwned(projectId);
    // 当前阶段状态：租户隔离的既有读路径。items 里的 status 直接用（服务层写入时已是大写四值）。
    List<Map<String, Object>> stageItems = stageListItems(projectId);
    String current = null;
    for (Map<String, Object> item : stageItems) {
      if (item != null && Integer.valueOf(stageNo).equals(
              ((Number) item.get("stageNo")).intValue())) {
        current = text(item.get("status"));
        break;
      }
    }
    if (current == null) {
      throw new IllegalArgumentException("项目 " + projectId + " 没有阶段 " + stageNo
          + "，无法流转；可用 stages.list 工具确认阶段清单");
    }

    // P0 转移合法性：拒绝语义（跳步/回退/终态）原样透出，不包一层。
    projectStageService.validateTransition(current, target, stageNo, projectId);

    String owner = text(args.get("owner"));
    if (owner != null && owner.strip().length() > 120) {
      throw new IllegalArgumentException("负责人过长（上限 120 字符），请缩短后重试");
    }
    String note = text(args.get("note"));
    if (note != null && note.strip().length() > 500) {
      throw new IllegalArgumentException("备注过长（上限 500 字符），请缩短后重试");
    }

    String projectName = resolveProjectName(projectId);
    List<Map<String, Object>> previewRows = new ArrayList<>(1);
    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("stageNo", stageNo);
    previewRow.put("fromStatus", current);
    previewRow.put("status", target);
    if (owner != null && !owner.isBlank()) {
      previewRow.put("owner", owner);
    }
    if (note != null && !note.isBlank()) {
      previewRow.put("note", note);
    }

    // COMPLETED 数据门禁：只做「让用户先看到」的预检，不拦提案（设计决定）。
    // 门禁失败清单逐条拼进同一行 preview 文本；confirm 时 changeStatus 会再判一次。
    if (ProjectStageService.STATUS_COMPLETED.equals(target)) {
      Map<String, Object> gate = projectStageService.evaluateCompletionGate(stageNo, projectId);
      List<Map<String, Object>> failures = gateFailures(gate);
      if (!failures.isEmpty()) {
        StringBuilder gateText = new StringBuilder("门禁预检未过（确认执行会被拦截），未满足：");
        for (int i = 0; i < failures.size(); i++) {
          if (i > 0) {
            gateText.append("；");
          }
          gateText.append("「").append(failures.get(i).get("message")).append("」");
        }
        // P1 截断：preview 的 gateMessage 是 UI 单行文本，失败清单极长时截到 500 字符，
        // 语义已在（未过 + 有失败项），全量清单确认执行时 409 body 仍会完整给出。
        if (gateText.length() > 500) {
          gateText.setLength(499);
          gateText.append("…");
        }
        previewRow.put("gate", "FAILED");
        previewRow.put("gateMessage", gateText.toString());
      }
    }

    String summary =
        "将把项目「"
            + orEmpty(projectName)
            + "」的阶段 "
            + stageNo
            + " 从 "
            + current
            + " 推进到 "
            + target
            + (previewRow.get("gate") != null ? "（门禁预检未过，确认执行会被拦截）" : "")
            + "。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("stageNo", stageNo);
    frozen.put("status", target);
    frozen.put("owner", orEmpty(owner));
    frozen.put("note", orEmpty(note));
    frozen.put("summary", summary);

    previewRows.add(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 阶段证据登记提案：kind 分流校验，file 的 objectKey 必须 uploads/ 前缀（防拼造）。
   *
   * <p>为什么 objectKey 要前缀校验：它名义上来自「本轮对话附件的存储回执」，模型给不出真实键
   * 就该拒绝而不是猜——与 {@link #proposeUploadScan} 的「冻结不 statObject、仅非空校验」先例
   * 一致，执行期才校验对象存在性；但 {@code uploads/} 前缀是注册表描述里写明的硬约定
   * （对象存储里证据/附件只落这个前缀下），提案期就能拦住拼造的任意路径。
   */
  private Map<String, Object> proposeEvidenceAdd(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    String kind = text(args.get("kind"));
    // 与 riskLevel 同一口径：模型给的值先 strip 再小写比对（"FILE"/"Link" 都认），非白名单拒绝。
    String normalizedKind = kind == null ? "" : kind.strip().toLowerCase(Locale.ROOT);
    if (!"link".equals(normalizedKind) && !"file".equals(normalizedKind)) {
      throw new IllegalArgumentException(
          "证据类型仅支持 link（登记链接）/ file（落位附件），收到 \"" + orEmpty(kind) + "\"");
    }

    long projectId = resolveProjectId(args);
    Long stageNoBoxed = asLong(args.get("stageNo"));
    int stageNo = stageNoBoxed == null ? 0 : stageNoBoxed.intValue();
    if (stageNo < 1 || stageNo > ProjectStageService.STAGE_KEYS.length) {
      throw new IllegalArgumentException("阶段号必须是 1-7 的整数；可用 stages.list 工具查询");
    }

    String linkUrl = text(args.get("linkUrl"));
    // P3 strip：objectKey 与 linkUrl 对称——模型转述附件回执时可能带首尾空白，
    // strip 后再过 uploads/ 前缀校验，冻结与落位用的键才是逐字一致的。
    String rawObjectKey = text(args.get("objectKey"));
    String objectKey = rawObjectKey == null ? null : rawObjectKey.strip();
    String description = text(args.get("description"));
    if ("link".equals(normalizedKind)) {
      if (linkUrl == null || linkUrl.isBlank()) {
        throw new IllegalArgumentException(
            "kind=link 时必须提供 linkUrl（证据链接地址）；文件请改用 kind=file 并给 objectKey");
      }
      String trimmed = linkUrl.strip();
      if (!trimmed.toLowerCase(Locale.ROOT).startsWith("http://")
          && !trimmed.toLowerCase(Locale.ROOT).startsWith("https://")) {
        throw new IllegalArgumentException(
            "linkUrl 必须以 http(s):// 开头，收到 \"" + linkUrl + "\"");
      }
    } else {
      if (objectKey == null || objectKey.isBlank()) {
        throw new IllegalArgumentException(
            "kind=file 时必须提供 objectKey（本轮对话附件的对象键，形如 uploads/<id>/<文件名>）；"
                + "链接请改用 kind=link 并给 linkUrl");
      }
      if (!objectKey.startsWith("uploads/")) {
        throw new IllegalArgumentException(
            "objectKey 必须以 uploads/ 开头（本轮对话附件的对象键），禁止自行拼造路径；"
                + "收到 \"" + objectKey + "\"");
      }
    }
    if (description != null && description.strip().length() > 300) {
      throw new IllegalArgumentException("证据说明过长（上限 300 字符），请缩短后重试");
    }

    // M1 归属预检：放在参数校验之后、落库之前——与 findingId 归属预检同一层级
    //（先挡模型自损的坏参数，再查归属），既有参数校验的拒绝语义不受影响。
    requireProjectOwned(projectId);

    String projectName = resolveProjectName(projectId);

    String summary =
        "将为项目「"
            + orEmpty(projectName)
            + "」的阶段 "
            + stageNo
            + " 登记证据（"
            + ("link".equals(normalizedKind)
                ? "链接：" + linkUrl.strip()
                : "文件：" + objectKey)
            + "）。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("stageNo", stageNo);
    frozen.put("kind", normalizedKind);
    frozen.put("linkUrl", orEmpty("link".equals(normalizedKind) ? linkUrl.strip() : null));
    frozen.put("objectKey", orEmpty(objectKey));
    frozen.put("description", orEmpty(description));
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("stageNo", stageNo);
    previewRow.put("kind", normalizedKind);
    if ("link".equals(normalizedKind)) {
      previewRow.put("linkUrl", linkUrl.strip());
    } else {
      previewRow.put("objectKey", objectKey);
    }
    if (description != null && !description.isBlank()) {
      previewRow.put("description", description);
    }
    List<Map<String, Object>> previewRows = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 例外审批提案（ADMIN 前置判定 + 全字段提案期校验）。
   *
   * <p>为什么非 ADMIN 在提案阶段就拒绝（用户拍板）：例外是豁免阶段门禁的管理员动作，
   * 让普通用户拿到一张「点下去必然 403」的卡片没有意义——文案直接引导找管理员
   * （与 {@link AdminGuard#requireAdmin} 的角色集合口径一致：任一 ADMIN 即通过）。
   * 这是第一个按角色拦提案的动作；确认侧 Task 4 仍会再判一次，两侧不混。
   *
   * <p>其余校验全部在提案期完成：riskLevel 白名单、validUntil 解析与 ≥ 今天、
   * reason/compensation/approver 限长、findingId 归属预检（可选字段，有值才查）——
   * 口径与 {@code ProjectExceptionService.create} 对齐（提案期可读拒绝 vs 确认侧保持
   * PENDING + 可读错误，两条路径语义不得混）。
   */
  private Map<String, Object> proposeExceptionCreate(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    // ADMIN 前置判定：读当前会话用户的角色集合（同一 actor 取法：TenantContext），
    // 任一角色为 ADMIN（大小写不敏感，AdminGuard 同口径）即放行。
    if (actor.roles() == null
        || actor.roles().stream().noneMatch(role -> "ADMIN".equalsIgnoreCase(role))) {
      throw new IllegalArgumentException(
          "例外审批是管理员专属动作：当前账号不是管理员，无法起草例外提案；请联系管理员，"
              + "或由管理员在例外与 VEX 页面直接登记");
    }

    long projectId = resolveProjectId(args);
    Long findingId = asLong(args.get("findingId"));
    String riskLevel = text(args.get("riskLevel"));
    String normalizedRiskLevel = riskLevel == null ? "" : riskLevel.strip().toLowerCase(Locale.ROOT);
    if (!RISK_LEVELS.contains(normalizedRiskLevel)) {
      throw new IllegalArgumentException(
          "风险等级仅支持 critical/high/medium/low（收到 \"" + orEmpty(riskLevel) + "\"）");
    }
    String reason = text(args.get("reason"));
    if (reason == null || reason.isBlank()) {
      throw new IllegalArgumentException("缺少例外原因：请说明为什么不能修复该风险或为什么接受它");
    }
    if (reason.strip().length() > 500) {
      throw new IllegalArgumentException("例外原因过长（上限 500 字符），请缩短后重试");
    }
    String compensation = text(args.get("compensation"));
    if (compensation == null || compensation.isBlank()) {
      throw new IllegalArgumentException("缺少补偿措施：请说明接受风险后的缓解手段（如 WAF 规则、人工巡检）");
    }
    if (compensation.strip().length() > 500) {
      throw new IllegalArgumentException("补偿措施过长（上限 500 字符），请缩短后重试");
    }
    String approver = text(args.get("approver"));
    if (approver == null || approver.isBlank()) {
      throw new IllegalArgumentException("缺少审批人：请提供审批人姓名/账号（业务留痕）");
    }
    if (approver.strip().length() > 80) {
      throw new IllegalArgumentException("审批人过长（上限 80 字符），请缩短后重试");
    }
    String validUntilRaw = text(args.get("validUntil"));
    if (validUntilRaw == null || validUntilRaw.isBlank()) {
      throw new IllegalArgumentException(
          "缺少有效期：请提供 validUntil（YYYY-MM-DD 格式，必须 ≥ 今天）");
    }
    LocalDate validUntil;
    try {
      validUntil = LocalDate.parse(validUntilRaw.strip());
    } catch (DateTimeParseException ex) {
      throw new IllegalArgumentException(
          "有效期格式必须是 YYYY-MM-DD（收到 \"" + validUntilRaw + "\"）");
    }
    if (validUntil.isBefore(LocalDate.now())) {
      throw new IllegalArgumentException(
          "有效期必须 ≥ 今天（收到 " + validUntil + "）；过期例外的门禁豁免无意义");
    }

    // findingId 归属预检（可选字段）：有值才查，getFinding 按租户过滤；
    // 存在但属于其它项目 → 可读拒绝，不给一张确认时必然 404 的卡片。
    String findingTitle = "";
    if (findingId != null) {
      FindingDto finding = findingService.getFinding(findingId);
      if (finding == null || finding.projectId() == null
          || finding.projectId().longValue() != projectId) {
        throw new IllegalArgumentException(
            "风险 " + findingId + " 不属于该项目（projectId=" + projectId + "），"
                + "请用该项目下的 findingId（可用 findings.top / findings.stats 查询）");
      }
      findingTitle = finding.title() == null ? "" : finding.title();
    }

    String projectName = resolveProjectName(projectId);
    String summary =
        "将为项目「"
            + orEmpty(projectName)
            + "」起草例外审批（"
            + normalizedRiskLevel
            + (findingId == null ? "" : "，关联风险「" + findingTitle + "」#" + findingId)
            + "，有效期至 "
            + validUntil
            + "）：例外只豁免阶段门禁，不改变风险事实，须管理员确认生效。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("findingId", findingId);
    frozen.put("riskLevel", normalizedRiskLevel);
    frozen.put("reason", reason.strip());
    frozen.put("compensation", compensation.strip());
    frozen.put("approver", approver.strip());
    frozen.put("validUntil", validUntil.toString());
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    if (findingId != null) {
      previewRow.put("findingId", findingId);
    }
    previewRow.put("riskLevel", normalizedRiskLevel);
    previewRow.put("validUntil", validUntil.toString());
    previewRow.put("approver", approver.strip());
    List<Map<String, Object>> previewRows = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 例外撤销提案：ADMIN 前置 + 例外存在性/ACTIVE 预检（经 {@code projectExceptionService.list}）。
   *
   * <p>与 {@link #proposeExceptionCreate} 同款：ADMIN 前置判定（非管理员可读拒绝、不产提案——
   * 撤销是管理员动作，提案期不拦用户会拿到一张确认时必然 403 的卡）；执行参数只冻结
   * {@code projectId/projectName/exceptionId/summary}，不复制模型给的其它字段。
   *
   * <p>存在性与状态预检经 {@code projectExceptionService.list(projectId)}（读路径，租户过滤
   * 由服务内部保证）：id 不在清单里 → 「例外不存在或不属于该项目」；已 REVOKED/EXPIRED →
   * 可读拒绝「已撤销或已过期，无需再撤销」。只拦 ACTIVE 之外的终态：预检与确认执行之间
   * 的状态漂移（预检后恰好被别人撤销）由确认侧服务层的 409 可读透出兜底。
   */
  private Map<String, Object> proposeExceptionRevoke(
      CopilotActionRegistry.ActionDef action,
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      Map<String, Object> args) {
    // ADMIN 前置判定（与 proposeExceptionCreate 同款：读当前会话用户的角色集合，任一角色
    // 为 ADMIN（大小写不敏感，AdminGuard 同口径）即放行）。
    if (actor.roles() == null
        || actor.roles().stream().noneMatch(role -> "ADMIN".equalsIgnoreCase(role))) {
      throw new IllegalArgumentException(
          "例外撤销是管理员专属动作：当前账号不是管理员，无法发起撤销提案；请联系管理员，"
              + "或由管理员在例外与 VEX 页面直接撤销");
    }

    long projectId = resolveProjectId(args);
    Long exceptionId = asLong(args.get("exceptionId"));
    if (exceptionId == null) {
      throw new IllegalArgumentException(
          "缺少 exceptionId：请用 exceptions.list 工具查询要撤销的例外审批 id 后重试");
    }

    // 存在性与归属预检：经 list（内部 requireProjectName 已做租户过滤，跨租户 404 可读透出）。
    Map<String, Object> listed = projectExceptionService.list(projectId);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items =
        listed == null || listed.get("items") == null
            ? List.of()
            : (List<Map<String, Object>>) listed.get("items");
    Map<String, Object> target = null;
    for (Map<String, Object> item : items) {
      Object id = item.get("id");
      if (id instanceof Number number && number.longValue() == exceptionId) {
        target = item;
        break;
      }
    }
    if (target == null) {
      throw new IllegalArgumentException(
          "例外 " + exceptionId + " 不存在或不属于项目 " + projectId
              + "；请用 exceptions.list 工具确认要撤销的例外 id");
    }
    String status = text(target.get("status"));
    if (!"ACTIVE".equalsIgnoreCase(status == null ? "" : status.strip())) {
      throw new IllegalArgumentException(
          "该例外已撤销或已过期，无需再撤销（当前状态 " + status + "）");
    }
    String riskLevel = text(target.get("riskLevel"));
    Object validUntil = target.get("validUntil");

    String projectName = resolveProjectName(projectId);
    String summary =
        "将为项目「"
            + orEmpty(projectName)
            + "」撤销例外审批 #"
            + exceptionId
            + (riskLevel == null || riskLevel.isBlank() ? "" : "（" + riskLevel + "）")
            + (validUntil == null ? "" : "，有效期至 " + validUntil)
            + "：撤销后闭环阶段门禁立即恢复拦截。须管理员确认生效。";

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", projectName);
    frozen.put("exceptionId", exceptionId);
    frozen.put("summary", summary);

    Map<String, Object> previewRow = new LinkedHashMap<>();
    previewRow.put("projectId", projectId);
    previewRow.put("exceptionId", exceptionId);
    if (riskLevel != null && !riskLevel.isBlank()) {
      previewRow.put("riskLevel", riskLevel);
    }
    if (validUntil != null) {
      previewRow.put("validUntil", String.valueOf(validUntil));
    }
    List<Map<String, Object>> previewRows = List.of(previewRow);

    String proposalId =
        insertProposal(conversationId, tenantId, actor, action.id(), frozen, previewRows, 1);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", 1);
    result.put("projectName", projectName);
    result.put("summary", summary);
    result.put("preview", previewRows);
    result.put("expiresAt", expiresAt().toString());
    return result;
  }

  /**
   * 提案行落库（各动作共用）：expires_at = now + 10min。
   *
   * @return 提案 id
   */
  private String insertProposal(
      Long conversationId,
      Long tenantId,
      AuthService.SessionUser actor,
      String actionId,
      Map<String, Object> frozen,
      List<Map<String, Object>> preview,
      int targetCount) {
    String proposalId = UUID.randomUUID().toString();
    jdbcTemplate.update(
        INSERT_PROPOSAL,
        proposalId,
        tenantId,
        actor.id(),
        conversationId,
        actionId,
        json.write(frozen),
        json.write(preview),
        targetCount,
        Timestamp.from(expiresAt()));
    return proposalId;
  }

  /** 报告格式的中文标签（摘要用）：["html","json"] → "HTML/JSON"。 */
  private static String formatLabel(List<String> formats) {
    return formats.stream()
        .map(format -> format.toUpperCase(Locale.ROOT))
        .collect(Collectors.joining("/"));
  }

  /** reportType 规范化：小写、白名单（standard/composite），空值回退 standard。 */
  private static String normalizeReportType(String raw) {
    if (raw == null || raw.isBlank()) {
      return "standard";
    }
    String key = raw.strip().toLowerCase(Locale.ROOT);
    if (!"standard".equals(key) && !"composite".equals(key)) {
      throw new IllegalArgumentException(
          "不支持的报告类型：\"" + raw + "\"，仅支持 standard（标准报告）/ composite（综合报告）");
    }
    return key;
  }

  /**
   * 提案卡片的项目名：仅用于展示，取不到时返回空串。
   *
   * <p>提案的权威校验（角色、状态、目标、上限）已经完成；项目名只是说明性字段，
   * 不能在最后一步把「可提案」变成「不可提案」。
   */
  private String resolveProjectName(long projectId) {
    try {
      ProjectDto project = projectService.getProject(projectId);
      return project == null || project.name() == null ? "" : project.name();
    } catch (NotFoundException ex) {
      // 项目名只是说明性字段；取不到不改变「能不能提案」的结论，也不掩盖其它数据访问异常。
      return "";
    }
  }

  /**
   * 解析出唯一的目标项目。
   *
   * <p>{@code projectId} 显式给出时直接采用（租户归属由 {@code listFindings} 的项目过滤兜底）；
   * 否则用 {@code projectKeyword} 搜索。命中多个项目时**拒绝**：写操作按名称模糊匹配随便挑一个，
   * 等于让用户确认了他没看过的项目。命中 0 个同样拒绝并给出可读原因。
   */
  private long resolveProjectId(Map<String, Object> args) {
    Long explicit = asLong(args.get("projectId"));
    if (explicit != null) {
      return explicit;
    }

    String keyword = text(args.get("projectKeyword"));
    if (keyword == null || keyword.isBlank()) {
      throw new IllegalArgumentException(
          "缺少目标项目：请提供 projectId，或用 projectKeyword 描述项目名/编号");
    }

    List<ProjectDto> matched = projectService.searchProjects(keyword, null);
    if (matched.isEmpty()) {
      throw new IllegalArgumentException(
          "没有找到名称或编号匹配「" + keyword + "」的项目，请确认项目名后重试");
    }
    if (matched.size() > 1) {
      String names =
          matched.stream()
              .limit(5)
              .map(project -> project.name() + "(" + project.id() + ")")
              .collect(Collectors.joining("、"));
      throw new IllegalArgumentException(
          "关键字「"
              + keyword
              + "」匹配到 "
              + matched.size()
              + " 个项目（"
              + names
              + "），请提供更精确的关键字或直接给出 projectId");
    }
    return matched.get(0).id();
  }

  /**
   * 显式 projectId 的廉价归属预检（M1 加固，2026-12-19 阶段编排批次）。
   *
   * <p>{@link #resolveProjectId} 对显式 projectId 直接采用，租户归属原本只能等下游服务
   * 校验——那意味着用户会拿到一张确认时必然 404 的卡片（与 {@code findingId} 归属预检
   * 保护的语义相同）。这里用 {@code projectService.getProject} 的租户过滤兜一次：
   * 跨租户/不存在都在提案期给出可读拒绝，不发死卡。
   *
   * <p>只挡「确认时必然失败」的提案，不复制下游服务的业务校验（阶段存在性、状态机等
   * 仍由各自服务在提案预检与执行时判定）。
   *
   * @throws IllegalArgumentException 项目不存在或不属于当前租户（跨租户 404 的可读转述）
   */
  private void requireProjectOwned(long projectId) {
    try {
      ProjectDto project = projectService.getProject(projectId);
      if (project == null) {
        throw new IllegalArgumentException(
            "项目不存在或不属于当前租户: " + projectId + "，请用当前租户下的 projectId 重新发起");
      }
    } catch (NotFoundException ex) {
      throw new IllegalArgumentException(
          "项目不存在或不属于当前租户: " + projectId
              + "，请确认 projectId 后重试（可用项目搜索工具查询当前租户的项目）");
    }
  }

  /** 取字符串参数：不做 trim，保留模型原始值（状态校验依赖这一点）。 */
  private static String text(Object value) {
    return value == null ? null : String.valueOf(value);
  }

  /**
   * 例外审批的合法风险等级（critical/high/medium/low）：与 {@code ProjectExceptionService}
   * 的白名单同源口径（提案侧归一小写比对，冻结值统一小写）。
   */
  private static final Set<String> RISK_LEVELS = Set.of("critical", "high", "medium", "low");

  /**
   * stage.transition 的合法目标状态四值：与 {@code ProjectStageService} 的 P0 状态机同源
   * （四个 STATUS_* 公开常量拼出同一份集合，不复制字面量）。NOT_STARTED 等一律拒绝。
   */
  private static final Set<String> STAGE_TARGET_STATUSES =
      Set.of(
          ProjectStageService.STATUS_PENDING,
          ProjectStageService.STATUS_IN_PROGRESS,
          ProjectStageService.STATUS_COMPLETED,
          ProjectStageService.STATUS_BLOCKED);

  /**
   * 阶段列表里的 items（阶段流转提案预检用）。
   *
   * <p>复用 {@link ProjectStageService#listStages}（租户隔离读路径），只取 items；
   * 服务层不可用时（异常注入/装配缺失）折叠成空列表，走到「没有阶段」的可读拒绝——
   * 预检失败不该变成 500。
   */
  private List<Map<String, Object>> stageListItems(long projectId) {
    try {
      Object items = projectStageService.listStages(projectId).get("items");
      return items instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
    } catch (RuntimeException ex) {
      log.warn("阶段清单读取失败（提案预检按无阶段拒绝）: projectId={}", projectId, ex);
      return List.of();
    }
  }

  /** 门禁结论里的失败规则列表（{@code evaluateCompletionGate} 的 failures 字段）。 */
  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> gateFailures(Map<String, Object> gate) {
    if (gate == null) {
      return List.of();
    }
    Object value = gate.get("failures");
    return value instanceof List ? (List<Map<String, Object>>) value : List.of();
  }

  /** 面向展示的文本：缺字段时给空串（前端按空串省略整行，避免多一种 null 形态）。 */
  private static String orEmpty(String value) {
    return value == null ? "" : value;
  }

  /** 取长整型参数；数字或可解析的数字串之外一律视为未提供。 */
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

  /** 取布尔参数：Boolean 原样返回，字符串按 "true" 判定，其余视为未提供（false）。 */
  private static boolean asBoolean(Object value) {
    if (value instanceof Boolean bool) {
      return bool;
    }
    String raw = text(value);
    return raw != null && "true".equalsIgnoreCase(raw.strip());
  }

  /** 提案有效期统一入口：now + 10min。 */
  private static Instant expiresAt() {
    return Instant.now().plus(PROPOSAL_TTL);
  }

  // ── 确认执行 / 取消 / 待确认列表（Task 4）──────────────────────

  private static final String STATUS_PENDING = "PENDING";
  private static final String STATUS_EXPIRED = "EXPIRED";
  private static final String PROPOSAL_TARGET_TYPE = "copilot_action_proposal";

  /**
   * HITL 关闭时可自动确认一次的「安全清单」（V36 工具栏批次）。
   *
   * <p>为什么是这四个：它们要么生成新产物（报告、修复建议草稿——进入草稿/报告箱后仍需人工
   * 审核推进），要么停掉一个进行中的任务（取消扫描——止损类操作），要么把风险状态推进到
   * 复核结论（复核——本就是人工判断的表达）。这些动作的后果**可追溯、可撤销语义强、
   * 不消耗外部资源**。而 scan.create.repo/upload（消耗扫描配额、拉取外部仓库）、
   * customer/project/asset.create（创建档案实体）、finding.retest（触发复测作业）是
   * **硬底线**：无论 hitl 与否都必须等用户点确认——清单与硬底线的交集恒为空，
   * {@code CopilotActionServiceHitlTest} 把这条钉死。
   */
  public static final Set<String> HITL_AUTO_CONFIRM_ACTIONS = Set.of(
      CopilotActionRegistry.REPORT_GENERATE,
      CopilotActionRegistry.REMEDIATION_GENERATE,
      CopilotActionRegistry.SCAN_CANCEL,
      CopilotActionRegistry.FINDING_REVIEW);

  /** 审计动作名：一次确认执行一条审计，能独立回答「谁确认了哪份提案、实际改了哪些 id」。 */
  private static final String AUDIT_ACTION_EXECUTE = AuditService.ACTION_COPILOT_ACTION_EXECUTE;

  /**
   * 读一行提案。
   *
   * <p>归属校验写在 SQL 里（{@code tenant_id + user_id}），不是取回后再判断：他人的提案与不存在
   * 的提案都返回 0 行，调用方统一抛 404。若先按 id 取出再比对 user_id，一旦某处忘了比对就会
   * 变成「先查到、后拒绝」——响应体、日志、耗时都会泄露这个 id 存在。
   */
  private static final String SELECT_PROPOSAL =
      """
      SELECT id, conversation_id, action_id, args_json, preview_json, target_count, status,
             expires_at, created_at
      FROM copilot_action_proposal
      WHERE id = ? AND tenant_id = ? AND user_id = ?
      """;

  /**
   * 待确认列表：本人 + PENDING + 「expires_at &gt; cutoff」，cutoff = now − 30 分钟。
   *
   * <p><b>放宽窗口（2026-12-20 过期灰态）：</b>此前条件是 {@code expires_at > now}，过期行从列表
   * 里直接蒸发——但用户刷新前的旧卡片还在页面上，点确认只会撞 409；刷新后卡片消失无痕迹，
   * 用户不知道提案已经死了。现在 cutoff = now − 30 分钟：10 分钟有效期的已过期条目（最长过期
   * 20 分钟）仍返回（带 {@code expired=true}），前端渲染灰态禁用卡；confirm 对过期行会把库态
   * 置为 {@link #STATUS_EXPIRED} 终态，列表随后自然收敛。仍过旧（&gt;30 分钟）的不返回，
   * 交给后台清理——窗口只放宽不无限放大。
   */
  private static final String SELECT_PENDING =
      """
      SELECT id, conversation_id, action_id, args_json, preview_json, target_count, status,
             expires_at, created_at
      FROM copilot_action_proposal
      WHERE tenant_id = ? AND user_id = ? AND status = 'PENDING' AND expires_at > ?
      ORDER BY created_at DESC
      LIMIT 21
      """;

  /**
   * 过期提案的终态回写：confirm 撞到已过期提案时，先把库态改成 {@code EXPIRED} 再抛 409——
   * 让库与 UI 一致（灰态卡不该永远留在列表里）。条件里带 {@code status = 'PENDING'}：
   * 幂等，且天然不会碰 EXECUTED / CANCELLED 行。
   */
  private static final String MARK_EXPIRED =
      """
      UPDATE copilot_action_proposal
         SET status = 'EXPIRED'
       WHERE id = ? AND tenant_id = ? AND user_id = ? AND status = 'PENDING'
      """;

  /** 执行完成的状态回写：条件里带 {@code status = 'PENDING'}，并发下的第二次确认改不动（幂等兜底）。 */
  private static final String MARK_EXECUTED =
      """
      UPDATE copilot_action_proposal
         SET status = 'EXECUTED', executed_at = ?
       WHERE id = ? AND tenant_id = ? AND user_id = ? AND status = 'PENDING'
      """;

  /** 取消：同样只对 PENDING 生效，已终态的提案不会被改回 CANCELLED。 */
  private static final String MARK_CANCELLED =
      """
      UPDATE copilot_action_proposal
         SET status = 'CANCELLED'
       WHERE id = ? AND tenant_id = ? AND user_id = ? AND status = 'PENDING'
      """;

  /**
   * 确认并执行一份提案（用户点「确认执行」）。
   *
   * <p>执行的是提案行里冻结的 {@code args_json}，不是模型在这次请求里给出的任何参数：用户看过
   * 预览之后，模型（或提示注入）没有机会换掉目标。
   *
   * <p><b>顺序即安全契约，写操作必须排在校验之后：</b>
   * <ol>
   *   <li>取当前登录用户（未登录 / 无租户归属 → 拒绝，不碰库）；</li>
   *   <li>按 {@code id + tenant_id + user_id} 读提案；0 行 → 404。他人的提案与不存在的提案是
   *       同一种响应，不能用 403 泄露存在性；</li>
   *   <li>状态必须是 PENDING：已 EXECUTED / CANCELLED → 409（幂等：重复确认不会执行第二次）。
   *       终态先于过期判断——已执行的提案过了 10 分钟仍然是「已执行」，报「过期」会误导排障；</li>
   *   <li>{@code expires_at} 已过 → 409，陈旧快照不执行；</li>
   *   <li>冻结参数自检：状态仍在白名单内（下游 {@code submitReview} 的 switch 对未知状态会
   *       静默保留旧状态）、目标 id 非空且是数字——坏数据不能变成「标记已执行但什么也没改」；</li>
   *   <li>逐条 {@code submitReview}，{@code reviewer} 一律取登录用户名，不用冻结参数里的任何值；</li>
   *   <li>全部成功后才把状态改成 EXECUTED 并记 {@code executed_at}；审计动作
   *       {@code COPILOT_ACTION_EXECUTE}，detail 带 {@code source=copilot}、提案 id 与实际生效的 id。</li>
   * </ol>
   *
   * <p><b>{@code @Transactional}：</b>整批 {@code submitReview} 与状态回写在同一个事务里。任何一条
   * 抛错都会整体回滚，提案保持 PENDING（可重试），而不是留下「改了一半 + 标成已执行」。
   *
   * @param proposalId 提案 id（来自用户点击的卡片，不来自模型）
   * @return {@code {executed: true, targetCount, results: [{findingId, ok}]}}
   * @throws NotFoundException 提案不存在或不属于当前用户
   * @throws StateConflictException 已执行 / 已取消 / 已过期 / 冻结参数不可执行 / 并发下已被处理
   */
  @Transactional
  public Map<String, Object> confirm(String proposalId) {
    AuthService.SessionUser actor = requireActor();
    Map<String, Object> proposal = requireOwned(proposalId, actor);

    // 存量提案的动作可能已在后续版本被下架：确认时仍按注册表校验，
    // 否则「下架动作」只挡得住新提案，挡不住存量提案被执行
    String actionId = String.valueOf(proposal.get("actionId"));
    CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find(actionId);
    if (action == null) {
      throw new StateConflictException(
          "该提案使用的动作（" + actionId + "）已不再支持，无法执行；请重新发起提案");
    }

    // 逐动作判权（批次②）：确认端点不再挂静态 @RequirePermission——同一端点按 action_id
    // 分发到不同权限码，注解表达不了「按动作变」。这里就是替代的判权点，口径与拦截器
    // 完全一致（PermissionGuard.allows，ADMIN 恒定放行，授权按角色集合取并集）。
    // 判权放在状态检查之前：无权用户不该从 409 文案里学到提案的状态机细节。
    if (!PermissionGuard.allows(
        actor.roles(), action.permission(), permissionService.grantedTo(actor.roles()))) {
      throw new ForbiddenException(
          "当前账号没有「"
              + action.name()
              + "」权限（"
              + action.permission()
              + "），无法确认执行该提案；请联系管理员授予该权限");
    }

    String state = text(proposal.get("status"));
    if (!STATUS_PENDING.equals(state)) {
      throw new StateConflictException("提案当前状态为 " + state + "，不能重复执行；请重新发起提案");
    }

    Instant expiresAt = instantOf(proposal.get("expiresAt"));
    if (expiresAt != null && expiresAt.isBefore(Instant.now())) {
      // 过期灰态（2026-12-20）：库态先对齐 UI——把 PENDING 行置为 EXPIRED 终态再抛 409，
      // 灰态卡随后从 pending 列表消失，不留「点不动的僵尸卡」。409 语义不变：过期提案
      // 不可执行是硬约束。写必须独立提交：本方法 @Transactional 会随下面的异常回滚，
      // 不隔离的话置 EXPIRED 白写（ScanService#ingestResultInNewTransaction 同款裁定，
      // TransactionTemplate 不经 AOP 代理，规避 this 自调用失效）。
      markExpiredInNewTransaction(proposalId, actor);
      throw new StateConflictException("提案已过期（有效期 10 分钟），不会执行；请重新发起提案");
    }

    Map<String, Object> frozen = json.readMap(text(proposal.get("argsJson")));

    // 按动作分派执行：执行的都是冻结快照里的参数，任何动作都不在确认时重新解析模型参数。
    // detail 是本次执行的审计内容（公共字段 + 各动作自己的目标字段）。
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("source", "copilot");
    detail.put("proposalId", proposalId);
    detail.put("actionId", actionId);

    int targetCount;
    List<Map<String, Object>> results;
    switch (actionId) {
      case CopilotActionRegistry.FINDING_REVIEW, CopilotActionRegistry.FINDING_RETEST ->
          results = executeFinding(actionId, frozen, actor.username(), detail);
      case CopilotActionRegistry.REPORT_GENERATE -> results = executeReport(frozen, detail);
      case CopilotActionRegistry.SCAN_CREATE_REPO -> results = executeRepoScan(frozen, detail);
      case CopilotActionRegistry.SCAN_CREATE_UPLOAD -> results = executeUploadScan(frozen, detail);
      case CopilotActionRegistry.SCAN_CANCEL -> results = executeScanCancel(frozen, detail);
      case CopilotActionRegistry.CUSTOMER_CREATE -> results = executeCustomerCreate(frozen, detail);
      case CopilotActionRegistry.PROJECT_CREATE -> results = executeProjectCreate(frozen, detail);
      case CopilotActionRegistry.REMEDIATION_GENERATE ->
          results = executeRemediationGenerate(frozen, detail);
      case CopilotActionRegistry.ASSET_CREATE -> results = executeAssetCreate(frozen, detail);
      case CopilotActionRegistry.STAGE_TRANSITION -> results = executeStageTransition(frozen, detail);
      case CopilotActionRegistry.EVIDENCE_ADD -> results = executeEvidenceAdd(frozen, detail);
      case CopilotActionRegistry.EXCEPTION_CREATE -> results = executeExceptionCreate(frozen, detail);
      case CopilotActionRegistry.EXCEPTION_REVOKE ->
          results = executeExceptionRevoke(frozen, detail);
      default -> throw new StateConflictException(
          "该提案使用的动作（" + actionId + "）已不再支持，无法执行；请重新发起提案");
    }
    targetCount = results.size();
    detail.put("targetCount", targetCount);
    // HITL 自动确认旗标：由 propose(autoConfirm) 在同一请求线程立起——审计行据此区分
    // 「用户点确认」与「人机协同关闭时的自动执行」；人工确认路径永远不写这个键
    if (Boolean.TRUE.equals(autoConfirmFlag.get())) {
      detail.put("autoConfirmed", true);
    }

    int updated =
        jdbcTemplate.update(
            MARK_EXECUTED, Timestamp.from(Instant.now()), proposalId, actor.tenantId(), actor.id());
    if (updated == 0) {
      // 读的时候还是 PENDING，写的时候不是了：另一个请求先确认成功。明确失败，不静默当成功。
      throw new StateConflictException("提案在确认期间已被处理，请刷新后重试");
    }

    auditService.record(
        actor.username(), AUDIT_ACTION_EXECUTE, PROPOSAL_TARGET_TYPE, proposalId, detail);

    // 往发起提案的那个会话补一条记录，让「我批准过什么」在聊天历史里留痕（设计已定结论 #4）。
    // 写历史**不能影响执行结果**：数据已经改了、审计已经落了，历史只是便利性记录——
    // 让它抛异常回滚掉一次成功的写操作是本末倒置。所以这里吞异常 + WARN。
    appendExecutionNote(proposal, actionId);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("executed", true);
    result.put("targetCount", targetCount);
    result.put("results", results);
    return result;
  }

  /**
   * 把过期提案行置为 {@link #STATUS_EXPIRED} 终态（confirm 的 409 之前调用）。
   *
   * <p>写必须独立提交：{@link #confirm} 自带 {@code @Transactional}，随后抛的
   * StateConflictException 会把外层事务整体回滚——不隔离的话这里白写。用
   * {@link TransactionTemplate}（REQUIRES_NEW）而不是注解：this 直调不经 AOP 代理
   * （{@code @Transactional(propagation = REQUIRES_NEW)} 会失效），ScanService#ingestResultInNewTransaction
   * 的同款裁定。回写失败只 WARN：终态对齐是体验优化，不能反过来把 409 变 500。
   * 无事务基建（纯单测直调）时退化为无事务直跑。
   */
  private void markExpiredInNewTransaction(String proposalId, AuthService.SessionUser actor) {
    try {
      Object[] args = {proposalId, actor.tenantId(), actor.id()};
      if (transactionManager == null) {
        jdbcTemplate.update(MARK_EXPIRED, args);
        return;
      }
      TransactionTemplate template = new TransactionTemplate(transactionManager);
      template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
      template.executeWithoutResult(txStatus -> jdbcTemplate.update(MARK_EXPIRED, args));
    } catch (RuntimeException ex) {
      log.warn(
          "过期提案置 EXPIRED 失败（不影响 409 响应）：proposalId={}, cause={}",
          proposalId,
          ex.getMessage());
    }
  }

  /** expires_at 是否已过（相对给定 now）；null 视为未过期（与 confirm 的守卫口径一致）。 */
  private static boolean isExpired(Object expiresAt, Instant now) {
    Instant at = instantOf(expiresAt);
    return at != null && at.isBefore(now);
  }

  /**
   * 执行复核 / 复测提案：状态白名单自检 + 逐条 submit。
   *
   * <p>与批次①逐字同义（含冻结状态非法的 fail-closed 拒绝），只是搬进按动作分派的方法。
   *
   * @return 逐条执行结果（确认卡片的 results）
   */
  private List<Map<String, Object>> executeFinding(
      String actionId, Map<String, Object> frozen, String reviewer, Map<String, Object> detail) {
    String status = text(frozen.get("status"));
    try {
      CopilotActionRegistry.requireValidReviewStatus(status);
    } catch (IllegalArgumentException ex) {
      throw new StateConflictException(
          "提案冻结的复核状态非法（" + status + "），不会执行；请重新发起提案");
    }

    List<Long> findingIds = frozenFindingIds(frozen);
    if (findingIds.isEmpty()) {
      throw new StateConflictException("提案没有冻结任何目标风险，不会执行；请重新发起提案");
    }
    String comment = text(frozen.get("comment"));
    // reviewer 只能来自登录态：模型给的值（哪怕被冻结进 args_json）都不能决定「谁复核的」。

    List<Map<String, Object>> results = new ArrayList<>(findingIds.size());
    for (Long findingId : findingIds) {
      if (CopilotActionRegistry.FINDING_RETEST.equals(actionId)) {
        findingService.submitRetest(findingId, null, comment);
      } else {
        findingService.submitReview(findingId, reviewer, status, comment);
      }
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("findingId", findingId);
      row.put("ok", true);
      results.add(row);
    }

    detail.put("findingIds", findingIds);
    return results;
  }

  /**
   * 执行报告生成提案：standard 走 ReportGenerationService，composite 走 ReportCompositeService。
   *
   * <p>冻结参数自检：projectId / formats / assessmentId（综合报告）缺一即拒绝——坏数据不能
   * 变成「标记已执行但什么也没改」。部分格式失败不视为整体失败：ReportGenerationService 的
   * {@code failures} 列表原样透出（HTML 成功、PDF 失败仍是一次有产出的执行）。
   */
  private List<Map<String, Object>> executeReport(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    if (projectId == null) {
      throw new StateConflictException("提案冻结的 projectId 非法，不会执行；请重新发起提案");
    }
    List<String> formats;
    try {
      formats = CopilotActionRegistry.normalizeFormats(frozen.get("formats"));
    } catch (IllegalArgumentException ex) {
      throw new StateConflictException(
          "提案冻结的报告格式非法（" + ex.getMessage() + "），不会执行；请重新发起提案");
    }
    detail.put("projectId", projectId);
    detail.put("formats", formats);

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    List<Map<String, Object>> results = new ArrayList<>(1);
    if ("composite".equals(text(frozen.get("reportType")))) {
      Long assessmentId = asLong(frozen.get("assessmentId"));
      if (assessmentId == null) {
        throw new StateConflictException(
            "综合报告提案没有冻结评估作业 id，不会执行；请重新发起提案");
      }
      Map<String, Object> generated = reportCompositeService.generate(projectId, assessmentId, Map.of());
      row.put("reportType", "composite");
      row.put("assessmentId", assessmentId);
      row.put("reportId", generated.get("reportId"));
      row.put("objectKey", generated.get("objectKey"));
      detail.put("assessmentId", assessmentId);
      detail.put("reportId", generated.get("reportId"));
    } else {
      Map<String, Object> generated = reportGenerationService.generate(projectId, formats);
      row.put("reportType", "standard");
      row.put("scanTaskId", generated.get("scanTaskId"));
      row.put("reports", generated.get("reports"));
      row.put("failures", generated.get("failures"));
      detail.put("scanTaskId", generated.get("scanTaskId"));
    }
    results.add(row);
    return results;
  }

  /**
   * 执行仓库扫描提案：调 {@link ScanService#createRepoTask}，结果回显创建出的任务 id。
   *
   * <p>配额 429（{@code ResponseStatusException}）与租户 403 从底层服务**原样透出**：
   * 那是可读的业务结果（确认卡片/异常处理器都能展示），包装成 500 反而丢失语义。
   * 抛错时提案保持 PENDING（{@code @Transactional} 回滚），可换个时间重试。
   */
  private List<Map<String, Object>> executeRepoScan(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    String repoUrl = text(frozen.get("repoUrl"));
    if (projectId == null || repoUrl == null || repoUrl.isBlank()) {
      throw new StateConflictException(
          "提案冻结的仓库扫描参数不完整（projectId/repoUrl），不会执行；请重新发起提案");
    }
    String repoBranch = text(frozen.get("repoBranch"));
    boolean preview = Boolean.TRUE.equals(asBoolean(frozen.get("preview")));
    // CreateRepoScanRequest 的 formats 是 CSV 字符串；冻结列表按缺省口径规范化后拼接
    String formats = String.join(",", CopilotActionRegistry.normalizeFormats(frozen.get("formats")));
    String projectName = text(frozen.get("projectName"));

    ScanController.ScanFlags flags = scanFlagsForCopilot();
    ScanTaskDto task =
        scanService.createRepoTask(
            new ScanController.CreateRepoScanRequest(
                projectId,
                projectName,
                repoUrl,
                repoBranch == null || repoBranch.isBlank() ? null : repoBranch,
                formats,
                null,           // reportTemplate：跟随平台默认模板
                false,          // enableAi：聊天侧不默认开 AI 增强分析
                null,           // enabledEngines：全引擎
                flags,
                null, null,     // dastUrl/dastPath：仓库扫描不做 DAST
                false, null, null,   // IAST
                false, null, null,   // fuzzing
                "all",          // scanScope：仓库扫描默认全量（G-17）
                preview));
    detail.put("projectId", projectId);
    detail.put("scanTaskId", task.id());

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("scanTaskId", task.id());
    row.put("businessTaskId", task.businessTaskId());
    row.put("status", task.status());
    return List.of(row);
  }

  /**
   * 执行上传制品扫描提案：调 {@link ScanService#createObjectTask}（「已直传对象登记」同一服务路径）。
   *
   * <p>objectKey 来自提案快照（附件端点的存储回执），执行时不再解析模型参数。
   * 配额 429 与 SSRF/权限类失败原样透出（与 {@link #executeRepoScan} 同一口径）；
   * 抛错时提案保持 PENDING（{@code @Transactional} 回滚），可重试或撤回。
   */
  private List<Map<String, Object>> executeUploadScan(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    String objectKey = text(frozen.get("objectKey"));
    if (projectId == null || objectKey == null || objectKey.isBlank()) {
      throw new StateConflictException(
          "提案冻结的上传扫描参数不完整（projectId/objectKey），不会执行；请重新发起提案");
    }
    String sourceObjectName = text(frozen.get("sourceObjectName"));
    // CreateObjectScanRequest 的 formats 是 CSV 字符串；冻结列表按缺省口径规范化后拼接
    String formats = String.join(",", CopilotActionRegistry.normalizeFormats(frozen.get("formats")));

    ScanTaskDto task =
        scanService.createObjectTask(
            new ScanController.CreateObjectScanRequest(
                projectId,
                text(frozen.get("projectName")),
                objectKey,
                sourceObjectName == null || sourceObjectName.isBlank() ? null : sourceObjectName,
                formats,
                null,           // reportTemplate：跟随平台默认模板
                false,          // enableAi：聊天侧不默认开 AI 增强分析
                null,           // enabledEngines：全引擎
                scanFlagsForCopilot()));
    detail.put("projectId", projectId);
    detail.put("objectKey", objectKey);
    detail.put("scanTaskId", task.id());

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("scanTaskId", task.id());
    row.put("businessTaskId", task.businessTaskId());
    row.put("status", task.status());
    return List.of(row);
  }

  /**
   * 执行取消扫描提案：调 {@link ScanService#cancelTask}。
   *
   * <p>终态任务的 {@code StateConflictException} 重新包一层人话（「已结束，无法取消」）：
   * 底层消息「任务状态不允许取消: COMPLETED」对聊天用户不够直白。提案保持 PENDING，
   * 用户可点「取消」撤回这张已无意义的卡片。
   */
  private List<Map<String, Object>> executeScanCancel(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long scanTaskId = asLong(frozen.get("scanTaskId"));
    if (scanTaskId == null) {
      throw new StateConflictException(
          "提案没有冻结要取消的扫描任务 id，不会执行；请重新发起提案");
    }
    ScanTaskDto task;
    try {
      task = scanService.cancelTask(scanTaskId);
    } catch (StateConflictException ex) {
      throw new StateConflictException(
          "扫描任务 #"
              + scanTaskId
              + " 已结束，无法取消（"
              + ex.getMessage()
              + "）；该提案已无意义，可点「取消」撤回");
    }
    detail.put("scanTaskId", scanTaskId);
    detail.put("scanStatusBefore", text(frozen.get("scanStatus")));
    detail.put("scanStatusAfter", task.status());

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("scanTaskId", scanTaskId);
    row.put("status", task.status());
    return List.of(row);
  }

  /**
   * 执行客户建档提案：调 {@link CustomerService#create}（租户归属由其内部 TenantScope 保证）。
   *
   * <p>冻结参数自检：名称缺失即拒绝——坏数据不能变成「标记已执行但什么也没建」。编号为空串时
   * 传 null 让底层自动生成（create 对 null 与空白都走自动生成口径，这里传 null 走的是同一入口）。
   */
  private List<Map<String, Object>> executeCustomerCreate(
      Map<String, Object> frozen, Map<String, Object> detail) {
    String name = text(frozen.get("name"));
    if (name == null || name.isBlank()) {
      throw new StateConflictException("提案没有冻结客户名称，不会执行；请重新发起提案");
    }
    String code = text(frozen.get("code"));
    String description = text(frozen.get("description"));
    Map<String, Object> customer =
        customerService.create(
            new CustomerService.CreatePayload(
                name,
                code == null || code.isBlank() ? null : code,
                null,
                null,
                description == null || description.isBlank() ? null : description,
                null, null, null, null, null, null));
    detail.put("customerId", customer.get("id"));
    detail.put("customerName", name);
    detail.put("customerCode", customer.get("code"));

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("customerId", customer.get("id"));
    row.put("name", name);
    row.put("code", customer.get("code"));
    return List.of(row);
  }

  /**
   * 执行项目建档提案：调 {@link ProjectService#createProject}（租户与客户归属由其内部校验）。
   *
   * <p>客户 id 是提案时解析并冻结的，执行时不再重新解析关键字；若提案后客户被删除，
   * {@code requireOwnedCustomer} 会拒绝（提案保持 PENDING，用户可重新发起或取消）。
   */
  private List<Map<String, Object>> executeProjectCreate(
      Map<String, Object> frozen, Map<String, Object> detail) {
    String name = text(frozen.get("name"));
    if (name == null || name.isBlank()) {
      throw new StateConflictException("提案没有冻结项目名称，不会执行；请重新发起提案");
    }
    String code = text(frozen.get("code"));
    Long customerId = asLong(frozen.get("customerId"));
    ProjectDto project =
        projectService.createProject(
            new ProjectController.CreateProjectRequest(
                name,
                code == null || code.isBlank() ? null : code,
                null,
                null,
                null,
                customerId));
    detail.put("projectId", project.id());
    detail.put("projectName", project.name());
    detail.put("customerId", customerId);

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("projectId", project.id());
    row.put("projectName", project.name());
    row.put("code", project.code());
    return List.of(row);
  }

  /**
   * 执行修复建议草稿生成提案：调 {@link RemediationDraftService#createDraft}。
   *
   * <p>底层的服务级失败**原样透出**（批次②配额 429 的同一口径）：AI 未配置 503、限流 429、
   * 上游失败 502 都带着一句人话，包装成 500 反而丢失语义；抛错时提案保持 PENDING
   * （{@code @Transactional} 回滚），配置好 LLM 后可重试。
   */
  private List<Map<String, Object>> executeRemediationGenerate(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long findingId = asLong(frozen.get("findingId"));
    if (findingId == null) {
      throw new StateConflictException("提案没有冻结要生成草稿的风险 id，不会执行；请重新发起提案");
    }
    Map<String, Object> draft = remediationDraftService.createDraft(findingId);
    detail.put("findingId", findingId);
    detail.put("draftId", draft.get("id"));
    detail.put("draftStatus", draft.get("status"));

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("findingId", findingId);
    row.put("draftId", draft.get("id"));
    row.put("draftStatus", draft.get("status"));
    return List.of(row);
  }

  /**
   * 执行资产创建提案：调 {@link AssetService#createAsset}（项目租户归属由其内部校验）。
   *
   * <p>ecosystem / purl / license 不在本动作的参数面内（聊天建档只给名称与版本），
   * 留空——资产详情页可以补录。
   */
  private List<Map<String, Object>> executeAssetCreate(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    String name = text(frozen.get("name"));
    if (projectId == null || name == null || name.isBlank()) {
      throw new StateConflictException(
          "提案冻结的资产参数不完整（projectId/name），不会执行；请重新发起提案");
    }
    String version = text(frozen.get("version"));
    AssetDto asset =
        assetService.createAsset(
            new AssetController.UpsertAssetRequest(
                projectId, name, version == null ? "" : version, "", "", "", null, null, null));
    detail.put("projectId", projectId);
    detail.put("assetId", asset.id());
    detail.put("assetName", name);

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("assetId", asset.id());
    row.put("projectId", projectId);
    row.put("name", name);
    row.put("version", version == null ? "" : version);
    return List.of(row);
  }

  /**
   * 执行阶段流转提案：调 {@link ProjectStageService#changeStatus}（P0 状态机 + P1 数据门禁
   * 的唯一入口；提案侧的 {@code validateTransition} 预检只是提前给了可读拒绝，确认时这里
   * 仍是同一道校验，AI 无法绕过）。
   *
   * <p><b>门禁失败语义（本批次最高优先约束）：</b>changeStatus 抛
   * {@code GateRejectedException} 时，先照 {@code ProjectStageController} 确认端点的先例补调
   * {@link ProjectStageService#recordGateRejection}（note 留痕 + {@code
   * PROJECT_STAGE_GATE_REJECTED} 审计——主事务已回滚，留痕必须在回滚之外补），再包装
   * {@link StateConflictException} 抛出：confirm 的既有异常路径整体回滚，提案保持
   * PENDING 可撤回/重试。<b>绝不</b>把门禁失败折成行内 {@code ok=false}——那会让 confirm
   * 把提案标成 EXECUTED，产出「已执行但什么都没改」的假卡（设计的反目标）。
   *
   * <p>owner/note 冻结值为空串时传 null：changeStatus 对 null/空白保留原值，空串语义等价。
   *
   * @return rows 带 fromStatus/toStatus（from 从执行前 listStages 读，to 从 changeStatus 返回值取）
   * @throws StateConflictException 冻结参数不完整 / 门禁拒绝（含全量失败清单文案）
   */
  private List<Map<String, Object>> executeStageTransition(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    Long stageNoBoxed = asLong(frozen.get("stageNo"));
    String status = text(frozen.get("status"));
    if (projectId == null || stageNoBoxed == null || status == null || status.isBlank()) {
      throw new StateConflictException(
          "提案冻结的阶段流转参数不完整（projectId/stageNo/status），不会执行；请重新发起提案");
    }
    int stageNo = stageNoBoxed.intValue();
    if (stageNo < 1 || stageNo > ProjectStageService.STAGE_KEYS.length) {
      throw new StateConflictException(
          "提案冻结的阶段号非法（" + stageNo + "），不会执行；请重新发起提案");
    }
    if (!STAGE_TARGET_STATUSES.contains(status)) {
      // fail-closed：冻结快照被改坏时不能把未知状态交给下游——changeStatus 会 400，
      // 但那已是「标记 EXECUTED 与否」边界上的歧义，直接拒绝语义最干净
      throw new StateConflictException(
          "提案冻结的目标状态非法（" + status + "），不会执行；请重新发起提案");
    }
    String owner = text(frozen.get("owner"));
    String note = text(frozen.get("note"));

    // fromStatus：执行前的当前状态（租户隔离既有读路径）。读取失败不阻断——from 只是明细展示，
    // toStatus 才是 changeStatus 返回的权威结论。
    String fromStatus = null;
    for (Map<String, Object> item : stageListItems(projectId)) {
      if (item != null && Integer.valueOf(stageNo).equals(
              ((Number) item.get("stageNo")).intValue())) {
        fromStatus = text(item.get("status"));
        break;
      }
    }

    Map<String, Object> after;
    try {
      after = projectStageService.changeStatus(
          projectId,
          stageNo,
          new ProjectStageController.StatusChangeRequest(
              status,
              owner == null || owner.isBlank() ? null : owner,
              note == null || note.isBlank() ? null : note));
    } catch (GateRejectedException rejected) {
      // 门禁拒绝：先补留痕（与 ProjectStageController 确认端点同款，REQUIRES_NEW 独立提交——
      // confirm 的回滚不会吞掉它），再包装 409 抛出。文案以 GateRejectedException 的可读
      // 消息为主体（它已带「阶段 N 准出条件未通过」+ 全量失败清单，前缀再叠一遍只制造重复）。
      projectStageService.recordGateRejection(projectId, stageNo, rejected.failures());
      throw new StateConflictException(
          "阶段流转提案未执行（阶段状态未改变，可撤回后重新发起）：" + rejected.getMessage());
    }
    detail.put("projectId", projectId);
    detail.put("stageNo", stageNo);
    if (fromStatus != null) {
      // 读取失败折叠 null 时不下键：rows/detail 出现 null 值键会误导展示（前端多一种空形态）
      detail.put("fromStatus", fromStatus);
    }
    String toStatus = after == null ? status : text(after.get("status"));
    detail.put("toStatus", toStatus);

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("projectId", projectId);
    row.put("stageNo", stageNo);
    if (fromStatus != null) {
      row.put("fromStatus", fromStatus);
    }
    row.put("toStatus", toStatus);
    return List.of(row);
  }

  /**
   * 执行证据登记提案：kind 分流——link 走 {@link ProjectStageEvidenceService#addManual}
   * （file 传 null，链接二选一约束靠它成立），file 走 {@link ProjectStageEvidenceService#addFromUpload}
   * （uploads/ 附件落位到 evidence/ 前缀）。
   *
   * <p>服务层异常<b>原样透出</b>：MinIO 404（附件已被清理）的可读文案、20MB 超限的 400、
   * 跨租户 404 都是可读业务结果，包装成 500 反而丢失语义；抛错时提案保持 PENDING
   * （{@code @Transactional} 回滚），可重新上传后重试或撤回。
   */
  private List<Map<String, Object>> executeEvidenceAdd(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    Long stageNoBoxed = asLong(frozen.get("stageNo"));
    String kind = text(frozen.get("kind"));
    if (projectId == null || stageNoBoxed == null
        || (!"link".equals(kind) && !"file".equals(kind))) {
      throw new StateConflictException(
          "提案冻结的证据登记参数不完整（projectId/stageNo/kind），不会执行；请重新发起提案");
    }
    int stageNo = stageNoBoxed.intValue();
    if (stageNo < 1 || stageNo > ProjectStageService.STAGE_KEYS.length) {
      throw new StateConflictException(
          "提案冻结的阶段号非法（" + stageNo + "），不会执行；请重新发起提案");
    }
    String linkUrl = text(frozen.get("linkUrl"));
    String objectKey = text(frozen.get("objectKey"));
    String description = text(frozen.get("description"));
    String descriptionOrNull = description == null || description.isBlank() ? null : description;

    Map<String, Object> evidence;
    if ("link".equals(kind)) {
      if (linkUrl == null || linkUrl.isBlank()
          // M1 对称：执行侧与提案侧同一 scheme 口径——旧快照/改坏数据里的非 http(s) 链接
          // 不能落库（登记「javascript:」之类的值没有业务意义）
          || (!linkUrl.strip().toLowerCase(Locale.ROOT).startsWith("http://")
              && !linkUrl.strip().toLowerCase(Locale.ROOT).startsWith("https://"))) {
        throw new StateConflictException(
            "提案冻结的证据链接非法（" + orEmpty(linkUrl) + "），不会执行；请重新发起提案");
      }
      // 审计 source=copilot：与 addFromUpload 的审计口径对齐（backlog 2026-12-20）
      evidence = projectStageEvidenceService.addManual(
          projectId, stageNo, null, linkUrl, descriptionOrNull, "copilot");
    } else {
      if (objectKey == null || objectKey.isBlank()
          || !objectKey.startsWith("uploads/")) {
        // fail-closed：objectKey 名义上来自本轮附件回执，快照里没有合法键就无法落位
        throw new StateConflictException(
            "提案冻结的附件对象键非法（" + orEmpty(objectKey) + "），不会执行；请重新发起提案");
      }
      evidence = projectStageEvidenceService.addFromUpload(
          projectId, stageNo, objectKey, descriptionOrNull);
    }
    detail.put("projectId", projectId);
    detail.put("stageNo", stageNo);
    detail.put("kind", kind);
    detail.put("evidenceId", evidence.get("id"));

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("projectId", projectId);
    row.put("stageNo", stageNo);
    row.put("kind", kind);
    row.put("evidenceId", evidence.get("id"));
    if ("link".equals(kind)) {
      row.put("linkUrl", linkUrl);
    } else {
      row.put("objectKey", objectKey);
    }
    Object fileOrLink = evidence.get("fileOrLink");
    if (fileOrLink != null) {
      row.put("fileOrLink", fileOrLink);
    }
    return List.of(row);
  }

  /**
   * 执行例外审批提案：调 {@link ProjectExceptionService#create}（六字段 CreateRequest）。
   *
   * <p>执行器<b>不重复</b> ADMIN 判定：服务内 {@code AdminGuard.requireAdmin()} 是真正的闸门
   * （提案侧的前置判定只是「用户拍板」的可读拒绝，两侧口径一致但不混）。服务抛
   * {@code ForbiddenException} 时原样透出——confirm 的异常路径回滚，提案保持 PENDING，
   * 全局异常处理器给出 403 可读文案。
   *
   * <p>validUntil 冻结为 ISO 字符串（提案侧 {@code LocalDate.toString()}），执行时解析回
   * {@code LocalDate}；findingId 冻结键存在但值可为 null（项目级例外）。
   */
  private List<Map<String, Object>> executeExceptionCreate(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    // M2 fail-closed：findingId 是「键存在性」语义——提案必冻结该键，值 null = 项目级例外；
    // 键整个缺失说明快照被改坏/来自旧版本数据，不能静默当项目级例外执行。
    if (!frozen.containsKey("findingId")) {
      throw new StateConflictException(
          "提案冻结的例外审批参数不完整（缺 findingId），不会执行；请重新发起提案");
    }
    Long findingId = asLong(frozen.get("findingId"));
    String riskLevel = text(frozen.get("riskLevel"));
    String reason = text(frozen.get("reason"));
    String compensation = text(frozen.get("compensation"));
    String approver = text(frozen.get("approver"));
    String validUntilRaw = text(frozen.get("validUntil"));
    if (projectId == null || riskLevel == null || riskLevel.isBlank()
        || reason == null || reason.isBlank()
        || compensation == null || compensation.isBlank()
        || approver == null || approver.isBlank()
        || validUntilRaw == null || validUntilRaw.isBlank()) {
      throw new StateConflictException(
          "提案冻结的例外审批参数不完整（projectId/riskLevel/reason/compensation/approver/validUntil），"
              + "不会执行；请重新发起提案");
    }
    LocalDate validUntil;
    try {
      validUntil = LocalDate.parse(validUntilRaw.strip());
    } catch (DateTimeParseException ex) {
      throw new StateConflictException(
          "提案冻结的有效期非法（" + validUntilRaw + "），不会执行；请重新发起提案");
    }

    Map<String, Object> created = projectExceptionService.create(
        projectId,
        new ProjectExceptionService.CreateRequest(
            findingId, riskLevel, reason, compensation, approver, validUntil));
    detail.put("projectId", projectId);
    detail.put("exceptionId", created.get("id"));
    detail.put("findingId", findingId);
    detail.put("validUntil", validUntil.toString());

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("exceptionId", created.get("id"));
    row.put("projectId", projectId);
    row.put("riskLevel", riskLevel);
    row.put("validUntil", validUntil.toString());
    return List.of(row);
  }

  /**
   * 执行例外撤销提案：调 {@link ProjectExceptionService#revoke}（ADMIN 闸门在服务层）。
   *
   * <p>执行器<b>不重复</b> ADMIN 判定：{@code revoke} 首行 {@code AdminGuard.requireAdmin()}
   * 是真正的闸门（提案侧的前置判定只是「用户拍板」的可读拒绝，两侧口径一致但不混）。
   * 服务抛 {@code ForbiddenException} 时原样透出——confirm 的异常路径回滚，提案保持
   * PENDING，全局异常处理器给出 403 可读文案；提案期与确认期之间例外恰好被撤销/到期的
   * 漂移，由服务的 409「已撤销」可读透出，同样保持 PENDING。
   */
  private List<Map<String, Object>> executeExceptionRevoke(
      Map<String, Object> frozen, Map<String, Object> detail) {
    Long projectId = asLong(frozen.get("projectId"));
    Long exceptionId = asLong(frozen.get("exceptionId"));
    if (projectId == null || exceptionId == null) {
      throw new StateConflictException(
          "提案冻结的例外撤销参数不完整（projectId/exceptionId），不会执行；请重新发起提案");
    }

    Map<String, Object> revoked = projectExceptionService.revoke(projectId, exceptionId);
    detail.put("projectId", projectId);
    detail.put("exceptionId", exceptionId);

    Map<String, Object> row = new LinkedHashMap<>();
    row.put("ok", true);
    row.put("exceptionId", exceptionId);
    Object status = revoked == null ? null : revoked.get("status");
    row.put("status", status == null ? "REVOKED" : status);
    return List.of(row);
  }

  /**
   * Copilot 仓库扫描的规则/引擎开关：与上传扫描的缺省一致（全开）。
   *
   * <p>ScanService 的 DEFAULT_FLAGS 是私有的；聊天入口没有 UI 开关，沿用同一缺省口径，
   * 不在这里发明第二份默认值。
   */
  private static ScanController.ScanFlags scanFlagsForCopilot() {
    return new ScanController.ScanFlags(
        true, true, true, true, true, true, true, true, true, true, true, true, true);
  }

  /**
   * 取消一份待确认提案（用户点「取消」）。
   *
   * <p>只允许本人、只允许 PENDING：已执行 / 已取消 → 409；取不到 → 404（与 {@link #confirm} 走
   * 同一条按 {@code tenant_id + user_id} 收窄的取数路径，所以他人的提案同样是 404）。
   *
   * <p>这里**不**校验 {@code expires_at}：过期的提案本来就不会被执行，取消只是撤回一次尚未发生的
   * 授权，拒绝取消没有任何安全收益。取消也不写审计：它没有改动任何业务数据。
   *
   * @param proposalId 提案 id
   * @throws NotFoundException 提案不存在或不属于当前用户
   * @throws StateConflictException 提案已不是 PENDING / 并发下已被处理
   */
  public void cancel(String proposalId) {
    AuthService.SessionUser actor = requireActor();
    Map<String, Object> proposal = requireOwned(proposalId, actor);

    String state = text(proposal.get("status"));
    if (!STATUS_PENDING.equals(state)) {
      throw new StateConflictException(
          "提案当前状态为 " + state + "，不能取消；请刷新后重试");
    }

    int updated =
        jdbcTemplate.update(MARK_CANCELLED, proposalId, actor.tenantId(), actor.id());
    if (updated == 0) {
      throw new StateConflictException("提案在取消期间已被处理，请刷新后重试");
    }
  }

  /**
   * 当前用户待确认的提案（PENDING 且未过期），按创建时间倒序，最多 20 条。
   *
   * <p>供页面刷新后重绘卡片；字段与 {@link #propose} 的返回对齐（{@code proposalId / actionId /
   * actionName / targetCount / projectName / status / comment / preview / expiresAt / createdAt}），
   * 前端可以复用同一个卡片组件。
   *
   * <p><b>展示字段一律读提案时冻结的快照</b>（{@code args_json} 里的 {@code projectName / status /
   * comment}，{@code preview_json} 里的逐条预览），不重新查项目、也不重新推导状态：刷新后的卡片
   * 必须与用户当时看到的一致，而项目名可能已改名、状态也可能已不是当下的默认值。
   *
   * @return 待确认提案列表；没有时为空列表。条目多带 {@code expired} 布尔：
   *     {@code expires_at < now} 的灰态条目为 true（前端据此禁用确认按钮）。
   */
  public List<Map<String, Object>> pending() {
    AuthService.SessionUser actor = requireActor();
    Instant now = Instant.now();
    List<Map<String, Object>> rows =
        jdbcTemplate.query(
            SELECT_PENDING,
            proposalMapper(),
            actor.tenantId(),
            actor.id(),
            Timestamp.from(now.minus(Duration.ofMinutes(30))));

    List<Map<String, Object>> items = new ArrayList<>(rows.size());
    for (Map<String, Object> row : rows) {
      String actionId = text(row.get("actionId"));
      CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find(actionId);
      Map<String, Object> frozen = json.readMap(text(row.get("argsJson")));
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("proposalId", row.get("id"));
      item.put("actionId", actionId);
      item.put("actionName", action == null ? actionId : action.name());
      item.put("targetCount", row.get("targetCount"));
      item.put("projectName", orEmpty(text(frozen.get("projectName"))));
      item.put("status", orEmpty(text(frozen.get("status"))));
      // status 是「动作参数里的状态」（finding 复核目标 / 阶段目标状态），finding 卡前端直接消费；
      // proposalStatus 才是提案自身的生命周期状态——SELECT_PENDING 只取 PENDING，故恒为 PENDING，
      // 显式命名消除两个状态共用一个键的歧义。
      item.put("proposalStatus", row.get("status"));
      item.put("comment", orEmpty(text(frozen.get("comment"))));
      // 批次②动作没有 status/comment（卡片主体是摘要）；旧提案没有 summary 时退化为空串
      item.put("summary", orEmpty(text(frozen.get("summary"))));
      item.put("preview", json.readList(text(row.get("previewJson"))));
      item.put("expiresAt", String.valueOf(row.get("expiresAt")));
      item.put("createdAt", String.valueOf(row.get("createdAt")));
      // 过期灰态旗标（2026-12-20）：后端库值优先于前端本地 isProposalExpired 判定，
      // 两个时钟（服务端/浏览器）漂移时以库为准。
      item.put("expired", isExpired(row.get("expiresAt"), now));
      items.add(item);
    }
    return items;
  }

  /**
   * 当前登录用户，未登录或没有租户归属即拒绝——没有身份就无法做「仅本人」的归属校验。
   *
   * <p>用 {@link IllegalStateException} 而不是 404：这不是客户端给错了 id，而是请求根本不该到达
   * 这里（正常由认证拦截器挡住），属于服务端/部署问题。
   */
  private static AuthService.SessionUser requireActor() {
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null) {
      throw new IllegalStateException("未登录，无法操作动作提案");
    }
    if (actor.tenantId() == null) {
      throw new IllegalStateException("当前账号没有租户归属，无法操作动作提案");
    }
    return actor;
  }

  /** 取出属于当前用户与租户的提案；否则 404（不区分「不存在」与「不是你的」）。 */
  private Map<String, Object> requireOwned(String proposalId, AuthService.SessionUser actor) {
    try {
      return jdbcTemplate.queryForObject(
          SELECT_PROPOSAL, proposalMapper(), proposalId, actor.tenantId(), actor.id());
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("动作提案不存在: " + proposalId);
    }
  }

  /**
   * 冻结的目标 id。
   *
   * <p>只接受 JSON 数字数组：{@code propose} 只写这一种形态，其余形态（缺字段、字符串、对象）都
   * 意味着行数据被改坏，直接拒绝而不是「尽力挑出能认的几条」——少执行一条也是静默的部分成功。
   */
  /**
   * 往提案所属会话补一条「已执行」记录。
   *
   * <p>文案只写人话（动作、目标、结果），<b>不写原始 JSON</b>——历史是给人看的，
   * 也是模型下一轮的输入，塞 JSON 等于把协议泄漏给它。
   *
   * <p>批次②动作的冻结参数自带摘要（propose 时生成，见各 proposeXxx 方法）：
   * 去掉开头的「将」直接接在「已执行：」后面，同一句话在确认前是预告、确认后是结果。
   * 复核/复测沿用批次①的逐条文案。
   *
   * <p>所有「要不要写」的分支（会话 id 为空、历史关闭、消息数达上限）由
   * {@link CopilotConversationService#appendMessage} 判断并返回 false；此处只兜异常。
   *
   * @param proposal 提案行（含 conversationId / args_json）
   * @param actionId 动作 id
   */
  private void appendExecutionNote(Map<String, Object> proposal, String actionId) {
    Object conversationId = proposal.get("conversationId");
    if (conversationId == null) {
      return; // 无会话入口（批量/脚本）发起的提案，没有历史可写
    }
    try {
      Map<String, Object> frozen = json.readMap(text(proposal.get("argsJson")));
      CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find(actionId);
      String actionName = action == null ? actionId : action.name();
      String note;
      if (hasFrozenSummary(actionId)) {
        String summary = orEmpty(text(frozen.get("summary")));
        if (summary.startsWith("将")) {
          summary = summary.substring(1);
        }
        note = "已执行：" + summary;
      } else {
        List<Long> findingIds = new ArrayList<>();
        Object raw = frozen.get("findingIds");
        if (raw instanceof List<?> items) {
          for (Object item : items) {
            if (item instanceof Number number) {
              findingIds.add(number.longValue());
            }
          }
        }
        String projectName = orEmpty(text(frozen.get("projectName")));
        String subject = projectName.isBlank() ? "" : "「" + projectName + "」";
        StringBuilder builder =
            new StringBuilder("已执行：")
                .append(subject)
                .append(findingIds.size())
                .append(" 条风险已按「")
                .append(actionName)
                .append("」处理");
        if (CopilotActionRegistry.FINDING_REVIEW.equals(actionId)) {
          builder.append("，目标状态「")
              .append(reviewStatusLabel(text(frozen.get("status")))).append("」");
        }
        builder.append("。");
        note = builder.toString();
      }
      conversationService.appendMessage(
          ((Number) conversationId).longValue(), "assistant", note.toString());
    } catch (RuntimeException ex) {
      log.warn("执行记录写入会话失败（不影响已执行的数据变更）：proposalId={}", proposal.get("id"), ex);
    }
  }

  /**
   * 批次②起的十个动作：冻结参数自带摘要，执行记录直接复用。
   *
   * <p>批次②：report.generate / scan.create.repo / scan.cancel；批次③追加 customer.create /
   * project.create / remediation.generate / asset.create——它们的提案同样在 propose 时生成
   * 人话摘要，确认前后同一句话。2026-12-19 阶段编排批次追加 stage.transition / evidence.add /
   * exception.create（提案侧同构）。2026-12-20 收尾批追加 exception.revoke（同样冻结 summary）。
   */
  private static boolean hasFrozenSummary(String actionId) {
    return CopilotActionRegistry.REPORT_GENERATE.equals(actionId)
        || CopilotActionRegistry.SCAN_CREATE_REPO.equals(actionId)
        || CopilotActionRegistry.SCAN_CREATE_UPLOAD.equals(actionId)
        || CopilotActionRegistry.SCAN_CANCEL.equals(actionId)
        || CopilotActionRegistry.CUSTOMER_CREATE.equals(actionId)
        || CopilotActionRegistry.PROJECT_CREATE.equals(actionId)
        || CopilotActionRegistry.REMEDIATION_GENERATE.equals(actionId)
        || CopilotActionRegistry.ASSET_CREATE.equals(actionId)
        || CopilotActionRegistry.STAGE_TRANSITION.equals(actionId)
        || CopilotActionRegistry.EVIDENCE_ADD.equals(actionId)
        || CopilotActionRegistry.EXCEPTION_CREATE.equals(actionId)
        || CopilotActionRegistry.EXCEPTION_REVOKE.equals(actionId);
  }

  /** 复核状态码 → 中文（历史文案用；未知码原样返回，不吞信息）。 */
  private static String reviewStatusLabel(String status) {
    if (status == null) {
      return "";
    }
    return switch (status) {
      case "CONFIRMED" -> "已确认";
      case "FALSE_POSITIVE" -> "误报";
      case "FIXED" -> "已修复";
      case "WONT_FIX" -> "不修复";
      default -> status;
    };
  }

  private static List<Long> frozenFindingIds(Map<String, Object> frozen) {
    Object raw = frozen.get("findingIds");
    if (!(raw instanceof List<?> items)) {
      throw new StateConflictException("提案冻结的目标格式非法，不会执行；请重新发起提案");
    }
    List<Long> ids = new ArrayList<>(items.size());
    for (Object item : items) {
      if (!(item instanceof Number number)) {
        throw new StateConflictException("提案冻结的目标格式非法，不会执行；请重新发起提案");
      }
      ids.add(number.longValue());
    }
    return ids;
  }

  /** 提案行映射（{@code confirm/cancel} 与 {@code pending} 共用同一份列）。 */
  private static RowMapper<Map<String, Object>> proposalMapper() {
    return (rs, rowNum) -> {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("id", rs.getString("id"));
    // conversation_id 可空（无会话入口发起的提案）；getObject 才能保住 null
    Object conversationId = rs.getObject("conversation_id");
    row.put(
        "conversationId",
        conversationId == null ? null : ((Number) conversationId).longValue());
      row.put("actionId", rs.getString("action_id"));
      row.put("argsJson", rs.getString("args_json"));
      row.put("previewJson", rs.getString("preview_json"));
      row.put("targetCount", rs.getInt("target_count"));
      row.put("status", rs.getString("status"));
      row.put("expiresAt", instant(rs, "expires_at"));
      row.put("createdAt", instant(rs, "created_at"));
      return row;
    };
  }

  private static Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }

  private static Instant instantOf(Object value) {
    return value instanceof Instant instant ? instant : null;
  }
}