package com.opensca.api.ai.action;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionGuard;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.security.TenantContext;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
   * 提案所需动作权限码：与确认端点 {@code CopilotController#confirmAction} 上的
   * {@code @RequirePermission("finding:review")} 是同一个码。
   *
   * <p>为什么提案阶段也要查：{@code /chat} 标了 {@code @NoPermissionRequired}，只按智能体角色收敛
   * 拦不住「用户没有复核权」。不查就会给出一张点下去必然 403 的卡片——死路只有点到才知道。
   */
  private static final String REQUIRED_PERMISSION = "finding:review";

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

  /**
   * 执行后往会话历史补一条记录。
   *
   * <p>要不要写（历史关闭 / 无会话 id / 消息数达上限）全部由 {@link
   * CopilotConversationService#appendMessage} 内部判断并返回 boolean——这里不再重复判断，
   * 两处判断会漂移。
   */
  private final CopilotConversationService conversationService;

  public CopilotActionService(
      JdbcTemplate jdbcTemplate,
      FindingService findingService,
      ProjectService projectService,
      JsonSupport json,
      AuditService auditService,
      PermissionService permissionService,
      CopilotConversationService conversationService) {
    this.jdbcTemplate = jdbcTemplate;
    this.findingService = findingService;
    this.projectService = projectService;
    this.json = json;
    this.auditService = auditService;
    this.permissionService = permissionService;
    this.conversationService = conversationService;
  }

  /**
   * 把一个动作意图解析成具体目标、冻结参数并落库。
   *
   * <p>解析顺序（顺序本身就是安全边界，改动前先读类注释）：
   * <ol>
   *   <li>{@link CopilotActionRegistry#find(String)} —— 未知动作直接拒绝（不回退默认动作）；</li>
   *   <li>{@link CopilotActionRegistry#belongsToAgent(String, String)} —— 角色收敛，失败时不碰库；</li>
   *   <li>{@link CopilotActionRegistry#requireValidReviewStatus(String)} —— 状态白名单。
   *       状态原样传入、<b>不 trim</b>：校验器刻意不规范化首尾空白（下游 switch 会静默落空），
   *       服务层若先 trim 就等于放行一次静默失败；</li>
   *   <li>当前用户是否被授予 {@code finding:review}（{@link PermissionGuard#allows}）：{@code /chat}
   *       本身不需要权限，而确认端点需要。提案阶段不查，用户就会拿到一张点下去必然 403 的卡片；</li>
   *   <li>{@code projectId} 优先；否则用 {@code projectKeyword} 走 {@link ProjectService#searchProjects}
   *       解析。命中 0 个或多个项目都拒绝——写操作不能靠猜挑一个项目；</li>
   *   <li>{@link FindingService#listFindings(Long, String, String)} 取候选；
   *       0 条拒绝；超过 {@link CopilotActionRegistry.ActionDef#maxBatch()} <b>立即拒绝、不截断</b>；</li>
   *   <li>把解析后的 {@code findingIds}、状态与备注冻结成 {@code args_json}（不留关键词），
   *       把每条目标的 {@code findingId/title/severity/componentName} 冻结成 {@code preview_json}；</li>
   *   <li>写入提案行，{@code expires_at = now + 10min}。</li>
   * </ol>
   *
   * <p>所有拒绝信息都直接面向用户：包含命中条数、上限或匹配到的项目名，便于用户改条件重试。
   *
   * @param agentId 提案的智能体 id（用于角色收敛）
   * @param conversationId 关联会话 id（可空：无会话的批量/脚本入口）
   * @param actionId 模型给出的动作 id
   * @param rawArgs 模型给出的原始参数
   * @return {@code {proposalId, actionId, actionName, targetCount, projectName, status, comment,
   *     preview, expiresAt}}
   * @throws IllegalArgumentException 动作不存在 / 角色无权 / 当前用户没有 {@code finding:review} /
   *     状态非法 / 项目无法唯一解析 / 命中 0 条 / 命中超过单批上限
   * @throws IllegalStateException 无登录态或账号无租户归属（不应由 HTTP 路径触发）
   */
  public Map<String, Object> propose(
      String agentId, Long conversationId, String actionId, Map<String, Object> rawArgs) {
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

    // 3. 状态白名单。原样传入：requireValidReviewStatus 不做 trim，服务层也不做。
    //    仅复核动作有「复核状态」；复测没有状态可言，对它传 status 属于参数错误，直接跳过。
    String status = CopilotActionRegistry.FINDING_REVIEW.equals(actionId)
        ? text(args.get("status"))
        : null;  // 复测没有状态；后续引用都在 FINDING_REVIEW 分支内
    if (CopilotActionRegistry.FINDING_REVIEW.equals(actionId)) {
      CopilotActionRegistry.requireValidReviewStatus(status);
    }

    // 4. 身份与租户：提案必须能独立校验「属于当前租户 / 当前用户」。
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null) {
      throw new IllegalStateException("未登录，无法创建动作提案");
    }
    Long tenantId = actor.tenantId();
    if (tenantId == null) {
      throw new NoTenantException("当前账号没有租户归属，无法创建动作提案");
    }

    // 5. 权限前置：/chat 不需要动作权限，若这里不查，「角色有权但用户没权」的用户会拿到一张
    //    点下去必然 403 的卡片。用 PermissionGuard 而不是直接 contains：确认端点的拦截器就是
    //    PermissionGuard.allows（ADMIN 恒定放行），提案与确认必须同一口径，否则管理员会出现
    //    「能确认、不能提案」的不对称。仍在任何业务数据查询之前，越权意图不触发查库。
    //    迁移后按**角色集合**判定：多角色用户的授权是并集，只取主角色会漏掉第二个角色给的权限。
    if (!PermissionGuard.allows(
        actor.roles(), REQUIRED_PERMISSION, permissionService.grantedTo(actor.roles()))) {
      throw new IllegalArgumentException(
          "当前账号没有风险复核权限（"
              + REQUIRED_PERMISSION
              + "），无法创建动作提案；请联系管理员授予该权限，或到风险中心直接复核");
    }

    // 6. 解析目标项目与候选风险。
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

    // 7. 批次上限：拒绝而不是截断。静默截断会让用户以为全部生效。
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

    // 8. 冻结：只留具体 id，绝不把 projectKeyword 写进执行参数。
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
    if (CopilotActionRegistry.FINDING_REVIEW.equals(actionId)) {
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

    String proposalId = UUID.randomUUID().toString();
    Instant expiresAt = Instant.now().plus(PROPOSAL_TTL);

    // 9. 落库。target_count 用冻结 id 的数量，不用筛选条件的"预期条数"。
    jdbcTemplate.update(
        INSERT_PROPOSAL,
        proposalId,
        tenantId,
        actor.id(),
        conversationId,
        action.id(),
        json.write(frozen),
        json.write(preview),
        findingIds.size(),
        Timestamp.from(expiresAt));

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("proposalId", proposalId);
    result.put("actionId", action.id());
    result.put("actionName", action.name());
    result.put("targetCount", findingIds.size());
    // 确认卡片要能回答「改成什么状态、哪个项目、什么备注」；只加字段，不动前面的校验与冻结。
    result.put("projectName", projectName);
    if (CopilotActionRegistry.FINDING_REVIEW.equals(actionId)) {
      result.put("status", status.toUpperCase(Locale.ROOT));
    }
    result.put("comment", comment == null ? "" : comment);
    result.put("preview", preview);
    result.put("expiresAt", expiresAt.toString());
    return result;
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

  /** 取字符串参数：不做 trim，保留模型原始值（状态校验依赖这一点）。 */
  private static String text(Object value) {
    return value == null ? null : String.valueOf(value);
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

  // ── 确认执行 / 取消 / 待确认列表（Task 4）──────────────────────

  private static final String STATUS_PENDING = "PENDING";
  private static final String PROPOSAL_TARGET_TYPE = "copilot_action_proposal";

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
   * 待确认列表：只取本人、PENDING、未过期的。
   *
   * <p>过期行留在库里等后台清理，但不回到 UI：用户对着已经点不动的卡片点确认只会得到 409。
   */
  private static final String SELECT_PENDING =
      """
      SELECT id, action_id, args_json, preview_json, target_count, status, expires_at, created_at
      FROM copilot_action_proposal
      WHERE tenant_id = ? AND user_id = ? AND status = 'PENDING' AND expires_at > ?
      ORDER BY created_at DESC
      LIMIT 21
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

    // 存量提案的动作可能已在 v2 被下架：确认时仍按注册表校验，
    // 否则「下架动作」只挡得住新提案，挡不住存量提案被执行
    String actionId = String.valueOf(proposal.get("actionId"));
    if (CopilotActionRegistry.find(actionId) == null) {
      throw new StateConflictException(
          "该提案使用的动作（" + actionId + "）已不再支持，无法执行；请重新发起提案");
    }

    String state = text(proposal.get("status"));
    if (!STATUS_PENDING.equals(state)) {
      throw new StateConflictException("提案当前状态为 " + state + "，不能重复执行；请重新发起提案");
    }

    Instant expiresAt = instantOf(proposal.get("expiresAt"));
    if (expiresAt != null && expiresAt.isBefore(Instant.now())) {
      throw new StateConflictException("提案已过期（有效期 10 分钟），不会执行；请重新发起提案");
    }

    Map<String, Object> frozen = json.readMap(text(proposal.get("argsJson")));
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
    String reviewer = actor.username();

    List<Map<String, Object>> results = new ArrayList<>(findingIds.size());
    for (Long findingId : findingIds) {
      // 按 action 分派：v2 加动作时结构不变，只加一个 case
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

    int updated =
        jdbcTemplate.update(
            MARK_EXECUTED, Timestamp.from(Instant.now()), proposalId, actor.tenantId(), actor.id());
    if (updated == 0) {
      // 读的时候还是 PENDING，写的时候不是了：另一个请求先确认成功。明确失败，不静默当成功。
      throw new StateConflictException("提案在确认期间已被处理，请刷新后重试");
    }

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("source", "copilot");
    detail.put("proposalId", proposalId);
    detail.put("actionId", text(proposal.get("actionId")));
    detail.put("findingIds", findingIds);
    detail.put("targetCount", findingIds.size());
    auditService.record(
        reviewer, AUDIT_ACTION_EXECUTE, PROPOSAL_TARGET_TYPE, proposalId, detail);

    // 往发起提案的那个会话补一条记录，让「我批准过什么」在聊天历史里留痕（设计已定结论 #4）。
    // 写历史**不能影响执行结果**：数据已经改了、审计已经落了，历史只是便利性记录——
    // 让它抛异常回滚掉一次成功的写操作是本末倒置。所以这里吞异常 + WARN。
    appendExecutionNote(proposal, actionId, findingIds);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("executed", true);
    result.put("targetCount", findingIds.size());
    result.put("results", results);
    return result;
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
   * @return 待确认提案列表；没有时为空列表
   */
  public List<Map<String, Object>> pending() {
    AuthService.SessionUser actor = requireActor();
    List<Map<String, Object>> rows =
        jdbcTemplate.query(
            SELECT_PENDING,
            proposalMapper(),
            new Object[] {actor.tenantId(), actor.id(), Timestamp.from(Instant.now())});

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
      item.put("comment", orEmpty(text(frozen.get("comment"))));
      item.put("preview", json.readList(text(row.get("previewJson"))));
      item.put("expiresAt", String.valueOf(row.get("expiresAt")));
      item.put("createdAt", String.valueOf(row.get("createdAt")));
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
   * <p>文案只写人话（动作、条数、目标状态、项目），<b>不写原始 JSON</b>——历史是给人看的，
   * 也是模型下一轮的输入，塞 JSON 等于把协议泄漏给它。
   *
   * <p>所有「要不要写」的分支（会话 id 为空、历史关闭、消息数达上限）由
   * {@link CopilotConversationService#appendMessage} 判断并返回 false；此处只兜异常。
   *
   * @param proposal 提案行（含 conversationId / args_json）
   * @param actionId 动作 id
   * @param findingIds 本次实际执行的目标 id（已冻结，不重新解析）
   */
  private void appendExecutionNote(
      Map<String, Object> proposal, String actionId, List<Long> findingIds) {
    Object conversationId = proposal.get("conversationId");
    if (conversationId == null) {
      return; // 无会话入口（批量/脚本）发起的提案，没有历史可写
    }
    try {
      Map<String, Object> frozen = json.readMap(text(proposal.get("argsJson")));
      CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find(actionId);
      String actionName = action == null ? actionId : action.name();
      String projectName = orEmpty(text(frozen.get("projectName")));
      String subject = projectName.isBlank() ? "" : "「" + projectName + "」";
      StringBuilder note =
          new StringBuilder("已执行：")
              .append(subject)
              .append(findingIds.size())
              .append(" 条风险已按「")
              .append(actionName)
              .append("」处理");
      if (CopilotActionRegistry.FINDING_REVIEW.equals(actionId)) {
        note.append("，目标状态「").append(reviewStatusLabel(text(frozen.get("status")))).append("」");
      }
      note.append("。");
      conversationService.appendMessage(
          ((Number) conversationId).longValue(), "assistant", note.toString());
    } catch (RuntimeException ex) {
      log.warn("执行记录写入会话失败（不影响已执行的数据变更）：proposalId={}", proposal.get("id"), ex);
    }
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