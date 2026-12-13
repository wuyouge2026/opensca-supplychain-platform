package com.opensca.api.ai.action;

import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.security.TenantContext;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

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
 * <p>本类只负责 {@code propose}；{@code confirm / cancel / pending} 由 Task 4 加入。
 */
@Service
public class CopilotActionService {

  /** 提案有效期：10 分钟。过期后确认接口拒绝，避免陈旧快照被执行。 */
  private static final Duration PROPOSAL_TTL = Duration.ofMinutes(10);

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

  public CopilotActionService(
      JdbcTemplate jdbcTemplate,
      FindingService findingService,
      ProjectService projectService,
      JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.findingService = findingService;
    this.projectService = projectService;
    this.json = json;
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
   * @return {@code {proposalId, actionId, actionName, targetCount, preview, expiresAt}}
   * @throws IllegalArgumentException 动作不存在 / 角色无权 / 状态非法 / 项目无法唯一解析 /
   *     命中 0 条 / 命中超过单批上限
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
    String status = text(args.get("status"));
    CopilotActionRegistry.requireValidReviewStatus(status);

    // 4. 身份与租户：提案必须能独立校验「属于当前租户 / 当前用户」。
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null) {
      throw new IllegalStateException("未登录，无法创建动作提案");
    }
    Long tenantId = actor.tenantId();
    if (tenantId == null) {
      throw new IllegalStateException("当前账号没有租户归属，无法创建动作提案");
    }

    // 5. 解析目标项目与候选风险。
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

    // 6. 批次上限：拒绝而不是截断。静默截断会让用户以为全部生效。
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

    // 7. 冻结：只留具体 id，绝不把 projectKeyword 写进执行参数。
    List<Long> findingIds = candidates.stream().map(FindingDto::id).toList();
    String comment = text(args.get("comment"));

    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("findingIds", findingIds);
    frozen.put("status", status);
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

    // 8. 落库。target_count 用冻结 id 的数量，不用筛选条件的"预期条数"。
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
    result.put("preview", preview);
    result.put("expiresAt", expiresAt.toString());
    return result;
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
}
