package com.opensca.api.ai;

import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.permission.NoPermissionRequired;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI Copilot 接口（单一前门）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成（本前缀不在放行名单内，因此全部端点都要求登录）；
 * 上下文裁剪、限流与审计见 {@link CopilotService}；对话历史的归属隔离见
 * {@link CopilotConversationService}。前端对应「右侧浮层对话窗」。
 *
 * <p><b>创建会话只有一个入口</b>：{@code POST /chat} 在首次提问时自动建会话并回填
 * {@code conversationId}。因此这里**不提供** {@code POST /conversations}——
 * 多一条创建路径只会多一处需要同步维护的归属校验（YAGNI）。
 */
@RestController
@RequestMapping("/api/ai/copilot")
public class CopilotController {

  private final CopilotService copilotService;
  private final CopilotConversationService conversationService;
  private final CopilotActionService actionService;

  public CopilotController(
      CopilotService copilotService,
      CopilotConversationService conversationService,
      CopilotActionService actionService) {
    this.copilotService = copilotService;
    this.conversationService = conversationService;
    this.actionService = actionService;
  }

  /**
   * Copilot 可用性（前端据此决定入口是否可用，以及是否渲染「历史」入口）。
   *
   * @return {@code available|enabled|endpointConfigured|apiKeyConfigured|model|
   *     historyEnabled|retentionDays|maxMessagesPerConversation|actionsEnabled}
   */
  @GetMapping("/status")
  public Map<String, Object> status() {
    return copilotService.status();
  }

  /**
   * 对话一次（解释问答 + 平台操作引导）。
   *
   * <p>{@code @NoPermissionRequired}：只调用模型并写一条审计（不记录对话内容），不修改任何
   * 业务数据，因此不属于 7 个动作权限；登录要求仍由 {@code AuthInterceptor} 的前缀规则保证。
   *
   * @param request 页面、资源类型/id、续聊会话 id 与问题
   * @return 含 answer / model / contextSummary / conversationId
   */
  @PostMapping("/chat")
  @NoPermissionRequired
  public Map<String, Object> chat(@RequestBody ChatRequest request) {
    return copilotService.chat(
        request.page(),
        request.resourceType(),
        request.resourceId(),
        request.conversationId(),
        request.question(),
        request.agentId());
  }

  /**
   * 我的会话列表（仅本人；按更新时间倒序；已过期的不返回）。
   *
   * @param limit 返回条数（1~100，默认 30）
   * @return {@code {items: [...]}}；历史关闭时 items 为空
   */
  @GetMapping("/conversations")
  public Map<String, Object> listConversations(
      @RequestParam(name = "limit", required = false) Integer limit) {
    if (!conversationService.historyEnabled()) {
      // 关闭历史不是错误：返回空列表，前端据 /status 隐藏入口
      return Map.of("items", List.of());
    }
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("items", conversationService.listConversations(limit));
    return body;
  }

  /**
   * 会话详情（消息按时间顺序）。
   *
   * @return 会话元数据 + {@code messages}
   * @throws com.opensca.api.common.NotFoundException 会话不存在或不属于当前用户（统一 404）
   */
  @GetMapping("/conversations/{id}")
  public Map<String, Object> getConversation(@PathVariable("id") long id) {
    return conversationService.getConversation(id);
  }

  /**
   * 删除单个会话（级联删除消息；写审计但不记内容）。
   *
   * <p>{@code @NoPermissionRequired}：删除的是本人会话，不属于 7 个业务动作（归属隔离由
   * {@link CopilotConversationService} 保证，他人的会话一律 404）。
   *
   * @throws com.opensca.api.common.NotFoundException 会话不存在或不属于当前用户（统一 404）
   */
  @DeleteMapping("/conversations/{id}")
  @NoPermissionRequired
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void deleteConversation(@PathVariable("id") long id) {
    conversationService.deleteConversation(id);
  }

  /**
   * 清空我的全部会话。
   *
   * <p>{@code @NoPermissionRequired}：同 {@link #deleteConversation}，删除本人会话不是业务动作。
   *
   * @return {@code {deleted: n}}
   */
  @DeleteMapping("/conversations")
  @NoPermissionRequired
  public Map<String, Object> clearConversations() {
    return Map.of("deleted", conversationService.clearConversations());
  }

  /**
   * 确认执行一份待确认提案（执行的是提案行里冻结的参数，不是模型再给的参数）。
   *
   * <p><b>权限：不再挂静态 {@code @RequirePermission}（批次②）。</b>同一端点按提案的
   * {@code action_id} 分发到不同权限码（finding:review / report:export / scan:create /
   * scan:cancel），注解表达不了「按动作变」；静态挂 {@code finding:review} 会让有
   * scan:cancel 而无 finding:review 的用户连自己合法的提案都确认不了。真正的判权在
   * {@link CopilotActionService#confirm} 内逐动作执行（{@code PermissionGuard.allows}，
   * ADMIN 恒定放行、授权按角色集合取并集，与拦截器完全同口径），由
   * {@code CopilotActionService*Test} 与 {@code PermissionAnnotationCoverageTest} 锁定。
   * 执行时重新校验当前用户权限，因此权限被降级后，旧提案也不能再被确认执行。
   *
   * @param proposalId 提案 id（来自用户点击的卡片，不来自模型）
   * @return {@code {executed: true, targetCount, results}}
   * @throws ResponseStatusException 动作开关关闭时 404（看起来不存在，而不是 403）
   * @throws com.opensca.api.common.ForbiddenException 当前用户没有该动作的权限码（403）
   * @throws com.opensca.api.common.NotFoundException 提案不存在或不属于当前用户（统一 404）
   * @throws com.opensca.api.common.StateConflictException 已执行 / 已取消 / 已过期 /
   *     扫描已终态无法取消
   */
  @PostMapping("/actions/{proposalId}/confirm")
  @NoPermissionRequired
  public Map<String, Object> confirmAction(@PathVariable("proposalId") String proposalId) {
    requireActionsEnabled();
    return actionService.confirm(proposalId);
  }

  /**
   * 取消一份待确认提案（仅改提案状态，不动业务数据）。
   *
   * <p>同样静态豁免：端点本身不改任何业务数据，真正的写发生在确认（那里逐动作判权）。
   * 取消只是撤回一次尚未执行的授权，归属隔离（仅本人）由 {@code CopilotActionService.cancel}
   * 的 SQL 收窄保证。
   *
   * @param proposalId 提案 id
   * @throws ResponseStatusException 动作开关关闭时 404
   * @throws com.opensca.api.common.NotFoundException 提案不存在或不属于当前用户（统一 404）
   * @throws com.opensca.api.common.StateConflictException 已不是 PENDING
   */
  @PostMapping("/actions/{proposalId}/cancel")
  @NoPermissionRequired
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void cancelAction(@PathVariable("proposalId") String proposalId) {
    requireActionsEnabled();
    actionService.cancel(proposalId);
  }

  /**
   * 当前用户待确认的提案（刷新页面后重绘确认卡片）。
   *
   * <p>虽是 GET，仍要求登录；静态豁免是因为列表会混含多个动作的卡片，权限码无法静态表达，
   * 而列表只返回本人提案（归属隔离同上），看卡片本身不构成越权——越权边界在确认执行。
   *
   * @return {@code {items: [...]}}；没有待确认提案时 items 为空
   * @throws ResponseStatusException 动作开关关闭时 404
   */
  @GetMapping("/actions")
  @NoPermissionRequired
  public Map<String, Object> pendingActions() {
    requireActionsEnabled();
    // pending 比上限多取一条：这里裁到 20 并把「还有更多」暴露给界面
    List<Map<String, Object>> all = actionService.pending();
    boolean hasMore = all.size() > 20;
    return Map.of(
        "items", hasMore ? all.subList(0, 20) : all,
        "hasMore", hasMore);
  }

  /**
   * 动作端点开关守卫。
   *
   * <p>关闭态一律 404 而不是 403：403 等于承认「这个功能存在，只是你不能用」，与「默认关闭、
   * 按需开启」的发布策略相悖；404 让未开启的写动作能力在外部看起来根本不存在。守卫在委托之前
   * 返回，关闭态不会读库。
   *
   * @throws ResponseStatusException 开关关闭（{@link CopilotService#actionsEnabled()} 为 false）
   */
  private void requireActionsEnabled() {
    if (!copilotService.actionsEnabled()) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Copilot 写动作能力未开启");
    }
  }

  /**
   * 对话请求体。
   *
   * <p>注意：早期版本还接受前端上传的 {@code history} 数组。该字段已被移除且**不再被读取**——
   * 对话历史一律以服务端存储为真相源（见 {@link CopilotService}），
   * 否则客户端可以伪造 assistant 消息污染模型上下文。旧客户端多传该字段会被忽略。
   */
  public record ChatRequest(
      String page, String resourceType, String resourceId, Long conversationId,
      String question, String agentId) {}
}
