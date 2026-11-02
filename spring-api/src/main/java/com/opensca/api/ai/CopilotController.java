package com.opensca.api.ai;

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

  public CopilotController(
      CopilotService copilotService, CopilotConversationService conversationService) {
    this.copilotService = copilotService;
    this.conversationService = conversationService;
  }

  /**
   * Copilot 可用性（前端据此决定入口是否可用，以及是否渲染「历史」入口）。
   *
   * <p>知识库版本与是否被截断一并返回（{@code knowledgeVersion}/{@code knowledgeTruncated}）：
   * 回答质量的事后归因靠版本，而口径被截断不能是静默的。
   *
   * @return {@code available|enabled|endpointConfigured|apiKeyConfigured|model|
   *     historyEnabled|retentionDays|maxMessagesPerConversation|knowledgeVersion|knowledgeTruncated}
   */
  @GetMapping("/status")
  public Map<String, Object> status() {
    return copilotService.status();
  }

  /**
   * 对话一次（解释问答 + 平台操作引导）。
   *
   * @param request 页面、资源类型/id、续聊会话 id 与问题
   * @return 含 answer / model / contextSummary / conversationId
   */
  @PostMapping("/chat")
  public Map<String, Object> chat(@RequestBody ChatRequest request) {
    return copilotService.chat(
        request.page(),
        request.resourceType(),
        request.resourceId(),
        request.conversationId(),
        request.question());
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
   * @throws com.opensca.api.common.NotFoundException 会话不存在或不属于当前用户（统一 404）
   */
  @DeleteMapping("/conversations/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void deleteConversation(@PathVariable("id") long id) {
    conversationService.deleteConversation(id);
  }

  /**
   * 清空我的全部会话。
   *
   * @return {@code {deleted: n}}
   */
  @DeleteMapping("/conversations")
  public Map<String, Object> clearConversations() {
    return Map.of("deleted", conversationService.clearConversations());
  }

  /**
   * 对话请求体。
   *
   * <p>注意：早期版本还接受前端上传的 {@code history} 数组。该字段已被移除且**不再被读取**——
   * 对话历史一律以服务端存储为真相源（见 {@link CopilotService}），
   * 否则客户端可以伪造 assistant 消息污染模型上下文。旧客户端多传该字段会被忽略。
   */
  public record ChatRequest(
      String page, String resourceType, String resourceId, Long conversationId, String question) {}
}
