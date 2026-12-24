package com.opensca.api.ai;

import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.permission.NoPermissionRequired;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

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

  private static final Logger log = LoggerFactory.getLogger(CopilotController.class);

  private final CopilotService copilotService;
  private final CopilotConversationService conversationService;
  private final CopilotActionService actionService;
  private final CopilotChatUploadService uploadService;
  private final Executor streamExecutor;

  /** 流超时上限（毫秒）：LLM 往返 × 4 轮 + 兜底，超过这个值一定已经出错了。 */
  static final long MAX_STREAM_TIMEOUT_MS = 300_000L;
  private static final long DEFAULT_STREAM_TIMEOUT_MS = 120_000L;

  /**
   * 生产构造器（Spring 6.1 多构造器必须显式标注主构造器，否则回落无参实例化 →
   * {@code NoSuchMethodException: <init>()}，容器起不来。ProjectRiskScoreService /
   * CopilotConversationService / CopilotSkillScriptRunner 先后踩过同一坑，见各自 javadoc）。
   */
  @org.springframework.beans.factory.annotation.Autowired
  public CopilotController(
      CopilotService copilotService,
      CopilotConversationService conversationService,
      CopilotActionService actionService,
      CopilotChatUploadService uploadService) {
    // Java 21：SSE 编排是长耗时阻塞调用（LLM 往返可达数十秒），用虚拟线程每请求一线程，
    // 端点立即返回 emitter，容器线程不被占用；Tomcat 的异步超时由 emitter timeout 兜底。
    this(copilotService, conversationService, actionService, uploadService,
        java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
  }

  /** 兼容构造器：既有测试用它（三依赖形态）；附件服务为 null 时附件端点不可用。 */
  public CopilotController(
      CopilotService copilotService,
      CopilotConversationService conversationService,
      CopilotActionService actionService) {
    this(copilotService, conversationService, actionService, null,
        java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
  }

  CopilotController(
      CopilotService copilotService,
      CopilotConversationService conversationService,
      CopilotActionService actionService,
      CopilotChatUploadService uploadService,
      Executor streamExecutor) {
    this.copilotService = copilotService;
    this.conversationService = conversationService;
    this.actionService = actionService;
    this.uploadService = uploadService;
    this.streamExecutor = streamExecutor;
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
    return copilotService.chatWithEvents(
        request.page(),
        request.resourceType(),
        request.resourceId(),
        request.conversationId(),
        request.question(),
        request.agentId(),
        List.of(),
        request.mode(),
        request.hitl() == null || request.hitl(),
        request.channelId(),
        null);
  }

  /**
   * SSE 流式对话：与 {@code /chat} 同一编排（{@link CopilotService#chatWithEvents}），
   * 事件以 {@code event:<kind>} + {@code data:{json}} 逐条发出。
   *
   * <p>为什么用 GET 查询参数而不是 POST body：浏览器原生 {@code EventSource} 只支持 GET；
   * 前端用 {@code fetch + ReadableStream}（需要带凭据与更长的超时），但保持 GET 使两种
   * 客户端都能消费。问题文本经查询参数传输（HTTPS 下与 body 同级安全）；服务端长度
   * 校验与 {@code /chat} 完全一致。
   *
   * @param timeoutMs 流超时（毫秒；上限 {@value #MAX_STREAM_TIMEOUT_MS}，默认 120s）
   * @return {@link SseEmitter}，事件见 {@code CopilotService} 的事件契约
   */
  @GetMapping(value = "/chat/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
  @NoPermissionRequired
  public SseEmitter chatStream(
      @RequestParam(name = "page", required = false) String page,
      @RequestParam(name = "resourceType", required = false) String resourceType,
      @RequestParam(name = "resourceId", required = false) String resourceId,
      @RequestParam(name = "conversationId", required = false) Long conversationId,
      @RequestParam(name = "question") String question,
      @RequestParam(name = "agentId", required = false) String agentId,
      @RequestParam(name = "mode", required = false) String mode,
      @RequestParam(name = "hitl", required = false) Boolean hitl,
      @RequestParam(name = "channelId", required = false) String channelId,
      @RequestParam(name = "timeoutMs", required = false) Long timeoutMs) {
    long timeout = timeoutMs == null || timeoutMs <= 0
        ? DEFAULT_STREAM_TIMEOUT_MS
        : Math.min(timeoutMs, MAX_STREAM_TIMEOUT_MS);
    SseEmitter emitter = new SseEmitter(timeout);
    // 超时即容断：容器线程杀不掉编排（虚拟线程里跑着 LLM 往返），这里只负责把 emitter
    // 标记完成，避免半开的 HTTP 连接挂着；编排侧发现写失败会自行停止发事件。
    emitter.onTimeout(emitter::complete);
    emitter.onError(reason -> { });
    // TenantContext 是 ThreadLocal：编排搬到虚拟线程后请求线程的会话不再自动可见，
    // 必须在请求线程捕获、进编排线程回放——否则编排内所有租户判定都拿不到会话
    // （实测表现为 403「需要管理员权限」，admin 也不例外）。
    com.opensca.api.auth.AuthService.SessionUser session =
        com.opensca.api.security.TenantContext.get();
    Long customerId = com.opensca.api.security.TenantContext.customerId();
    streamExecutor.execute(() -> {
      if (session != null) {
        com.opensca.api.security.TenantContext.set(session);
      }
      com.opensca.api.security.TenantContext.setCustomerId(customerId);
      try {
        runStream(emitter, page, resourceType, resourceId,
            conversationId, question, agentId, mode, hitl, channelId, List.of());
      } finally {
        com.opensca.api.security.TenantContext.clear();
      }
    });
    return emitter;
  }

  /**
   * SSE 流式对话（POST 变体）：前端 {@code copilotStream.js} 实际以 POST + JSON body 发起
   * （与 {@code /chat} 同构的 payload，带凭据与长超时）。此前只注册了 GET，实测前端首问
   * 即 405 → 降级旧 POST，红条「流式通道中断，已用普通方式完成本次回答（流式接口返回 405）」。
   * 两个映射共用同一条编排路径；GET 保留供 {@code EventSource} 类客户端。
   *
   * <p>认证说明：{@code @NoPermissionRequired} 下拦截器仍要求登录，但**不会**把会话放回
   * {@code TenantContext}（该职责在 {@code AuthInterceptor} 对 @NoPermissionRequired 端点的
   * 短路分支上与普通端点一致地缺失）——因此这里同样显式从 SecurityContext 捕获会话，
   * 与 GET 变体走同一套捕获逻辑；捕获不到时按未登录拒绝（401 语义由拦截器给出）。
   *
   * @param request 与 {@code /chat} 同构的 JSON body
   * @param timeoutMs 流超时（毫秒；上限 {@value #MAX_STREAM_TIMEOUT_MS}，默认 120s）
   * @return {@link SseEmitter}
   */
  @PostMapping(value = "/chat/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
  @NoPermissionRequired
  public SseEmitter chatStreamPost(
      @RequestBody ChatRequest request,
      @RequestParam(name = "timeoutMs", required = false) Long timeoutMs) {
    return chatStream(request.page(), request.resourceType(), request.resourceId(),
        request.conversationId(), request.question(), request.agentId(),
        request.mode(), request.hitl(), request.channelId(), timeoutMs);
  }

  /**
   * 附件流式对话（multipart）：{@code file}（可选）+ {@code meta}（ChatRequest 同构 JSON）。
   *
   * <p>文件经 {@link CopilotChatUploadService} 落入与扫描制品相同的 uploads/ 键约定后，
   * 以 {@code attachments}（fileName/size/objectKey）进入编排上下文；模型据此可以发起
   * {@code scan.create.upload} 提案（须用户确认）或回答评估问题。**本端点从不登记扫描**：
   * 消耗真实配额的写操作一律走提案闸门，与 {@code scan.create.repo} 同一安全模型。
   *
   * <p>与 {@code chatStream} 的差异只在「解析 multipart + 存附件」：超时口径、租户上下文
   * 捕获回放、事件发送与错误收尾完全共用 {@code runStream}——两条通道的 SSE 契约
   * （phase/tool_call/tool_result/answer_delta/done）是同一份。
   *
   * <p>事件契约增量：{@code done} 事件附带 {@code attachment:{fileName,size,objectKey}}，
   * 前端可据此提供「未确认制品去扫描中心手动登记」的兜底提示。
   *
   * @param file 附件（声明 {@code attachmentExpected:true} 时必填且非空，≤ 200MB）
   * @param metaJson 对话参数 JSON（page/resourceType/resourceId/conversationId/question/
   *     agentId/attachmentExpected）
   * @param timeoutMs 流超时（毫秒；上限 {@value #MAX_STREAM_TIMEOUT_MS}，默认 120s）
   * @return {@link SseEmitter}，事件形状与 {@code /chat/stream} 完全一致
   */
  @PostMapping(value = "/chat/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE,
      produces = MediaType.TEXT_EVENT_STREAM_VALUE)
  @NoPermissionRequired
  public SseEmitter chatUpload(
      @RequestPart(value = "file", required = false) MultipartFile file,
      @RequestPart("meta") String metaJson,
      @RequestParam(name = "timeoutMs", required = false) Long timeoutMs) {
    if (uploadService == null) {
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "附件对话能力未启用");
    }
    CopilotChatUploadService.ChatUploadMeta meta = uploadService.parseMeta(metaJson);
    boolean hasFile = uploadService.hasFile(file);
    if (!hasFile && meta.hasAttachmentIntent()) {
      throw new IllegalArgumentException("声明了附件但没有收到文件：请重新选择文件后再发送");
    }
    List<Map<String, Object>> attachments = List.of();
    if (hasFile) {
      uploadService.requireSizeWithinLimit(file);
      attachments = List.of(uploadService.store(file));
    }
    final List<Map<String, Object>> finalAttachments = attachments;

    long timeout = timeoutMs == null || timeoutMs <= 0
        ? DEFAULT_STREAM_TIMEOUT_MS
        : Math.min(timeoutMs, MAX_STREAM_TIMEOUT_MS);
    SseEmitter emitter = new SseEmitter(timeout);
    emitter.onTimeout(emitter::complete);
    emitter.onError(reason -> { });
    // 租户上下文捕获回放与 GET/POST stream 完全一致（ThreadLocal 不随虚拟线程自动可见）
    com.opensca.api.auth.AuthService.SessionUser session =
        com.opensca.api.security.TenantContext.get();
    Long customerId = com.opensca.api.security.TenantContext.customerId();
    streamExecutor.execute(() -> {
      if (session != null) {
        com.opensca.api.security.TenantContext.set(session);
      }
      com.opensca.api.security.TenantContext.setCustomerId(customerId);
      try {
        runStream(emitter, meta.page(), meta.resourceType(), meta.resourceId(),
            meta.conversationId(), meta.question(), meta.agentId(),
            meta.mode(), meta.hitl(), meta.channelId(), finalAttachments);
      } finally {
        com.opensca.api.security.TenantContext.clear();
      }
    });
    return emitter;
  }

  /**
   * 异步编排体：逐事件 send，收尾 complete；编排抛错时发 error 事件后 completeWithError。
   *
   * <p>{@code attachments} 非空时透传给编排（附件意图注入用户消息），并把附件回执放进
   * done 事件（前端据此提示「可到扫描中心手动登记未确认的制品」）。
   * {@code mode}/{@code hitl}/{@code channelId} 是 V36 工具栏三参（见 ChatRequest）。
   */
  private void runStream(
      SseEmitter emitter,
      String page,
      String resourceType,
      String resourceId,
      Long conversationId,
      String question,
      String agentId,
      String mode,
      Boolean hitl,
      String channelId,
      List<Map<String, Object>> attachments) {
    try {
      Map<String, Object> response = copilotService.chatWithEvents(
          page, resourceType, resourceId, conversationId, question, agentId, attachments,
          mode, hitl == null || hitl, channelId,
          event -> {
            try {
              emitter.send(SseEmitter.event()
                  .name(String.valueOf(event.get("kind")))
                  .data(eventJson(event)));
            } catch (java.io.IOException ioEx) {
              // 客户端断开是常态（关闭抽屉/刷新页面）：记 debug，不再向已死的流写后续事件
              log.debug("SSE 发送失败（客户端可能已断开）: {}", ioEx.getMessage());
              throw new java.io.UncheckedIOException(ioEx);
            }
          });
      if (log.isDebugEnabled()) {
        log.debug("Copilot 流式对话完成: conversationId={}, durationMs={}",
            response.get("conversationId"), response.get("durationMs"));
      }
      // 附件回执进 done：对象键属于服务端事实（存储路径），给前端做手动登记兜底提示
      if (attachments != null && !attachments.isEmpty()) {
        try {
          emitter.send(SseEmitter.event()
              .name("done")
              .data(eventJson(Map.of(
                  "kind", "done-attachment",
                  "attachment", attachments.get(0)))));
        } catch (Exception sendEx) {
          log.debug("SSE 附件回执发送失败（客户端已断开）: {}", sendEx.getMessage());
        }
      }
      emitter.complete();
    } catch (Exception ex) {
      // 编排或发送中途失败：把原因作为最后一个事件交给前端（降级由前端自行决定），
      // 再以异常收尾让容器触发 onError/超时清理；绝不让异常外泄到容器日志顶层。
      log.warn("Copilot 流式对话中断: {}", ex.getMessage());
      try {
        emitter.send(SseEmitter.event().name("error").data(eventJson(Map.of(
            "kind", "error",
            "message", ex.getMessage() == null ? "流式对话中断" : ex.getMessage()))));
      } catch (Exception sendEx) {
        log.debug("SSE 错误事件发送失败（客户端已断开）: {}", sendEx.getMessage());
      }
      emitter.completeWithError(ex);
    }
  }

  /**
   * 把事件序列化为 {@code data:} 载荷（{@code kind} 恒在首位，供前端与测试分派）。
   *
   * <p>只调用 {@link Map#keySet} 的插入顺序（LinkedHashMap）——Jackson 默认按 getter/
   * 字段顺序序列化 Map 键，这里不再排序，保证 {@code {"kind":...}} 开头。
   */
  static String eventJson(Map<String, Object> event) {
    Map<String, Object> ordered = new LinkedHashMap<>();
    ordered.put("kind", event.get("kind"));
    for (Map.Entry<String, Object> entry : event.entrySet()) {
      if (!"kind".equals(entry.getKey())) {
        ordered.put(entry.getKey(), entry.getValue());
      }
    }
    try {
      return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(ordered);
    } catch (com.fasterxml.jackson.core.JsonProcessingException ex) {
      // 事件载荷都是基础类型（字符串/数字/布尔/小 Map），序列化失败只在极端脏数据下发生；
      // 兜底成一个可解析的 error 事件，绝不向流里写半个 JSON。
      return "{\"kind\":\"error\",\"message\":\"事件序列化失败\"}";
    }
  }

  /**
   * 我的会话列表（仅本人；按更新时间倒序；已过期的不返回）。
   *
   * <p>V36.1 工作区绑定批次：新增 {@code resourceType}/{@code resourceId}/{@code q}
   * 三个可选过滤参数——前端「工作区」选择器把项目映射为 {@code resourceType='project'}
   * + {@code resourceId}，历史列表据此只拉当前绑定项目的会话（服务层 4 参重载早已支持，
   * 此前端点只收 limit、过滤参数被静默丢弃）。过滤是会话级资源绑定的 AND 组合，
   * 租户 + 用户隔离永远在最前；不带参数时保持 1 参旧口径（SQL 形状与改造前一致）。
   *
   * @param limit 返回条数（1~100，默认 30）
   * @param resourceType 按资源类型过滤（可空，如 {@code project}）
   * @param resourceId 按资源 id 过滤（可空）
   * @param q 标题关键词过滤（可空）
   * @return {@code {items: [...]}}；历史关闭时 items 为空
   */
  @GetMapping("/conversations")
  public Map<String, Object> listConversations(
      @RequestParam(name = "limit", required = false) Integer limit,
      @RequestParam(name = "resourceType", required = false) String resourceType,
      @RequestParam(name = "resourceId", required = false) String resourceId,
      @RequestParam(name = "q", required = false) String q) {
    if (!conversationService.historyEnabled()) {
      // 关闭历史不是错误：返回空列表，前端据 /status 隐藏入口
      return Map.of("items", List.of());
    }
    boolean hasFilter = (resourceType != null && !resourceType.isBlank())
        || (resourceId != null && !resourceId.isBlank())
        || (q != null && !q.isBlank());
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("items", hasFilter
        ? conversationService.listConversations(limit, resourceType, resourceId, q)
        : conversationService.listConversations(limit));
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
   *
   * <p>V36 工具栏三参（全部可选，缺省行为与改造前一致）：
   * <ul>
   *   <li>{@code mode}：编排模式（{@code single}/{@code deep}）；deep 仅对白名单角色生效，
   *       续聊以会话持久化值为准；</li>
   *   <li>{@code hitl}：人机协同开关（缺省 true=确认闸门；false=安全清单动作自动确认一次，
   *       硬底线动作不受影响）；逐请求生效，不持久化；</li>
   *   <li>{@code channelId}：模型通道 id（缺省=全局默认配置）；无效/停用通道 400。</li>
   * </ul>
   */
  public record ChatRequest(
      String page, String resourceType, String resourceId, Long conversationId,
      String question, String agentId,
      String mode, Boolean hitl, String channelId) {}
}
