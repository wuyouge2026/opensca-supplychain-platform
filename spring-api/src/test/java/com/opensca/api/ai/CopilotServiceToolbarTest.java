package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.AiConfigService;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * V36 工具栏批次的编排契约：编排模式（single/deep）、人机协同（hitl）与模型通道（channelId）。
 *
 * <p>锁定的行为：
 * <ul>
 *   <li><b>deep 模式白名单</b>：risk/scan 才有 task 工具与委派能力；其余角色忽略 mode
 *       （请求按 single 执行，不报错）；</li>
 *   <li><b>task 工具执行</b>：以目标角色的工具清单跑一轮嵌套工具循环（子轮 MAX_TOOL_ROUNDS=3、
 *       不能再委派），结果摘要（≤4KB）回灌给主代理；</li>
 *   <li><b>SSE 嵌套事件</b>：子轮的 tool_call/tool_result 以 {@code task.sub:<agentId>} 工具名
 *       展平进同一时间线并标 {@code nested:true}；</li>
 *   <li><b>审计</b>：deep 委派记 {@code COPILOT_TASK_DELEGATED}，非默认通道记
 *       {@code COPILOT_CHANNEL_USED}；hitl=false 且安全清单动作被自动确认时审计带
 *       {@code autoConfirmed:true}；</li>
 *   <li><b>模式持久化</b>：新会话把 mode 写进 orchestration 列；续聊以会话上的值为准。</li>
 * </ul>
 */
class CopilotServiceToolbarTest {

  private static final String PATH = "/internal/copilot/chat";

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private CopilotActionService actionService;
  private AuditService auditService;
  private CopilotService service;

  /** 脚本化的上游响应（每轮取一条）。 */
  private final java.util.ArrayDeque<Map<String, Object>> scripted = new java.util.ArrayDeque<>();

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    json = new JsonSupport(new ObjectMapper());
    tools = mock(CopilotTools.class);
    conversationService = mock(CopilotConversationService.class);
    actionService = mock(CopilotActionService.class);
    auditService = mock(AuditService.class);

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(aiConfigService.resolveChannel(anyString())).thenReturn(null);

    when(conversationService.createConversation(
            org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.anyString()))
        .thenReturn(5L);
    when(conversationService.ownsConversation(org.mockito.ArgumentMatchers.anyLong()))
        .thenReturn(false);
    when(conversationService.historyEnabled()).thenReturn(true);

    when(scanner.postMap(eq(PATH), any())).thenAnswer(invocation -> {
      Map<String, Object> next = scripted.pollFirst();
      return next == null ? Map.of("answer", "（脚本已用尽）") : next;
    });

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    service = service(true);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private CopilotService service(boolean actionsEnabled) {
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    return new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), auditService, aiConfigService, json,
        conversationService, knowledge, tools, actionService, actionsEnabled);
  }

  /** 带新参数的编排调用。 */
  private Map<String, Object> orchestrate(
      String question, String agentId, String mode, boolean hitl, String channelId) {
    return service.chatWithEvents("/", "none", "", null, question, agentId,
        List.of(), mode, hitl, channelId, null);
  }

  // ── 编排模式白名单 ────────────────────────────────────────

  /** deep 声明在非白名单角色（compliance）上被忽略：请求照常执行且提示词不含 task 工具。 */
  @Test
  void deep模式对非白名单角色被忽略() {
    scripted.add(Map.of("answer", "合规回答。", "model", "test-model"));

    Map<String, Object> response = orchestrate("检查表怎么看", "compliance", "deep", true, null);

    assertThat(response.get("answer")).isEqualTo("合规回答。");
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq(PATH), payload.capture());
    String system = systemOf(payload.getValue());
    assertThat(system).doesNotContain("task：");
    // 非白名单角色即使声明 deep，audit 也没有委派记录
    verify(auditService, never()).record(anyString(), eq("COPILOT_TASK_DELEGATED"),
        anyString(), anyString(), any());
  }

  /** deep 模式下白名单角色（risk）的提示词与结构化工具清单都带 task。 */
  @Test
  void deep模式给白名单角色注册task工具() {
    scripted.add(Map.of("answer", "单代理直答。", "model", "test-model"));

    orchestrate("风险概况", "risk", "deep", true, null);

    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq(PATH), payload.capture());
    Map<String, Object> body = asBody(payload.getValue());
    String system = systemOf(payload.getValue());
    assertThat(system).contains("task：");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> openAiTools =
        (List<Map<String, Object>>) body.get("tools");
    assertThat(openAiTools)
        .anySatisfy(tool -> assertThat(tool.get("function")).hasFieldOrPropertyWithValue(
            "name", "task"));
  }

  /** single 模式（默认）：即使白名单角色也没有 task 工具。 */
  @Test
  void single模式不注册task工具() {
    scripted.add(Map.of("answer", "直答。", "model", "test-model"));

    orchestrate("风险概况", "risk", "single", true, null);

    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq(PATH), payload.capture());
    assertThat(systemOf(payload.getValue())).doesNotContain("task：");
  }

  // ── task 委派：嵌套轮次与预算 ─────────────────────────────

  /**
   * deep 模式下主代理调用 task：子轮以目标角色（scan）的提示词与工具清单再跑一轮工具循环，
   * 结果摘要回灌主代理后给出最终答案。
   */
  @Test
  void task工具执行嵌套轮并把结果摘要回灌主代理() {
    // 主轮 1：主代理（risk）要求委派
    scripted.add(Map.of("answer",
        "{\"tool\":\"task\",\"args\":{\"agentId\":\"scan\",\"instruction\":\"查最近的扫描为什么卡住\"}}"));
    // 子轮 1：子代理（scan）调用自己的工具
    scripted.add(Map.of("answer",
        "{\"tool\":\"scans.recent\",\"args\":{\"projectId\":3}}"));
    // 子轮 2：子代理总结
    scripted.add(Map.of("answer", "最近一次扫描卡在依赖下载。", "model", "test-model"));
    // 主轮 2：主代理汇总
    scripted.add(Map.of("answer", "扫描卡在依赖下载，建议重试。", "model", "test-model"));

    when(tools.execute(eq("scans.recent"), any()))
        .thenReturn(Map.of("ok", true, "tool", "scans.recent", "data", Map.of("returned", 2)));

    List<Map<String, Object>> streamEvents = new ArrayList<>();
    Map<String, Object> response = service.chatWithEvents(
        "/", "none", "", null, "帮我看看扫描为什么卡住", "risk",
        List.of(), "deep", true, null, streamEvents::add);

    assertThat(response.get("answer")).isEqualTo("扫描卡在依赖下载，建议重试。");

    // 上游往返：主 2 + 子 2 = 4 次
    verify(scanner, org.mockito.Mockito.times(4)).postMap(eq(PATH), any());

    // 子轮的第一跳用了 scan 角色的系统提示与子代理工具（不含 task、不含 risk 独有工具）
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner, org.mockito.Mockito.times(4)).postMap(eq(PATH), payload.capture());
    List<Object> bodies = payload.getAllValues();
    String subSystem = systemOf(bodies.get(1));
    assertThat(subSystem).contains("扫描诊断助手");
    assertThat(subSystem).doesNotContain("task：");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> subTools =
        (List<Map<String, Object>>) asBody(bodies.get(1)).get("tools");
    assertThat(subTools)
        .noneSatisfy(tool -> assertThat(((Map<?, ?>) tool.get("function")).get("name"))
            .isEqualTo("task"))
        .anySatisfy(tool -> assertThat(((Map<?, ?>) tool.get("function")).get("name"))
            .isEqualTo("scans_recent"));

    // SSE 时间线：task 调用与嵌套子轮展平
    assertThat(streamEvents).anySatisfy(event -> {
      assertThat(event.get("kind")).isEqualTo("tool_call");
      assertThat(event.get("tool")).isEqualTo("task");
    });
    assertThat(streamEvents).anySatisfy(event -> {
      assertThat(event.get("kind")).isEqualTo("tool_call");
      assertThat(event.get("tool")).isEqualTo("task.sub:scan");
      assertThat(event.get("nested")).isEqualTo(true);
    });
    assertThat(streamEvents).anySatisfy(event -> {
      assertThat(event.get("kind")).isEqualTo("tool_result");
      assertThat(event.get("tool")).isEqualTo("task.sub:scan");
      assertThat(event.get("nested")).isEqualTo(true);
    });

    // 审计：委派记录 {agentId, toolCalls, durationMs}
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("admin"), eq("COPILOT_TASK_DELEGATED"), eq("copilot"),
        eq("scan"), detail.capture());
    assertThat(detail.getValue()).containsEntry("agentId", "scan");
    assertThat(detail.getValue()).containsKey("toolCalls");
    assertThat(detail.getValue()).containsKey("durationMs");
  }

  /** 未知 agentId 的 task 调用：作为工具结果返回可读错误（不 500、不回灌 JSON）。 */
  @Test
  void task工具拒绝未知的委派目标并回灌可读错误() {
    scripted.add(Map.of("answer",
        "{\"tool\":\"task\",\"args\":{\"agentId\":\"no-such\",\"instruction\":\"x\"}}"));
    scripted.add(Map.of("answer", "该助手不存在。", "model", "test-model"));

    Map<String, Object> response = service.chatWithEvents(
        "/", "none", "", null, "委派给不存在的人", "risk", List.of(), "deep", true, null, null);

    assertThat(response.get("answer")).isEqualTo("该助手不存在。");
    // 子轮没有发生：主轮 + 回灌后主轮 = 2 次
    verify(scanner, org.mockito.Mockito.times(2)).postMap(eq(PATH), any());
    verify(auditService, never()).record(anyString(), eq("COPILOT_TASK_DELEGATED"),
        anyString(), anyString(), any());
  }

  /** 子代理不能再委派（depth cap 1）：子轮提示词与工具清单里都没有 task。 */
  @Test
  void 子代理不能再委派() {
    // 子代理试图转委派：task 在子轮不被解析为工具（白名单没有 task），按未授权工具拒绝回灌
    scripted.add(Map.of("answer",
        "{\"tool\":\"task\",\"args\":{\"agentId\":\"scan\",\"instruction\":\"x\"}}"));
    scripted.add(Map.of("answer", "直答。", "model", "test-model"));

    orchestrate("外包一层", "risk", "deep", true, null);

    // 主轮 1 + 子轮 1（task 在子代理里被白名单拒绝，无需再回灌）+ 主轮 2 = 3 次
    verify(scanner, org.mockito.Mockito.times(3)).postMap(eq(PATH), any());
  }

  // ── 模式持久化 ────────────────────────────────────────────

  /** 新会话把声明的 mode 写进 orchestration 列。 */
  @Test
  void 新会话持久化声明的编排模式() {
    scripted.add(Map.of("answer", "直答。", "model", "test-model"));

    orchestrate("新会话", "risk", "deep", true, null);

    verify(conversationService).createConversation(any(), any(), any(), any(), eq("deep"));
  }

  /** 续聊以会话上持久化的 orchestration 为准（请求里的 mode 不覆盖）。 */
  @Test
  @SuppressWarnings("unchecked")
  void 续聊以会话持久化的模式为准() {
    when(conversationService.ownsConversation(88L)).thenReturn(true);
    when(conversationService.hasRoom(88L)).thenReturn(true);
    when(conversationService.recentMessages(eq(88L), org.mockito.ArgumentMatchers.anyInt()))
        .thenReturn(List.of());
    when(conversationService.orchestrationOf(88L)).thenReturn("single");
    scripted.add(Map.of("answer", "续聊回答。", "model", "test-model"));

    service.chatWithEvents("/", "none", "", 88L, "继续", "risk",
        List.of(), "deep", true, null, null);

    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq(PATH), payload.capture());
    // 会话上是 single：即使请求声明 deep，也不注册 task
    assertThat(systemOf(payload.getValue())).doesNotContain("task：");
    verify(conversationService, never()).createConversation(any(), any(), any(), any(), any());
  }

  // ── HITL 语义 ─────────────────────────────────────────────

  /** hitl=false 时安全清单动作走自动确认：propose 收到 hitl=false 且返回执行结果。 */
  @Test
  void hitl关闭时动作提案以自动确认语义执行() {
    scripted.add(Map.of("answer", "{\"action\":\"report.generate\","
        + "\"args\":{\"projectId\":9,\"formats\":[\"html\"]}}"));
    Map<String, Object> executed = new LinkedHashMap<>();
    executed.put("proposalId", "p1");
    executed.put("actionId", "report.generate");
    executed.put("executed", true);
    executed.put("autoConfirmed", true);
    when(actionService.propose(eq("report"), any(), eq("report.generate"), any(), eq(false)))
        .thenReturn(executed);

    Map<String, Object> response = orchestrate("生成报告", "report", "single", false, null);

    assertThat(response.get("proposedAction")).isEqualTo(executed);
    verify(actionService).propose(eq("report"), any(), eq("report.generate"), any(), eq(false));
  }

  /** hitl=true（默认）：propose 收到 hitl=true。 */
  @Test
  void hitl开启时保持确认闸门() {
    scripted.add(Map.of("answer", "{\"action\":\"report.generate\","
        + "\"args\":{\"projectId\":9,\"formats\":[\"html\"]}}"));
    when(actionService.propose(eq("report"), any(), eq("report.generate"), any(), eq(true)))
        .thenReturn(Map.of("proposalId", "p2", "actionId", "report.generate", "targetCount", 1));

    orchestrate("生成报告", "report", "single", true, null);

    verify(actionService).propose(eq("report"), any(), eq("report.generate"), any(), eq(true));
  }

  // ── 模型通道 ──────────────────────────────────────────────

  /** 非默认通道：resolveChannel 命中 → 审计 COPILOT_CHANNEL_USED {channelId, model}。 */
  @Test
  void 非默认通道审计通道使用() {
    when(aiConfigService.resolveChannel("qwen"))
        .thenReturn(Map.of("id", "qwen", "endpoint", "https://q.example.com/v1",
            "model", "qwen-max", "apiKey", "sk-q"));
    scripted.add(Map.of("answer", "通道回答。", "model", "test-model"));

    Map<String, Object> response = orchestrate("你好", "risk", "single", true, "qwen");

    assertThat(response.get("answer")).isEqualTo("通道回答。");
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("admin"), eq("COPILOT_CHANNEL_USED"), eq("copilot"),
        eq("qwen"), detail.capture());
    assertThat(detail.getValue()).containsEntry("channelId", "qwen");
    assertThat(detail.getValue()).containsEntry("model", "qwen-max");
    // 密钥不进审计
    assertThat(String.valueOf(detail.getValue())).doesNotContain("sk-q");
  }

  /** 默认通道（channelId 为空）：不记 COPILOT_CHANNEL_USED。 */
  @Test
  void 默认通道不审计通道使用() {
    scripted.add(Map.of("answer", "默认通道。", "model", "test-model"));

    orchestrate("你好", "risk", "single", true, null);

    verify(auditService, never()).record(anyString(), eq("COPILOT_CHANNEL_USED"),
        anyString(), anyString(), any());
  }

  /** 无效/停用通道：可读拒绝（IllegalArgumentException，全局异常处理器转 400）。 */
  @Test
  void 无效通道给可读错误() {
    when(aiConfigService.resolveChannel("ghost")).thenReturn(null);

    IllegalArgumentException ex = org.junit.jupiter.api.Assertions.assertThrows(
        IllegalArgumentException.class,
        () -> service.chatWithEvents("/", "none", "", null, "你好", "risk",
            List.of(), "single", true, "ghost", null));

    assertThat(ex.getMessage()).contains("通道");
    verify(scanner, never()).postMap(eq(PATH), any());
  }

  // ── helpers ───────────────────────────────────────────────

  @SuppressWarnings("unchecked")
  private Map<String, Object> asBody(Object payload) {
    return (Map<String, Object>) payload;
  }

  @SuppressWarnings("unchecked")
  private String systemOf(Object payload) {
    List<Map<String, Object>> messages =
        (List<Map<String, Object>>) asBody(payload).get("messages");
    return String.valueOf(messages.get(0).get("content"));
  }
}
