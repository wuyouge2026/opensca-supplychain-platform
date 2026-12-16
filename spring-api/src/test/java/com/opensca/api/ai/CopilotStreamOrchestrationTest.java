package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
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
 * SSE 流式编排（{@code chatWithEvents}）的事件契约测试：mock scanner 客户端，
 * 断言 phase / tool_call / tool_result / answer_delta / done 的**顺序与内容**，
 * 以及时间线持久化与参数掩码。
 *
 * <p>上下文如实声明：scanner 的 {@code ScannerBusinessClient} 只有阻塞式
 * {@code postMap}（无流式上游），因此 {@code answer_delta} 是**收尾一次性全文**；
 * 实时的是工具/阶段事件。工具轮的 tool_result.durationMs 是本轮 scanner 往返的真实耗时。
 */
class CopilotStreamOrchestrationTest {

  private static final String PATH = "/internal/copilot/chat";

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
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

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);

    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);

    when(scanner.postMap(eq(PATH), any())).thenAnswer(invocation -> {
      Map<String, Object> next = scripted.pollFirst();
      return next == null ? Map.of("answer", "（脚本已用尽）") : next;
    });

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    service = service(false);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private CopilotService service(boolean actionsEnabled) {
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    return new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), mock(AuditService.class), aiConfigService, json,
        conversationService, knowledge, tools, mock(CopilotActionService.class), actionsEnabled);
  }

  private List<Map<String, Object>> runStream(String question) {
    List<Map<String, Object>> events = new ArrayList<>();
    Consumer<Map<String, Object>> sink = events::add;
    service.chatWithEvents("/", "none", "", null, question, null, sink);
    return events;
  }

  private static List<String> kinds(List<Map<String, Object>> events) {
    return events.stream().map(event -> String.valueOf(event.get("kind"))).toList();
  }

  private static Map<String, Object> eventOf(List<Map<String, Object>> events, String kind) {
    return events.stream()
        .filter(event -> kind.equals(String.valueOf(event.get("kind"))))
        .findFirst()
        .orElseThrow(() -> new AssertionError("缺少 " + kind + " 事件: " + kinds(events)));
  }

  @Test
  void 无工具时按顺序发出phase_answer_delta与done() {
    scripted.add(Map.of("answer", "最终答案。", "model", "test-model"));

    List<Map<String, Object>> events = runStream("你好");

    // 契约：thinking 阶段 + answer 阶段（占位切换）+ 收尾全文 delta + done
    assertThat(kinds(events)).containsExactly(
        "phase", "phase", "answer_delta", "done");

    Map<String, Object> phase = events.get(0);
    assertThat(phase).containsEntry("phase", "thinking");
    Map<String, Object> answerPhase = events.get(1);
    assertThat(answerPhase).containsEntry("phase", "answer");

    Map<String, Object> delta = events.get(2);
    assertThat(delta).containsEntry("text", "最终答案。").containsEntry("final", true);

    Map<String, Object> done = events.get(3);
    assertThat(done)
        .containsEntry("conversationId", 5L)
        .containsEntry("model", "test-model");
    assertThat((List<?>) done.get("toolCalls")).isEmpty();
    // durationMs 是毫秒整数：mock 上游瞬间返回时同毫秒完成是合法的 0；
    // 字段存在性由上面的 Number 强转守护（null 会直接 NPE 让测试失败）
    assertThat(((Number) done.get("durationMs")).longValue()).isGreaterThanOrEqualTo(0L);
    // 编排真的跑完了（而不是只发了事件）
    assertThat(service.lastConversationId()).isEqualTo(5L);
  }

  @Test
  void 工具轮按顺序发出tool_call与tool_result并回灌再作答() {
    scripted.add(Map.of(
        "answer", "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":3}}", "model", "test-model"));
    scripted.add(Map.of("answer", "该项目共 522 条风险。", "model", "test-model"));
    when(tools.execute(eq("findings.stats"), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 522)));

    List<Map<String, Object>> events = runStream("有几个风险");

    assertThat(kinds(events)).containsExactly(
        "phase", "tool_call", "tool_result", "phase", "answer_delta", "done");

    Map<String, Object> call = eventOf(events, "tool_call");
    assertThat(call).containsEntry("tool", "findings.stats");
    assertThat(call.get("args")).isEqualTo(Map.of("projectId", 3));

    Map<String, Object> result = eventOf(events, "tool_result");
    assertThat(result)
        .containsEntry("tool", "findings.stats")
        .containsEntry("ok", true)
        .containsEntry("rows", 522);
    assertThat(((Number) result.get("durationMs")).longValue()).isGreaterThanOrEqualTo(0L);

    Map<String, Object> done = eventOf(events, "done");
    assertThat((List<?>) done.get("toolCalls")).hasSize(1);
  }

  @Test
  void 参数里的敏感键在SSE与时间线中都被掩码() {
    scripted.add(Map.of("answer",
        "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":3,"
            + "\"llm_api_key\":\"sk-live-123\",\"token\":\"tok-9\","
            + "\"secret\":\"s3cr3t\",\"password\":\"pw-1\"}}",
        "model", "test-model"));
    scripted.add(Map.of("answer", "查到了。", "model", "test-model"));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 1)));

    List<Map<String, Object>> events = runStream("带凭据也要安全");

    Map<String, Object> call = eventOf(events, "tool_call");
    assertThat(call.get("args")).isEqualTo(new LinkedHashMap<>(Map.of(
        "projectId", 3,
        "llm_api_key", "***",
        "token", "***",
        "secret", "***",
        "password", "***")));

    // 持久化的时间线摘要同样不得出现原始凭据
    ArgumentCaptor<List<Map<String, Object>>> process =
        ArgumentCaptor.forClass(List.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), eq("查到了。"), process.capture(), any());
    String summary = process.getValue().stream()
        .filter(entry -> "tool_call".equals(entry.get("kind")))
        .map(entry -> String.valueOf(entry.get("summary")))
        .findFirst()
        .orElse("");
    assertThat(summary).contains("projectId=3").contains("llm_api_key=***");
    assertThat(summary).doesNotContain("sk-live-123").doesNotContain("tok-9");
  }

  @Test
  void 时间线按条目持久化且含耗时() {
    scripted.add(Map.of(
        "answer", "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":3}}", "model", "test-model"));
    scripted.add(Map.of("answer", "该项目共 522 条风险。", "model", "test-model"));
    when(tools.execute(eq("findings.stats"), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 522)));

    runStream("有几个风险");

    ArgumentCaptor<List<Map<String, Object>>> process =
        ArgumentCaptor.forClass(List.class);
    ArgumentCaptor<Integer> duration = ArgumentCaptor.forClass(Integer.class);
    verify(conversationService).appendMessage(
        eq(5L), eq("assistant"), eq("该项目共 522 条风险。"), process.capture(), duration.capture());

    List<Map<String, Object>> entries = process.getValue();
    assertThat(entries.stream().map(entry -> entry.get("kind")))
        .containsExactly("thinking", "tool_call", "tool_result", "answer");
    for (Map<String, Object> entry : entries) {
      assertThat(entry.get("t")).asString().isNotEmpty();
    }
    Map<String, Object> toolResult = entries.get(2);
    assertThat(toolResult)
        .containsEntry("tool", "findings.stats")
        .containsEntry("ok", true)
        .containsEntry("rows", 522);
    assertThat(((Number) toolResult.get("durationMs")).longValue()).isGreaterThanOrEqualTo(0L);
    assertThat(duration.getValue()).isGreaterThanOrEqualTo(0);
    // 用户消息不携带时间线
    verify(conversationService).appendMessage(eq(5L), eq("user"), anyString(), eq(List.of()), eq(null));
  }

  @Test
  void chat与chatWithEvents的响应键与内容一致且流式多出耗时与过程() {
    // 同一脚本跑两遍：先 /chat，再流式
    for (int run = 0; run < 2; run++) {
      scripted.add(Map.of("answer", "最终答案。", "model", "test-model"));
    }
    Map<String, Object> legacy = service.chat("/", "none", "", null, "你好", null);

    List<Map<String, Object>> events = new ArrayList<>();
    Map<String, Object> streamed =
        service.chatWithEvents("/", "none", "", null, "你好", null, events::add);

    // 旧端点保持字节兼容：只有原来的键
    assertThat(legacy.keySet()).containsExactlyInAnyOrder(
        "answer", "model", "contextSummary", "toolCalls", "conversationId");
    for (String key : List.of("answer", "model", "contextSummary", "toolCalls", "conversationId")) {
      assertThat(streamed.get(key)).as(key).isEqualTo(legacy.get(key));
    }
    // 流式响应多出的只有这两个键
    assertThat(streamed.keySet()).containsExactlyInAnyOrder(
        "answer", "model", "contextSummary", "toolCalls", "conversationId",
        "durationMs", "process");
    assertThat(((Number) streamed.get("durationMs")).longValue()).isGreaterThanOrEqualTo(0L);
    assertThat((List<?>) streamed.get("process")).isNotEmpty();
    assertThat(events).isNotEmpty();
  }

  @Test
  void 时间线封顶保留最新200条() {
    List<Map<String, Object>> oversized = new ArrayList<>();
    for (int i = 0; i < 250; i++) {
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("t", "2026-12-16T00:00:00Z");
      entry.put("kind", "tool_result");
      entry.put("summary", "e" + i);
      oversized.add(entry);
    }

    List<Map<String, Object>> capped = CopilotService.capTimeline(oversized);

    assertThat(capped).hasSize(200);
    assertThat(capped.get(0).get("summary")).isEqualTo("e50");
    assertThat(capped.get(199).get("summary")).isEqualTo("e249");
    // 不改变原列表
    assertThat(oversized).hasSize(250);
  }

  @Test
  void 空回答兜底与异常照常走编排并发出answer_delta() {
    // 工具一直被要求，但轮数封顶后给兜底答案：答案仍以一个 final delta 发出
    for (int i = 0; i < 4; i++) {
      scripted.add(Map.of("answer", "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":1}}"));
    }
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 1)));

    List<Map<String, Object>> events = runStream("一直要数据");

    assertThat(eventOf(events, "answer_delta").get("text")).asString().isNotBlank();
    assertThat(kinds(events)).endsWith("done");
  }
}
