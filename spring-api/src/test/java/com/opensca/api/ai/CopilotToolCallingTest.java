package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 结构化 tool calling（OpenAI 兼容）在 Spring 侧的对话循环契约。
 *
 * <p>契约来源：scanner 的 {@code /api/internal/copilot/chat}（见
 * {@code docs/superpowers/specs/2026-12-14-tool-calling-scanner-report.md}）。四条硬约束，
 * 任何一条破了都是**整轮 400/502**，而不是「答案差一点」：
 * <ol>
 *   <li>响应里的 {@code toolCalls[].name} 是**线上名**（{@code findings_stats}），必须
 *       {@link CopilotToolNames#fromWire} 还原成点号名才能命中白名单与动作注册表；</li>
 *   <li>每一轮请求都必须带 {@code tools}——{@code role:"tool"} 的合法性由「本轮带 tools」决定；</li>
 *   <li>单请求最多 12 条消息，超出 400；</li>
 *   <li>单条消息最多 20000 字符，工具结果也算——超了 400。</li>
 * </ol>
 *
 * <p>分派规则与文本协议**完全一致**：名字还原后命中动作注册表 → 动作提案（终态）；
 * 否则 → 白名单校验后执行工具。未知名字绝不执行、更没有默认动作可回退。
 *
 * <p>纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文。{@link JsonSupport} 用真实实例：
 * {@code arguments} 是 JSON 字符串，解析它正是被测行为。
 */
class CopilotToolCallingTest {

  private static final String PATH = "/internal/copilot/chat";

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private CopilotActionService actionService;

  /** 真正发给 scanner 的请求体（按发送顺序）。 */
  private final List<Map<String, Object>> requests = new ArrayList<>();

  /** 脚本化的上游响应（每轮取一条）。 */
  private final Deque<Map<String, Object>> scripted = new ArrayDeque<>();

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    json = new JsonSupport(new ObjectMapper());
    tools = mock(CopilotTools.class);
    conversationService = mock(CopilotConversationService.class);
    actionService = mock(CopilotActionService.class);

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);

    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);

    // 记录每一轮真正发出的请求体，再按脚本返回上游响应：契约断言只能看真正发出去的东西
    when(scanner.postMap(eq(PATH), any())).thenAnswer(invocation -> {
      @SuppressWarnings("unchecked")
      Map<String, Object> body = (Map<String, Object>) invocation.getArgument(1);
      requests.add(body);
      Map<String, Object> next = scripted.pollFirst();
      return next == null ? Map.of("answer", "（脚本已用尽）") : next;
    });

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private static CopilotService service(
      ScannerBusinessClient scanner,
      AiConfigService aiConfigService,
      JsonSupport json,
      CopilotConversationService conversationService,
      CopilotTools tools,
      CopilotActionService actionService,
      boolean actionsEnabled) {
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    return new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), mock(AuditService.class), aiConfigService, json,
        conversationService, knowledge, tools, actionService, actionsEnabled);
  }

  /** 默认：写动作开关开启（与服务端默认一致）。 */
  private CopilotService service() {
    return service(true);
  }

  private CopilotService service(boolean actionsEnabled) {
    return service(scanner, aiConfigService, json, conversationService, tools, actionService,
        actionsEnabled);
  }

  // ── 脚本与请求体贴片 ────────────────────────────────────────────────

  @SafeVarargs
  private final void script(Map<String, Object>... responses) {
    scripted.addAll(List.of(responses));
  }

  private static Map<String, Object> answer(String text) {
    return Map.of("answer", text, "model", "qwen4", "toolCalls", List.of());
  }

  @SafeVarargs
  private static Map<String, Object> toolCalls(
      String text, Map<String, Object>... calls) {
    return Map.of("answer", text, "model", "qwen4", "toolCalls", List.of(calls));
  }

  /** 一条线上工具调用（{@code arguments} 是 JSON 字符串，与 OpenAI 一致）。 */
  private static Map<String, Object> call(String id, String wireName, String arguments) {
    return Map.of("id", id, "name", wireName, "arguments", arguments);
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> messages(Map<String, Object> request) {
    return (List<Map<String, Object>>) request.get("messages");
  }

  private static List<Map<String, Object>> messagesByRole(
      Map<String, Object> request, String role) {
    return messages(request).stream()
        .filter(message -> role.equals(message.get("role")))
        .toList();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> toolCallsOf(Map<String, Object> message) {
    Object raw = message.get("tool_calls");
    return raw instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
  }

  private static Map<String, Object> proposal() {
    Map<String, Object> proposal = new LinkedHashMap<>();
    proposal.put("proposalId", "p-tc");
    proposal.put("actionId", "finding.review");
    proposal.put("actionName", "风险复核");
    proposal.put("targetCount", 3);
    proposal.put("projectName", "ft-01");
    proposal.put("preview", List.of(Map.of("findingId", 7L, "severity", "high")));
    proposal.put("expiresAt", "2026-12-14T18:00:00Z");
    return proposal;
  }

  private static List<Map<String, String>> history(int size) {
    List<Map<String, String>> history = new ArrayList<>();
    for (int i = 1; i <= size; i++) {
      history.add(Map.of("role", i % 2 == 1 ? "user" : "assistant", "content", "历史消息 " + i));
    }
    return history;
  }

  /**
   * 断言 assistant.tool_calls 的 id 序列与 role:tool 的 tool_call_id 序列严格配对。
   *
   * <p>scanner 对 inbound 的配对是**严格**的：漏一条、错一位都会被上游拒绝。这里按发送顺序
   * 摊平所有调用 id，要求与工具结果里的 tool_call_id 一一对应且同序。
   */
  private static void assertPaired(Map<String, Object> request, List<String> expectedIds) {
    List<String> callIds = new ArrayList<>();
    for (Map<String, Object> assistant : messagesByRole(request, "assistant")) {
      for (Map<String, Object> call : toolCallsOf(assistant)) {
        callIds.add(String.valueOf(call.get("id")));
      }
    }
    List<String> resultIds = messagesByRole(request, "tool").stream()
        .map(message -> String.valueOf(message.get("tool_call_id")))
        .toList();
    assertThat(resultIds).as("tool_call_id 必须与 assistant.tool_calls 的 id 同序一一配对")
        .isEqualTo(callIds);
    assertThat(callIds).as("配对 id 与预期一致").containsExactlyElementsOf(expectedIds);
  }

  // ── 1. toolCalls → 工具执行 + 标准回灌 ─────────────────────────────

  @Test
  void 结构化工具调用被执行并按标准形态回灌() {
    script(
        toolCalls("", call("call_1", "findings_stats", "{\"projectId\": 55}")),
        answer("该项目的风险共 2 条。"));
    when(tools.execute(eq("findings.stats"), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("returned", 2)));

    Map<String, Object> response =
        service().chat("/", "none", "", null, "55 号项目有几条风险");

    assertThat(response.get("answer")).isEqualTo("该项目的风险共 2 条。");

    // 线上名 must be mapped back：直接把 findings_stats 传下去会永远匹配不上白名单
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(tools).execute(eq("findings.stats"), args.capture());
    assertThat(args.getValue()).containsEntry("projectId", 55L);

    assertThat(requests).as("纯工具调用轮次（answer 为空串）不能被当成空回答而终止").hasSize(2);
    assertThat(requests).allSatisfy(request -> assertThat(request)
        .as("每一轮都必须带 tools，否则 scanner 会因 role:tool 缺少 tools 返回 400")
        .containsKey("tools"));
    assertThat(requests.get(0)).containsEntry("tool_choice", "auto");
    assertThat(json.write(requests.get(0).get("tools")).length())
        .as("scanner 对工具定义另有 20000 字符上限（MAX_TOOLS_CHARS）")
        .isLessThan(20_000);

    Map<String, Object> second = requests.get(1);
    Map<String, Object> assistant = messagesByRole(second, "assistant").get(0);
    Map<String, Object> echoed = toolCallsOf(assistant).get(0);
    assertThat(echoed.get("id")).isEqualTo("call_1");
    assertThat(echoed).containsEntry("type", "function");
    assertThat(((Map<?, ?>) echoed.get("function")).get("name"))
        .as("回灌的是线上名（scanner 会按它校验 function.name）")
        .isEqualTo("findings_stats");
    assertThat(((Map<?, ?>) echoed.get("function")).get("arguments"))
        .as("arguments 必须仍是 JSON 字符串（scanner 严格校验类型）")
        .isEqualTo("{\"projectId\": 55}");

    Map<String, Object> toolMessage = messagesByRole(second, "tool").get(0);
    assertThat(toolMessage).containsEntry("tool_call_id", "call_1");
    assertThat(json.readMap(String.valueOf(toolMessage.get("content"))))
        .as("工具结果按 JSON 回灌，模型才能读懂").containsEntry("ok", true);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> trace = (List<Map<String, Object>>) response.get("toolCalls");
    assertThat(trace).hasSize(1);
    assertThat(trace.get(0)).containsEntry("tool", "findings.stats");
  }

  // ── 2. toolCalls → 动作提案（终态）─────────────────────────────────

  @Test
  void 结构化动作调用变成提案且是终态() {
    when(actionService.propose(eq("remediation"), eq(5L), eq("finding.review"), anyMap(), org.mockito.ArgumentMatchers.eq(true)))
        .thenReturn(proposal());
    script(toolCalls("", call("call_9", "finding_review",
        "{\"projectKeyword\":\"ft-01\",\"status\":\"FIXED\"}")));

    Map<String, Object> response =
        service().chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertThat(response.get("proposedAction")).isNotNull();
    String answer = String.valueOf(response.get("answer"));
    assertThat(answer).as("回答是服务端文案，不是模型原始参数").doesNotContain("{");
    assertThat(answer).contains("风险复核").contains("请确认后执行");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(actionService).propose(eq("remediation"), eq(5L), eq("finding.review"), args.capture(), org.mockito.ArgumentMatchers.eq(true));
    assertThat(args.getValue()).containsEntry("projectKeyword", "ft-01");
    assertThat(args.getValue()).containsEntry("status", "FIXED");

    verify(tools, never()).execute(anyString(), any());
    assertThat(requests).as("动作是终态：提案后不再多问一轮模型").hasSize(1);
    assertThat(String.valueOf(requests.get(0).get("tools")))
        .as("动作必须以 tools 形态下发，否则模型发不出这个调用")
        .contains("finding_review");
  }

  // ── 3. 多轮循环：tool → tool → answer ─────────────────────────────

  @Test
  void 多轮工具调用按tool_call_id配对() {
    script(
        toolCalls("", call("call_a", "projects_search", "{\"keyword\":\"ft-01\"}")),
        toolCalls("", call("call_b", "findings_stats", "{\"projectId\": 7}")),
        answer("7 号项目共 3 条风险。"));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "x", "data", Map.of("returned", 1)));

    Map<String, Object> response = service().chat("/", "none", "", null, "ft-01 有几条风险");

    assertThat(response.get("answer")).isEqualTo("7 号项目共 3 条风险。");
    assertThat(requests).hasSize(3);
    assertThat(requests).allSatisfy(request -> assertThat(request).containsKey("tools"));

    assertPaired(requests.get(1), List.of("call_a"));
    assertPaired(requests.get(2), List.of("call_a", "call_b"));
    assertThat(messagesByRole(requests.get(2), "tool")).hasSize(2);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> trace = (List<Map<String, Object>>) response.get("toolCalls");
    assertThat(trace).extracting(row -> row.get("tool"))
        .containsExactly("projects.search", "findings.stats");
  }

  // ── 4. scanner 的 12 条消息上限 ────────────────────────────────────

  /**
   * 历史塞满 + 每轮多调用时，循环必须**先裁剪最老的历史**，再在放不下时收尾——
   * 绝不能发出必然 400 的 13 条消息请求。
   */
  @Test
  void 消息条数始终不越scanner上限且循环会收敛() {
    when(conversationService.ownsConversation(5L)).thenReturn(true);
    when(conversationService.hasRoom(5L)).thenReturn(true);
    when(conversationService.recentMessages(eq(5L), eq(8))).thenReturn(history(8));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("returned", 1)));
    for (int round = 0; round < 5; round++) {
      script(toolCalls("",
          call("c" + round + "_1", "findings_stats", "{\"projectId\":1}"),
          call("c" + round + "_2", "findings_stats", "{\"projectId\":2}"),
          call("c" + round + "_3", "findings_stats", "{\"projectId\":3}")));
    }

    Map<String, Object> response = service().chat("/", "none", "", 5L, "所有项目的风险");

    assertThat(requests).allSatisfy(request -> assertThat(messages(request).size())
        .as("单请求消息条数必须留在 scanner 的 12 条上限之内（并留出余量）")
        .isLessThanOrEqualTo(10));
    assertThat(requests).allSatisfy(request -> messages(request).forEach(message ->
        assertThat(String.valueOf(message.get("content")).length())
            .as("单条消息（含工具结果）不得超过 scanner 的 20000 字符上限")
            .isLessThan(20_000)));
    assertThat(requests.size()).as("被上限截断前至少发出了首轮与一轮回灌").isGreaterThan(1);
    assertThat(String.valueOf(response.get("answer")))
        .as("被上限截断时也必须给用户一句可读的说明，而不是空答案")
        .isNotBlank();
  }

  // ── 5. 单条 20000 字符上限：截断可见且仍是合法 JSON ────────────────

  @Test
  void 超大工具结果被截断且仍是合法JSON() {
    script(toolCalls("", call("call_big", "assets_list", "{}")), answer("数据太大，已缩小范围。"));
    when(tools.execute(anyString(), any())).thenReturn(
        Map.of("ok", true, "tool", "assets.list", "data", Map.of("blob", "x".repeat(30_000))));

    service().chat("/", "none", "", null, "列出全部资产", "asset");

    String content = String.valueOf(messagesByRole(requests.get(1), "tool").get(0).get("content"));
    assertThat(content.length())
        .as("工具结果正文超过 scanner 的 20000 字符上限会让整轮 400")
        .isLessThan(20_000);
    assertThat(content.length()).isLessThanOrEqualTo(CopilotService.MAX_TOOL_CONTENT_CHARS);

    Map<String, Object> parsed = json.readMap(content);
    assertThat(parsed).as("截断必须留下可见标记，而不是把模型蒙在鼓里").containsEntry("truncated", true);
    assertThat(String.valueOf(parsed.get("note"))).contains("缩小");
    assertThat(parsed).as("结果被截断时 ok 依然如实取原值").containsEntry("ok", true);
  }

  // ── 6. toolCalls 为空 → 回退文本协议 ──────────────────────────────

  @Test
  void toolCalls为空时回退到文本解析() {
    script(
        answer("{\"tool\":\"findings.stats\",\"args\":{\"projectId\":3}}"),
        answer("共 7 条。"));
    when(tools.execute(eq("findings.stats"), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("returned", 7)));

    Map<String, Object> response = service().chat("/", "none", "", null, "有几个风险");

    assertThat(response.get("answer")).isEqualTo("共 7 条。");
    verify(tools).execute(eq("findings.stats"), any());
    assertThat(requests).hasSize(2);
    assertThat(requests).allSatisfy(request -> assertThat(request).containsKey("tools"));
  }

  // ── 7. 未知线上名：不执行任何东西 ────────────────────────────────

  @Test
  void 未知线上名被拒绝且不执行任何工具() {
    script(
        toolCalls("",
            call("c1", "findings_delete", "{}"),
            call("c2", "findings stats!!", "{}")),
        answer("这个操作做不了。"));
    Map<String, Object> response = service().chat("/", "none", "", null, "删掉所有风险");

    verify(tools, never()).execute(anyString(), any());
    assertThat(response.get("answer")).isEqualTo("这个操作做不了。");

    List<Map<String, Object>> results = messagesByRole(requests.get(1), "tool");
    assertThat(results).as("每个未知调用都要有一条结果回灌，模型才知道自己错了").hasSize(2);
    assertThat(String.valueOf(results.get(0).get("content")))
        .as("还原后的点号名要出现在错误里（模型据此纠正）").contains("findings.delete");
    assertThat(String.valueOf(results.get(1).get("content")))
        .as("完全不合规范的名字要明说不合法").contains("不合法");
  }

  // ── 8. 写动作开关关闭：不提案、不执行、不把动作下发给模型 ────────────

  @Test
  void 关闭动作开关时结构化动作调用既不提案也不执行() {
    script(
        toolCalls("", call("c1", "finding_review",
            "{\"projectKeyword\":\"ft-01\",\"status\":\"FIXED\"}")),
        answer("我做不了这个操作。"));

    Map<String, Object> response =
        service(false).chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    verify(actionService, never()).propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
    verify(tools, never()).execute(anyString(), any());
    assertThat(response).doesNotContainKey("proposedAction");
    assertThat(response.get("answer")).isEqualTo("我做不了这个操作。");
    assertThat(String.valueOf(requests.get(0).get("tools")))
        .as("开关关闭时不得把写动作当工具下发给模型")
        .doesNotContain("finding_review");
  }

  // ── 9. 提示词：主指令换成函数调用，JSON 只留兜底一句 ────────────────

  @Test
  void 结构化模式下提示词改教函数调用并只保留一句JSON兜底() {
    script(answer("好的。"));
    service().chat("/", "none", "", null, "你好", "remediation");

    String system = String.valueOf(messages(requests.get(0)).get(0).get("content"));
    assertThat(system).as("有 tools 时应教模型直接用函数调用").contains("函数调用");
    assertThat(system).as("不支持 tools 的网关需要一句兜底").contains("兜底");
    assertThat(system)
        .as("不能再把「只输出一个 JSON」当作主指令——那正是产出畸形输出的原因")
        .doesNotContain("**只输出一个 JSON**");
    assertThat(system).as("兜底形态仍需可被模型复述出来").contains("只输出一个 JSON");
  }
}
