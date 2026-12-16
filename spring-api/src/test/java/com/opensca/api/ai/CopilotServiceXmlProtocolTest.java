package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * XML 形态函数调用的兼容层（Qwen4 间歇输出 {@code <tool_call><function=...>}）。
 *
 * <p>线上症状：同一个会话里模型时而输出 JSON、时而输出 XML；XML 那轮
 * {@code toolCalls} 为空、{@code proposedAction} 缺失，原始 XML 被当回答返回并落进历史。
 *
 * <p>锁定的契约：
 * <ul>
 *   <li>XML 信封整段就是调用 → 工具/动作照常执行，参数按真实类型还原（整数、布尔、嵌入 JSON）；</li>
 *   <li>按<b>名字</b>决定 tool / action：{@code CopilotActionRegistry.find(NAME)} 命中即动作；</li>
 *   <li>反误判不变：回答里只是<b>提到</b> XML 标签或内嵌一段 JSON 示例，仍不是调用；</li>
 *   <li>JSON 路径逐字节不变（同一套用例里并存验证）；</li>
 *   <li>同一会话混合两种格式（第 1 轮 JSON、第 2 轮 XML）两轮都能执行。</li>
 * </ul>
 *
 * <p>纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文；{@link JsonSupport} 用真实实例——
 * 嵌入 JSON 的类型还原正是被测行为，mock 掉它就让断言失去意义。
 */
class CopilotServiceXmlProtocolTest {

  /** 与线上快照一致的 XML 工具调用（值两侧带换行，模拟模型的真实排版）。 */
  private static final String XML_TOOL_CALL =
      """
      <tool_call>
      <function=findings.stats>
      <parameter=projectId>
      55
      </parameter>
      <parameter=severity>
      high
      </parameter>
      </function>
      </tool_call>
      """;

  private static final String XML_ACTION_CALL =
      """
      <tool_call>
      <function=finding.review>
      <parameter=projectKeyword>ft-01</parameter>
      <parameter=status>FIXED</parameter>
      </function>
      </tool_call>
      """;

  /** findingIds 必须是真数组：执行侧的冻结参数自检只认 JSON 数字数组。 */
  private static final String XML_ACTION_WITH_FINDING_IDS =
      """
      <function=finding.review>
      <parameter=projectId>55</parameter>
      <parameter=findingIds>[7,8]</parameter>
      <parameter=status>FIXED</parameter>
      </function>
      """;

  private static final String JSON_TOOL_CALL =
      "{\"tool\":\"projects.search\",\"args\":{\"keyword\":\"G14-Probe-Misconfig\"}}";

  private ScannerBusinessClient scanner;
  private AuditService auditService;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private CopilotActionService actionService;
  private CopilotService service;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    auditService = mock(AuditService.class);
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

    // 知识库走打包默认（mock 的 JdbcTemplate 默认返回空列表 → source=packaged）
    CopilotKnowledge knowledge = new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    service = new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), auditService, aiConfigService, json, conversationService,
        knowledge, tools, actionService, true);

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> toolCalls(Map<String, Object> response) {
    return (List<Map<String, Object>>) response.get("toolCalls");
  }

  private Map<String, Object> proposal(String proposalId, int targetCount) {
    Map<String, Object> proposal = new LinkedHashMap<>();
    proposal.put("proposalId", proposalId);
    proposal.put("actionId", "finding.review");
    proposal.put("actionName", "风险复核");
    proposal.put("targetCount", targetCount);
    proposal.put("projectName", "ft-01");
    proposal.put("preview", List.of(Map.of("findingId", 7L, "severity", "high")));
    proposal.put("expiresAt", "2026-12-14T18:00:00Z");
    return proposal;
  }

  /** 发给上游的 system 消息（提示词约束只能看这里）。 */
  @SuppressWarnings("unchecked")
  private String systemContent() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return messages.get(0).get("content");
  }

  // ── 1. XML → 工具调用 ─────────────────────────────────────────────

  @Test
  void XML工具调用被执行并按真实类型还原参数() {
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", XML_TOOL_CALL, "model", "qwen4"),
            Map.of("answer", "严重度 high 的共 2 条。", "model", "qwen4"));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 2)));

    Map<String, Object> response = service.chat("/", "none", "", null, "高危有几条");

    assertThat(response.get("answer"))
        .as("原始 XML 不能作为回答返回（线上症状就是气泡里出现裸 XML）")
        .isEqualTo("严重度 high 的共 2 条。");
    assertThat(toolCalls(response)).as("XML 工具调用必须留下调用轨迹").hasSize(1);
    assertThat(toolCalls(response).get(0)).containsEntry("tool", "findings.stats");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(tools).execute(eq("findings.stats"), args.capture());
    // 换行包裹的 55 必须还原成数字，否则下游按字符串处理会取不到数据
    assertThat(args.getValue()).containsEntry("projectId", 55L);
    assertThat(args.getValue()).containsEntry("severity", "high");
  }

  /** ```xml 围栏只是一种排版，不影响识别。 */
  @Test
  void XML工具调用容忍xml代码围栏() {
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", "```xml\n" + XML_TOOL_CALL + "```"),
            Map.of("answer", "共 2 条。"));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 2)));

    Map<String, Object> response = service.chat("/", "none", "", null, "高危有几条");

    assertThat(toolCalls(response)).hasSize(1);
    assertThat(response.get("answer")).isEqualTo("共 2 条。");
  }

  // ── 2. XML → 动作提案（按注册表名字分派）─────────────────────────

  @Test
  void XML动作调用变成提案且回答是服务端文案() {
    when(actionService.propose(eq("remediation"), eq(5L), eq("finding.review"), anyMap(), org.mockito.ArgumentMatchers.eq(true)))
        .thenReturn(proposal("p-xml", 3));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", XML_ACTION_CALL));

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertThat(response.get("proposedAction")).as("XML 动作信封必须产出提案").isNotNull();
    @SuppressWarnings("unchecked")
    Map<String, Object> proposed = (Map<String, Object>) response.get("proposedAction");
    assertThat(proposed).containsEntry("proposalId", "p-xml");

    String answer = String.valueOf(response.get("answer"));
    assertThat(answer).doesNotContain("<tool_call>").doesNotContain("finding.review");
    assertThat(answer).contains("风险复核").contains("请确认后执行");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(actionService).propose(eq("remediation"), eq(5L), eq("finding.review"), args.capture(), org.mockito.ArgumentMatchers.eq(true));
    assertThat(args.getValue()).containsEntry("projectKeyword", "ft-01");
    assertThat(args.getValue()).containsEntry("status", "FIXED");
    // 动作是终态：不多问一轮模型
    verify(scanner, times(1)).postMap(anyString(), any());
  }

  /** findingIds 写在参数里时是 JSON 数组文本：必须解析成数字列表，而不是字符串 "[7,8]"。 */
  @Test
  void XML参数里的JSON数组还原成Long列表() {
    when(actionService.propose(eq("remediation"), eq(5L), eq("finding.review"), anyMap(), org.mockito.ArgumentMatchers.eq(true)))
        .thenReturn(proposal("p-ids", 2));
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", XML_ACTION_WITH_FINDING_IDS));

    service.chat("/", "none", "", null, "把这 2 条标记为已修复", "remediation");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(actionService).propose(eq("remediation"), eq(5L), eq("finding.review"), args.capture(), org.mockito.ArgumentMatchers.eq(true));

    assertThat(args.getValue().get("findingIds"))
        .as("执行侧的冻结参数自检只认 JSON 数字数组，字符串数组会被直接拒绝")
        .isInstanceOf(List.class);
    @SuppressWarnings("unchecked")
    List<Object> findingIds = (List<Object>) args.getValue().get("findingIds");
    assertThat(findingIds).as("元素必须是 Long，而不是 Integer/字符串").allSatisfy(
        item -> assertThat(item).isInstanceOf(Long.class));
    assertThat(findingIds).containsExactly(7L, 8L);
    assertThat(args.getValue()).containsEntry("projectId", 55L);
  }

  // ── 3. 反误判：只是「提到」XML / JSON 片段，仍不是调用 ──────────────

  @Test
  void 回答里提到XML标签或JSON示例时不被当成调用() {
    String proseWithXml =
        "要让我查数据，可以按这个格式写：<tool_call><function=findings.stats>"
            + "<parameter=projectId>55</parameter></function></tool_call>，我会去取数。";
    String proseWithJson =
        "例如 {\"tool\":\"findings.stats\",\"args\":{\"projectId\":3}} 就是一个调用示例。";
    when(scanner.postMap(anyString(), any())).thenReturn(
        Map.of("answer", proseWithXml), Map.of("answer", proseWithJson));

    Map<String, Object> first = service.chat("/", "none", "", null, "怎么让你查数据");
    Map<String, Object> second = service.chat("/", "none", "", null, "给我个例子");

    assertThat(toolCalls(first)).as("XML 前后有解释性文字 → 不是调用").isEmpty();
    assertThat(first.get("answer")).isEqualTo(proseWithXml);
    assertThat(toolCalls(second)).as("JSON 前后有解释性文字 → 不是调用").isEmpty();
    assertThat(second.get("answer")).isEqualTo(proseWithJson);
    verify(tools, never()).execute(anyString(), any());
  }

  /** 以信封开头但后面还跟着解释：信封没有「整段占满」，同样不是调用。 */
  @Test
  void XML信封后面跟着文字时不当作调用() {
    String envelopeThenProse = XML_TOOL_CALL + "\n以上是调用示例，需要我执行吗？";
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", envelopeThenProse));

    Map<String, Object> response = service.chat("/", "none", "", null, "演示一下");

    assertThat(toolCalls(response)).isEmpty();
    assertThat(response.get("answer")).isEqualTo(envelopeThenProse);
    verify(tools, never()).execute(anyString(), any());
    verify(scanner, times(1)).postMap(anyString(), any());
  }

  // ── 4. JSON 路径不变 ─────────────────────────────────────────────

  @Test
  void JSON工具调用行为与改造前一致() {
    when(scanner.postMap(anyString(), any())).thenReturn(
        Map.of("answer", JSON_TOOL_CALL), Map.of("answer", "找到项目 G14-Probe-Misconfig。"));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "projects.search", "data", Map.of("total", 1)));

    Map<String, Object> response = service.chat("/", "none", "", null, "搜一下 G14-Probe-Misconfig");

    assertThat(toolCalls(response)).hasSize(1);
    assertThat(toolCalls(response).get(0)).containsEntry("tool", "projects.search");
    assertThat(response.get("answer")).isEqualTo("找到项目 G14-Probe-Misconfig。");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(tools).execute(eq("projects.search"), args.capture());
    assertThat(args.getValue()).containsEntry("keyword", "G14-Probe-Misconfig");
  }

  /** JSON 动作路径同样保持原状（动作优先、终态、服务端文案落库）。 */
  @Test
  void JSON动作调用行为与改造前一致() {
    String actionJson =
        "{\"action\":\"finding.review\",\"args\":{\"projectKeyword\":\"ft-01\",\"status\":\"FIXED\"}}";
    when(actionService.propose(eq("remediation"), eq(5L), eq("finding.review"), anyMap(), org.mockito.ArgumentMatchers.eq(true)))
        .thenReturn(proposal("p-json", 2));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", actionJson));

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertThat(response.get("proposedAction")).isNotNull();
    assertThat(String.valueOf(response.get("answer"))).doesNotContain("{");
  }

  // ── 5. 同一会话混合两种格式：两轮都要执行 ─────────────────────────

  @Test
  void 同一会话第一轮JSON第二轮XML都执行() {
    when(conversationService.ownsConversation(5L)).thenReturn(true);
    when(conversationService.hasRoom(5L)).thenReturn(true);
    when(conversationService.recentMessages(eq(5L), eq(8)))
        .thenReturn(List.of(
            Map.of("role", "user", "content", "搜一下 G14-Probe-Misconfig"),
            Map.of("role", "assistant", "content", "找到项目 G14-Probe-Misconfig。")));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 2)));
    when(scanner.postMap(anyString(), any())).thenReturn(
        Map.of("answer", JSON_TOOL_CALL),
        Map.of("answer", "找到项目。"),
        Map.of("answer", XML_TOOL_CALL),
        Map.of("answer", "共 2 条。"));

    Map<String, Object> first = service.chat("/", "none", "", null, "搜一下 G14-Probe-Misconfig");
    Map<String, Object> second = service.chat("/", "none", "", 5L, "那高危有几条");

    assertThat(toolCalls(first)).as("第 1 轮 JSON 工具调用").hasSize(1);
    assertThat(toolCalls(second)).as("第 2 轮 XML 工具调用（同一会话换格式）").hasSize(1);
    assertThat(toolCalls(second).get(0)).containsEntry("tool", "findings.stats");
    assertThat(second.get("answer")).isEqualTo("共 2 条。");
  }

  // ── 6. 提示词：明确禁止 XML 包裹 ─────────────────────────────────

  @Test
  void 提示词明确要求单个JSON并禁止XML标签() {
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "好的。"));

    // remediation 同时有工具协议与动作协议，两段都必须禁止 XML 包裹
    service.chat("/", "none", "", null, "你好", "remediation");

    String system = systemContent();
    assertThat(system).contains("只输出一个 JSON");
    assertThat(system).contains("只输出一个动作 JSON");
    int occurrences =
        system.split(Pattern.quote("不要用 <tool_call>"), -1).length - 1;
    assertThat(occurrences)
        .as("工具协议与动作协议都要写明禁止 XML 包裹（模型混用两种格式的根因）")
        .isEqualTo(2);
  }

  // ── 第三种形态：XML 外壳里塞 JSON（实测 Qwen4 的真实输出） ──────────

  @Test
  void XML外壳里塞JSON的工具调用也能解析() {
    // 实测原文（闭合标签还是错配的：</parameter></function> 混在外壳里）
    String raw = """
        <tool_call>
        {"tool":"findings.stats","args":{"projectId":55,"severity":"high"}}
        </parameter>
        </function>
        </tool_call>
        """;
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", raw));
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", raw))
        .thenReturn(Map.of("answer", "查完了"));

    Map<String, Object> response = service.chat("/", "none", "", null, "查高危", "risk");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> calls = (List<Map<String, Object>>) response.get("toolCalls");
    assertThat(calls).as("混合形态必须被识别为工具调用，而不是当成回答原文回显").hasSize(1);
    assertThat(calls.get(0)).containsEntry("tool", "findings.stats");
  }

  @Test
  void 散文里举例的XML调用仍然不算调用() {
    // 反误判守卫：剥完标签还剩解释文字，就不是"整段一个载荷"
    String raw = "你可以这样写：<tool_call>{\"tool\":\"projects.search\",\"args\":{}}</tool_call> 就能查项目。";
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", raw), Map.of("answer", raw));

    Map<String, Object> response = service.chat("/", "none", "", null, "怎么写", "risk");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> calls = (List<Map<String, Object>>) response.get("toolCalls");
    assertThat(calls).as("举例说明不该被执行").isNullOrEmpty();
    assertThat(String.valueOf(response.get("answer"))).contains("你可以这样写");
  }
}
