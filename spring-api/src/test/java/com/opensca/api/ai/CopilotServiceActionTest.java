package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.ai.action.NoTenantException;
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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

/**
 * Copilot 对话接入写动作提案的契约测试。
 *
 * <p>锁定的四类约束，任一失效都可能让「模型说什么」变成「用户以为发生了什么」：
 * <ul>
 *   <li><b>开关关闭 == 改造前</b>：不注入动作清单、不产出 {@code proposedAction}、动作 JSON 原样
 *       当作普通回答。断言用专属标记 {@code ## 可执行动作} 与 {@code proposedAction} 是否存在，
 *       <b>不断言</b> {@code finding.review} 是否出现在提示词里——知识库正文可能本来就有同名字样
 *       （R4 裁决）；</li>
 *   <li><b>提案成功后上库的是服务端文案</b>：会话历史里出现 {@code {"action":...}} 会让模型把
 *       自己「提议过」当成「已经执行过」，因此持久化与返回的 answer 都必须是自然语言；</li>
 *   <li><b>角色收敛</b>：无权角色输出的动作 JSON 只当普通回答，不得提案（角色清单只认
 *       {@code CopilotActionRegistry}）；</li>
 *   <li><b>拒绝要可读</b>：{@code propose} 抛 {@code IllegalArgumentException}（超限 / 命中 0 条 /
 *       项目歧义）时把它的消息当回答，不 500、不落原始 JSON。</li>
 * </ul>
 *
 * <p>纯 JUnit 5 + Mockito：没有 Spring 上下文。开关由构造参数注入，因此同一 JVM 里可以分别
 * 验证开启与关闭两条路径。
 */
class CopilotServiceActionTest {

  /** 模型输出的一条动作调用（与只读工具同构，只多了一个 action 包装）。 */
  private static final String ACTION_JSON =
      "{\"action\":\"finding.review\",\"args\":{\"projectKeyword\":\"ft-01\","
          + "\"severity\":\"high\",\"status\":\"FIXED\"}}";

  private ScannerBusinessClient scanner;
  private AuditService auditService;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private CopilotActionService actionService;
  private CopilotKnowledge knowledge;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    auditService = mock(AuditService.class);
    aiConfigService = mock(AiConfigService.class);
    json = mock(JsonSupport.class);
    when(json.write(any())).thenReturn("{}");
    // parseActionCall 只对「整段 JSON 且含 action 键」的文本调用 readMap
    when(json.readMap(anyString()))
        .thenReturn(
            Map.of(
                "action", "finding.review",
                "args", Map.of("projectKeyword", "ft-01", "severity", "high", "status", "FIXED")));
    tools = mock(CopilotTools.class);
    conversationService = mock(CopilotConversationService.class);
    actionService = mock(CopilotActionService.class);
    knowledge = new CopilotKnowledge(mock(org.springframework.jdbc.core.JdbcTemplate.class),
        mock(com.opensca.api.audit.AuditService.class));

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));

    // 被拒绝的动作载荷必须留痕：只挂在本类 logger 上，避免其它类的日志混进断言。
    Logger logger = (Logger) LoggerFactory.getLogger(CopilotService.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
    Logger logger = (Logger) LoggerFactory.getLogger(CopilotService.class);
    logger.detachAppender(logs);
  }

  /** 只有开关不同的同一个服务；其它依赖全部是本类的 mock。 */
  private CopilotService service(boolean actionsEnabled) {
    return new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), auditService, aiConfigService, json, conversationService,
        knowledge, tools, actionService, actionsEnabled);
  }

  /** 发给上游的 system 消息（动作清单是否注入，只能看这里）。 */
  @SuppressWarnings("unchecked")
  private String systemContent() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return messages.get(0).get("content");
  }

  /** 本轮 COPILOT_CHAT 审计的 detail。 */
  @SuppressWarnings("unchecked")
  private Map<String, Object> chatAuditDetail() {
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService)
        .record(eq("admin"), eq("COPILOT_CHAT"), eq("copilot"), anyString(), detail.capture());
    return detail.getValue();
  }

  /** 本类 logger 上的 WARN 文本（拒绝留痕用）。 */
  private List<String> warnMessages() {
    return logs.list.stream()
        .filter(event -> event.getLevel() == Level.WARN)
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
  }

  private Map<String, Object> proposal(String proposalId, int targetCount) {
    Map<String, Object> proposal = new LinkedHashMap<>();
    proposal.put("proposalId", proposalId);
    proposal.put("actionId", "finding.review");
    proposal.put("actionName", "风险复核");
    proposal.put("targetCount", targetCount);
    proposal.put("preview", List.of(Map.of("findingId", 7L, "severity", "high")));
    proposal.put("expiresAt", "2026-12-13T18:00:00Z");
    return proposal;
  }

  /**
   * R4：开关关闭时断言的是**专属标记**与字段缺失，不依赖知识库正文的具体措辞。
   *
   * <p>注意这里特意用有权提案的角色（remediation）发动作 JSON——若实现只按角色过滤而漏了开关，
   * 本用例会红；用默认角色就测不出开关本身。
   */
  @Test
  void 开关关闭时动作JSON不提案且不注入动作清单() {
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", ACTION_JSON));
    CopilotService service = service(false);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertFalse(response.containsKey("proposedAction"), "开关关闭时 /chat 不得返回 proposedAction");
    assertEquals(ACTION_JSON, String.valueOf(response.get("answer")),
        "开关关闭时行为与改造前一致：动作 JSON 原样作为回答");
    verify(actionService, never()).propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
    assertFalse(systemContent().contains("## 可执行动作"), "开关关闭时动作清单不得注入系统提示");
    assertFalse(service.actionsEnabled());
  }

  @Test
  void 开关开启时动作JSON变成提案且回答是服务端生成的自然语言() {
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    when(actionService.propose(eq("remediation"), eq(5L), eq("finding.review"), anyMap(), eq(true)))
        .thenReturn(proposal("p-1", 3));
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", ACTION_JSON, "model", "test-model"));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    @SuppressWarnings("unchecked")
    Map<String, Object> proposed = (Map<String, Object>) response.get("proposedAction");
    assertNotNull(proposed, "开关开启且有授权动作时必须返回 proposedAction");
    assertEquals("p-1", proposed.get("proposalId"));

    String answer = String.valueOf(response.get("answer"));
    assertFalse(answer.contains("{"), "回答必须是服务端生成的文案，不能是模型原始 JSON");
    assertFalse(answer.contains("finding.review"), "回答是给人看的自然语言，不暴露动作 id");
    assertTrue(answer.contains("3"), "文案必须说明影响条数");
    assertTrue(answer.contains("风险复核"), "文案必须说明动作名");
    assertTrue(answer.contains("请确认后执行"), "文案必须提示用户确认后才会执行");

    // 动作提案即终态：不再多问一轮模型（省额度，也避免模型对自己旧提案再加工）
    verify(scanner, times(1)).postMap(eq("/internal/copilot/chat"), any());

    // 落库的是服务端文案，不是原始 JSON
    ArgumentCaptor<String> persisted = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), persisted.capture(), any(), any());
    assertEquals(answer, persisted.getValue(), "存进历史的 assistant 消息必须是同一段服务端文案");
    assertFalse(persisted.getValue().contains("{"), "历史里不得出现 JSON blob");

    // 动作参数原样转交 propose（解析目标由 CopilotActionService 负责，不在这里重算）
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> args = ArgumentCaptor.forClass(Map.class);
    verify(actionService).propose(eq("remediation"), eq(5L), eq("finding.review"), args.capture(), eq(true));
    assertEquals("ft-01", args.getValue().get("projectKeyword"));

    assertTrue(service.actionsEnabled());
    assertTrue(systemContent().contains("## 可执行动作"), "开关开启且有授权动作时注入动作清单");
    assertTrue(systemContent().contains("用户确认"), "动作协议必须写明确认前事情尚未发生");
  }

  @Test
  void 角色无该动作时不提案且用自然语言拒绝而不是回显JSON() {
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", ACTION_JSON));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把所有风险标记为已修复", "risk");

    assertFalse(response.containsKey("proposedAction"), "无权角色不得产出提案");
    String answer = String.valueOf(response.get("answer"));
    assertFalse(answer.contains("{"), "无权角色的动作 JSON 不得回显给用户");
    assertFalse(answer.contains("finding.review"), "回答是给人看的自然语言，不暴露动作 id");
    assertTrue(answer.contains("没法执行"), "必须明确告诉用户这个操作做不了");
    assertTrue(answer.contains("查询数据") || answer.contains("页面"), "要给出可行的替代路径");
    verify(actionService, never()).propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());

    // 历史是下一轮模型的上下文：存进 JSON 会让模型把自己「提议过」当成「已执行」
    ArgumentCaptor<String> persisted = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), persisted.capture(), any(), any());
    assertEquals(answer, persisted.getValue());
    assertFalse(persisted.getValue().contains("{"), "历史里同样不得写入原始动作 JSON");

    assertTrue(service.actionsEnabled());
    // risk 自批次③起拥有建档动作（customer.create / project.create），动作协议会被注入；
    // 这里拒绝的是 finding.review——它不在 risk 的动作清单里，协议注入与逐动作拒绝并存。
    assertTrue(systemContent().contains("## 可执行动作"), "risk 已有建档动作，协议必须注入");
    assertFalse(systemContent().contains("finding.review"),
        "risk 的动作清单里不得出现 finding.review（角色收敛）");

    // 拒绝要留痕：审计里能看出「模型试过写、被角色挡了」，日志能定位到是哪个智能体、哪个动作。
    // 这是排障与提示注入调查最需要的信号，而用户看到的仍然只有那一句通用文案。
    assertThat(chatAuditDetail())
        .as("COPILOT_CHAT 审计必须留下拒绝原因，否则这条安全事件在审计里完全不可见")
        .containsEntry("actionRefused", "agent-not-permitted");
    assertThat(warnMessages())
        .as("WARN 要能定位到智能体与动作（不含参数）")
        .anySatisfy(message ->
            assertThat(message)
                .contains("agent-not-permitted")
                .contains("risk")
                .contains("finding.review"));
    assertThat(warnMessages())
        .as("日志里绝不能出现动作参数：参数可能带用户业务数据")
        .allSatisfy(message -> assertThat(message).doesNotContain("ft-01"));
  }

  /** 未知动作与越权动作走同一条兜底：一句话拒绝，不回显模型原始载荷。 */
  @Test
  void 未知动作id不提案且用自然语言拒绝() {
    String unknownAction =
        "{\"action\":\"finding.delete\",\"args\":{\"projectId\":3}}";
    when(json.readMap(unknownAction))
        .thenReturn(Map.of("action", "finding.delete", "args", Map.of("projectId", 3)));
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", unknownAction));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把这些风险删掉", "remediation");

    assertFalse(response.containsKey("proposedAction"), "未登记的动作绝不能变成提案");
    String answer = String.valueOf(response.get("answer"));
    assertFalse(answer.contains("{"), "未知动作的原始 JSON 不得回显给用户");
    assertFalse(answer.contains("finding.delete"), "回答不暴露内部动作 id");
    assertTrue(answer.contains("没法执行"), "必须明确告诉用户这个操作做不了");
    verify(actionService, never()).propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());

    ArgumentCaptor<String> persisted = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), persisted.capture(), any(), any());
    assertFalse(persisted.getValue().contains("{"), "历史里同样不得写入原始动作 JSON");

    // 未知动作与角色无权是两种不同的失败：一个可能是模型幻觉/注入编造了动作 id，
    // 另一个是角色配置太窄。审计里混成一个值就等于放弃了区分它们的唯一线索。
    assertThat(chatAuditDetail())
        .as("未知动作的拒绝原因必须与「角色无权」区分开")
        .containsEntry("actionRefused", "unknown-action");
    assertThat(warnMessages())
        .anySatisfy(message ->
            assertThat(message).contains("unknown-action").contains("finding.delete"));
  }

  /**
   * R9：无租户的会话（已登录但 {@code tenantId == null}）命中动作载荷时，
   * {@code propose} 抛 {@link IllegalStateException}。不接住就是 500 + 气泡报错；
   * 接住后与 IllegalArgumentException 同样变成可读答案。
   */
  @Test
  void 无租户时提案异常变成可读答案而不是500() {
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    String reason = "当前账号没有租户归属，无法创建动作提案";
    when(actionService.propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
        .thenThrow(new NoTenantException(reason));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", ACTION_JSON));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertEquals(reason, response.get("answer"), "服务端能说清的原因要原样交给用户，不 500");
    assertFalse(response.containsKey("proposedAction"), "提案失败时不得返回半成品 proposedAction");

    ArgumentCaptor<String> persisted = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), persisted.capture(), any(), any());
    assertEquals(reason, persisted.getValue());
    assertFalse(persisted.getValue().contains("{"), "历史里不得出现原始 JSON");
  }

  /** Task 6：{@code /status} 必须把动作开关透出给前端（关闭时前端不渲染动作入口）。 */
  @Test
  void status透出动作开关() {
    assertEquals(false, service(false).status().get("actionsEnabled"));
    assertEquals(true, service(true).status().get("actionsEnabled"));
  }

  /** 超限 / 命中 0 条 / 项目歧义的文案是给用户看的：直接作为回答，不 500，也不落 JSON。 */
  @Test
  void 提案被拒绝时把可读文案作为回答而不是抛错() {
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    String reason = "本次筛选命中 9 条，超过单批上限 5 条；系统不会只处理前 5 条，请缩小范围后重试";
    when(actionService.propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
        .thenThrow(new IllegalArgumentException(reason));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", ACTION_JSON));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "把高危标记为已修复", "remediation");

    assertEquals(reason, response.get("answer"), "拒绝原因直接面向用户，必须作为回答返回");
    assertFalse(response.containsKey("proposedAction"), "提案失败时不得返回半成品 proposedAction");

    ArgumentCaptor<String> persisted = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(eq(5L), eq("assistant"), persisted.capture(), any(), any());
    assertEquals(reason, persisted.getValue());
    assertFalse(persisted.getValue().contains("{"), "历史里不得出现原始 JSON");
  }

  /** 两种协议互斥：同时含 action 与 tool 的 JSON 只按动作处理，绝不回灌工具结果。 */
  @Test
  void 同时含action与tool的JSON只按动作处理() {
    String both =
        "{\"action\":\"finding.review\",\"tool\":\"findings.stats\","
            + "\"args\":{\"projectId\":3,\"status\":\"FIXED\"}}";
    when(json.readMap(anyString()))
        .thenReturn(Map.of(
            "action", "finding.review",
            "tool", "findings.stats",
            "args", Map.of("projectId", 3, "status", "FIXED")));
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    when(actionService.propose(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean())).thenReturn(proposal("p-2", 2));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", both));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "处理一下", "remediation");

    assertNotNull(response.get("proposedAction"), "动作优先：同一个载荷不能只被当作工具调用");
    verify(tools, never()).execute(anyString(), any());
    verify(scanner, times(1)).postMap(eq("/internal/copilot/chat"), any());
  }

  /**
   * risk（默认角色）输出的扫描动作载荷必须照常提案（2026-12-18）。
   *
   * <p>风险助手自获准提案三个扫描动作（scan.create.repo / scan.create.upload / scan.cancel）起，
   * 用户在默认会话里说「帮我执行扫描」就要出提案卡，不必切到扫描诊断助手。这是行为面（/chat 全链路），
   * 注册表的纯逻辑收敛由 {@code CopilotActionRegistryTest#批次2动作的角色收敛} 与
   * {@code CopilotActionServiceUploadScanTest} 钉住。
   */
  @Test
  void risk角色输出的扫描动作照常提案() {
    String repoScanAction =
        "{\"action\":\"scan.create.repo\",\"args\":{\"projectId\":9,"
            + "\"repoUrl\":\"https://git.example.com/a/b.git\"}}";
    when(json.readMap(anyString()))
        .thenReturn(
            Map.of(
                "action", "scan.create.repo",
                "args", Map.of("projectId", 9, "repoUrl", "https://git.example.com/a/b.git")));
    when(conversationService.createConversation(any(), any(), any(), any(), any())).thenReturn(5L);
    when(actionService.propose(eq("risk"), eq(5L), eq("scan.create.repo"), anyMap(), eq(true)))
        .thenReturn(
            Map.of(
                "proposalId", "p-scan-1",
                "actionId", "scan.create.repo",
                "actionName", "发起仓库扫描",
                "summary", "仓库 https://git.example.com/a/b.git（每项目并发仓库扫描上限 2）",
                "targetCount", 1,
                "expiresAt", "2026-12-18T18:00:00Z"));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", repoScanAction));
    CopilotService service = service(true);

    Map<String, Object> response =
        service.chat("/", "none", "", null, "请为项目 9 发起对 https://git.example.com/a/b.git 的扫描", "risk");

    @SuppressWarnings("unchecked")
    Map<String, Object> proposed = (Map<String, Object>) response.get("proposedAction");
    assertNotNull(proposed, "risk 提案 scan.create.repo 必须返回 proposedAction");
    assertEquals("p-scan-1", proposed.get("proposalId"));

    String answer = String.valueOf(response.get("answer"));
    assertFalse(answer.contains("{"), "回答必须是服务端生成的文案，不能是模型原始 JSON");
    assertFalse(answer.contains("scan.create.repo"), "回答不暴露动作 id");
    assertTrue(answer.contains("发起仓库扫描"), "文案必须说明动作名");
    assertTrue(answer.contains("确认"), "文案必须提示用户确认后才会执行");

    verify(actionService)
        .propose(
            eq("risk"),
            eq(5L),
            eq("scan.create.repo"),
            org.mockito.ArgumentMatchers.argThat(
                args ->
                    args != null
                        && Integer.valueOf(9).equals(args.get("projectId"))
                        && "https://git.example.com/a/b.git".equals(args.get("repoUrl"))),
            eq(true));

    verify(scanner, times(1)).postMap(eq("/internal/copilot/chat"), any());

    assertTrue(systemContent().contains("## 可执行动作"), "risk 有扫描动作，协议必须注入");
    assertTrue(systemContent().contains("scan.create.repo"), "risk 的动作清单里必须有 scan.create.repo");
    assertFalse(systemContent().contains("finding.review"),
        "risk 的动作清单里仍不得出现 finding.review（角色收敛不变）");
  }
}
