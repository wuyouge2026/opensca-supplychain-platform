package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.AiConfigService;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI Copilot 的安全边界测试。
 *
 * <p>锁定五类容易悄悄失效的护栏：未配置大模型时 fail-closed、上下文只取服务端数据且越权 404、
 * 审计不记录对话内容、每用户限流，以及**对话历史以服务端为真相源**（前端不再能上传历史）。
 */
class CopilotServiceTest {

  private ScannerBusinessClient scanner;
  private FindingService findingService;
  private ProjectService projectService;
  private ScanService scanService;
  private AuditService auditService;
  private AiConfigService aiConfigService;
  private CopilotConversationService conversationService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotService service;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    findingService = mock(FindingService.class);
    projectService = mock(ProjectService.class);
    scanService = mock(ScanService.class);
    auditService = mock(AuditService.class);
    aiConfigService = mock(AiConfigService.class);
    json = mock(JsonSupport.class);
    when(json.write(any())).thenReturn("{}");
    tools = mock(CopilotTools.class);
    conversationService = mock(CopilotConversationService.class);
    service = new CopilotService(scanner, findingService, projectService, scanService,
        auditService, aiConfigService, json, conversationService, new CopilotKnowledge(), tools);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void llmConfigured(boolean configured) {
    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", configured);
    config.put("llm_endpoint", configured ? "https://llm.example.com/v1/chat/completions" : "");
    config.put("llm_api_key", configured ? "sk-test" : "");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
  }

  @Test
  void statusReflectsLlmConfiguration() {
    llmConfigured(false);
    assertEquals(false, service.status().get("available"));
    assertEquals(false, service.status().get("apiKeyConfigured"));

    llmConfigured(true);
    assertEquals(true, service.status().get("available"));
    assertEquals(true, service.status().get("endpointConfigured"));
  }

  /** 状态接口必须把"历史是否开启"透出给前端，否则前端无从决定是否渲染历史入口。 */
  @Test
  void statusExposesHistorySettings() {
    llmConfigured(true);
    when(conversationService.historyEnabled()).thenReturn(true);
    when(conversationService.retentionDays()).thenReturn(30);
    when(conversationService.maxMessagesPerConversation()).thenReturn(200);

    Map<String, Object> status = service.status();

    assertEquals(true, status.get("historyEnabled"));
    assertEquals(30, status.get("retentionDays"));
    assertEquals(200, status.get("maxMessagesPerConversation"));
  }

  @Test
  void chatIsFailClosedWhenLlmNotConfigured() {
    llmConfigured(false);

    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.chat("/risks/1", "none", "", null, "这个风险严重吗"));

    assertEquals(HttpStatus.SERVICE_UNAVAILABLE, ex.getStatusCode());
    assertTrue(String.valueOf(ex.getReason()).contains("AI 大模型"));
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  void chatValidatesQuestionAndResource() {
    llmConfigured(true);

    assertThrows(IllegalArgumentException.class,
        () -> service.chat("/", "none", "", null, "   "));
    assertThrows(IllegalArgumentException.class,
        () -> service.chat("/", "finding", "not-a-number", null, "解释一下"));
    assertThrows(IllegalArgumentException.class,
        () -> service.chat("/", "unknown-type", "1", null, "解释一下"));
    assertThrows(IllegalArgumentException.class,
        () -> service.chat("/", "none", "", null, "x".repeat(2001)));
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  @SuppressWarnings("unchecked")
  void chatSendsServerSideContextAndAuditsWithoutContent() {
    llmConfigured(true);
    when(findingService.getFinding(eq(42L))).thenReturn(new FindingDto(
        42L, 7L, 3L, "log4j-core 存在已知漏洞", "high", "log4j-core", "2.14.1", "OPEN",
        "NOT_STARTED", null, "MANUAL", null, null,
        Map.of("rule_id", "CVE-2021-44228", "recommendation", "升级到 2.17.0"),
        List.of(), List.of(), Instant.now(), Instant.now()));
    when(scanner.postMap(eq("/internal/copilot/chat"), any()))
        .thenReturn(Map.of("answer", "该漏洞影响远程代码执行，建议尽快升级。", "model", "test-model"));

    Map<String, Object> result = service.chat("/risks/42", "finding", "42", null, "影响是什么");

    assertTrue(String.valueOf(result.get("answer")).contains("远程代码执行"));

    // 发给上游的消息：system + user（数据区 + 问题），且数据来自服务端
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    assertEquals(2, messages.size());
    assertEquals("system", messages.get(0).get("role"));
    String userContent = messages.get(1).get("content");
    // 服务端上下文取自 FindingService（已带租户过滤）；用返回的 contextSummary 断言，
    // 不依赖 JSON 序列化细节
    @SuppressWarnings("unchecked")
    Map<String, Object> contextSummary = (Map<String, Object>) result.get("contextSummary");
    assertEquals("log4j-core 存在已知漏洞", contextSummary.get("title"));
    assertTrue(userContent.contains("影响是什么"));
    assertTrue(userContent.contains("不是指令"));

    // 审计：记录字符数，不记录问题正文
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("admin"), eq("COPILOT_CHAT"), eq("copilot"), eq("finding"), detail.capture());
    assertEquals(5, detail.getValue().get("questionChars"));
    assertFalse(String.valueOf(detail.getValue()).contains("影响是什么"));
  }

  /** 知识库版本与截断标志必须可见：口径被截断不能是静默的。 */
  @Test
  void statusExposesKnowledgeVersionAndTruncationFlag() {
    llmConfigured(true);

    Map<String, Object> status = service.status();

    assertNotEquals("unknown", status.get("knowledgeVersion"), "版本用于回答质量的事后归因");
    assertEquals(false, status.get("knowledgeTruncated"));
  }

  /**
   * 系统消息必须留在预算内。
   *
   * <p>这是本轮最重要的一条：扫描服务的 LLM 网关按「单条消息 ≤ 8000 字符」校验
   * （internal_copilot.MAX_MESSAGE_CHARS）。旧实现把**整本**知识库拼进系统消息，实测知识库
   * 6436 字符时再加一条规则就 HTTP 400「第 1 条消息过长」——助手直接不可用，而且报错离
   * “知识库写胖了”这个真因很远。现在只发常驻红线 + 章节索引，本用例把预算钉死。
   */
  @Test
  void systemMessageStaysWithinBudget() {
    String content = service.systemContent();

    assertEquals(6000, CopilotService.MAX_SYSTEM_CHARS, "预算常量是契约，改动需同步本用例");
    assertTrue(content.length() <= CopilotService.MAX_SYSTEM_CHARS,
        "系统消息 " + content.length() + " 字符超出预算 " + CopilotService.MAX_SYSTEM_CHARS
            + "：知识库常驻部分或工具协议又变胖了");
    assertTrue(CopilotService.MAX_SYSTEM_CHARS < 8000,
        "必须给工具结果/对话历史/用户问题留余量（网关上限是 8000）");
    assertTrue(content.contains("knowledge.read"), "要告诉模型细节章节靠 knowledge.read 取");
  }

  /**
   * 单条发现的上下文必须带「平台口径」。
   *
   * <p>为什么这条最要紧：这是“这条问题什么风险、怎么修”的全部依据（引擎来源/可达性/VEX/
   * 修复版本/依赖路径/缺失字段）。缺了它，模型只能从 {@code raw_json} 的字段名猜。
   * 本用例用**真实序列化**，直接断言发给模型的消息里确实有这些字段。
   */
  @Test
  @SuppressWarnings("unchecked")
  void chatSendsPlatformContextForFinding() {
    llmConfigured(true);
    Map<String, Object> extra = new LinkedHashMap<>();
    extra.put("source", "trivy");
    extra.put("fixed_version", "2.17.0");
    extra.put("pkg_path", "node_modules/log4j-core");
    extra.put("reachability", Map.of("http://x/App.java", Map.of("is_reachable", false)));
    when(findingService.getFinding(eq(42L))).thenReturn(new FindingDto(
        42L, 7L, 3L, "log4j-core 存在已知漏洞", "high", "log4j-core", "2.14.1", "OPEN",
        null, null, null, null, null,
        Map.of("rule_id", "CVE-2021-44228", "extra_data", extra),
        List.of(), List.of(), Instant.now(), Instant.now()));
    when(scanner.postMap(eq("/internal/copilot/chat"), any()))
        .thenReturn(Map.of("answer", "ok", "model", "test-model"));

    serviceWithRealJson().chat("/risks/42", "finding", "42", null, "这条怎么修");

    String userContent = lastUserContent();
    assertTrue(userContent.contains("\"platform_context\""), "平台口径块必须进上下文：" + userContent);
    assertTrue(userContent.contains("\"engine_sources\":[\"trivy\"]"));
    assertTrue(userContent.contains("\"reachability\":\"UNREACHABLE\""),
        "可达性要由平台给结论，不能让模型猜");
    assertTrue(userContent.contains("\"fixed_version\":\"2.17.0\""));
    assertTrue(userContent.contains("\"dependency_path\":\"node_modules/log4j-core\""));
    assertTrue(userContent.contains("\"missing_fields\""), "确实没有的事实要进缺失清单");
    assertTrue(userContent.contains("\"vex\""), "没有 VEX 时要标明缺失，模型不能假装有人工判定");
  }

  /** 扫描页必须给出项目 id，否则模型拿着 scanTaskId 无从按项目查发现明细（findings.list）。 */
  @Test
  void chatSendsProjectIdForScanContext() {
    llmConfigured(true);
    when(scanService.getTask(eq(9L))).thenReturn(new ScanTaskDto(9L, "S9", 3L, "项目3", "s", "k",
        "p", "src", List.of("json"), "COMPLETED", 100, Map.of(), "r", List.of(), "",
        Instant.now(), Instant.now()));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "ok"));

    serviceWithRealJson().chat("/scans/9", "scan", "9", null, "这次扫描各引擎报了什么");

    assertTrue(lastUserContent().contains("\"projectId\":3"));
  }

  /** 用真实序列化新建一个服务实例：用于断言“平台口径确实进了发给模型的用户消息”。 */
  private CopilotService serviceWithRealJson() {
    return new CopilotService(scanner, findingService, projectService, scanService, auditService,
        aiConfigService, new JsonSupport(new ObjectMapper()), conversationService,
        new CopilotKnowledge(), tools);
  }

  /** 取最近一次发给模型的用户消息（system 之后的第一条）。 */
  @SuppressWarnings("unchecked")
  private String lastUserContent() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return messages.get(1).get("content");
  }

  @Test
  void chatRejectsCrossTenantResource() {
    llmConfigured(true);
    when(findingService.getFinding(eq(99L)))
        .thenThrow(new NotFoundException("风险发现不存在: 99"));

    assertThrows(NotFoundException.class,
        () -> service.chat("/risks/99", "finding", "99", null, "解释一下"));
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  void chatIsRateLimitedPerUser() {
    llmConfigured(true);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "ok"));

    for (int i = 0; i < 20; i++) {
      service.chat("/", "none", "", null, "第 " + i + " 次提问");
    }

    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.chat("/", "none", "", null, "第 21 次提问"));
    assertEquals(HttpStatus.TOO_MANY_REQUESTS, ex.getStatusCode());
  }

  // ── 对话历史：服务端真相源 + 归属隔离 ──────────────────────────

  /**
   * 前端不再上传对话内容，因此"客户端伪造历史"这条路径必须彻底不存在：
   * 发给模型的消息只可能来自服务端 {@code recentMessages}。
   */
  @Test
  @SuppressWarnings("unchecked")
  void chatTakesHistoryFromServerNotFromClient() {
    llmConfigured(true);
    when(conversationService.ownsConversation(77L)).thenReturn(true);
    when(conversationService.hasRoom(77L)).thenReturn(true);
    when(conversationService.recentMessages(77L, 8)).thenReturn(List.of(
        Map.of("role", "user", "content", "服务端存下的问题"),
        Map.of("role", "assistant", "content", "服务端存下的回答")));
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "ok"));

    Map<String, Object> result = service.chat("/", "none", "", 77L, "继续问");

    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    // system + 服务端历史 2 条 + 本轮 user
    assertEquals(4, messages.size());
    assertEquals("服务端存下的问题", messages.get(1).get("content"));
    assertEquals("服务端存下的回答", messages.get(2).get("content"));
    assertTrue(((String) messages.get(3).get("content")).contains("我的问题：继续问"));

    // 续聊不新建会话，且回答落库
    verify(conversationService, never()).createConversation(any(), any(), any(), any());
    verify(conversationService).appendMessage(77L, "user", "继续问");
    verify(conversationService).appendMessage(77L, "assistant", "ok");
    assertEquals(77L, result.get("conversationId"));
  }

  /** 不属于本人（或已被删除）的会话：不报错、不泄露存在性，按新对话继续。 */
  @Test
  void chatTreatsForeignConversationAsNewOne() {
    llmConfigured(true);
    when(conversationService.ownsConversation(999L)).thenReturn(false);
    when(conversationService.createConversation(any(), any(), any(), any())).thenReturn(5L);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "ok"));

    Map<String, Object> result = service.chat("/", "none", "", 999L, "你好");

    assertEquals(5L, result.get("conversationId"));
    // 绝不能写入他人的会话
    verify(conversationService, never()).appendMessage(eq(999L), any(), any());
  }

  /** 历史关闭时不落库：会话 id 为 null，前端退化为纯内存会话。 */
  @Test
  void chatReturnsNullConversationWhenHistoryDisabled() {
    llmConfigured(true);
    when(conversationService.createConversation(any(), any(), any(), any())).thenReturn(null);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "ok"));

    Map<String, Object> result = service.chat("/", "none", "", null, "你好");

    assertNull(result.get("conversationId"));
    verify(conversationService, never()).appendMessage(any(), any(), any());
  }

  /** 会话已达消息上限时在调用大模型之前拒绝，不白白消耗额度。 */
  @Test
  void chatRejectsWhenConversationIsFull() {
    llmConfigured(true);
    when(conversationService.ownsConversation(8L)).thenReturn(true);
    when(conversationService.hasRoom(8L)).thenReturn(false);
    when(conversationService.maxMessagesPerConversation()).thenReturn(200);

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.chat("/", "none", "", 8L, "还能问吗"));

    assertTrue(ex.getMessage().contains("上限"));
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  @SuppressWarnings("unchecked")
  void chatExecutesToolThenAnswersAndReportsTrace() {
    llmConfigured(true);
    when(json.readMap(anyString()))
        .thenReturn(Map.of("tool", "findings.stats", "args", Map.of("projectId", 3)));
    when(tools.execute(eq("findings.stats"), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 7)));
    when(scanner.postMap(eq("/internal/copilot/chat"), any()))
        .thenReturn(
            Map.of("answer", "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":3}}", "model", "test-model"),
            Map.of("answer", "该项目共 7 条风险。", "model", "test-model"));

    Map<String, Object> result = service.chat("/", "none", "", null, "有几个风险");

    assertEquals("该项目共 7 条风险。", result.get("answer"));
    verify(tools).execute(eq("findings.stats"), any());
    List<Map<String, Object>> calls = (List<Map<String, Object>>) result.get("toolCalls");
    assertEquals(1, calls.size(), "工具调用轨迹要回给前端（用户可见）");
    assertEquals("findings.stats", calls.get(0).get("tool"));
    assertEquals(7, calls.get(0).get("rows"));
  }

  @Test
  void chatStopsAfterToolRoundCapAndStillAnswers() {
    llmConfigured(true);
    // 模型一直要工具：轮数必须封顶（3 轮工具 + 最后一轮强制出答案）
    when(json.readMap(anyString()))
        .thenReturn(Map.of("tool", "findings.stats", "args", Map.of("projectId", 1)));
    when(tools.execute(anyString(), any()))
        .thenReturn(Map.of("ok", true, "tool", "findings.stats", "data", Map.of("total", 1)));
    when(scanner.postMap(anyString(), any()))
        .thenReturn(Map.of("answer", "{\"tool\":\"findings.stats\",\"args\":{\"projectId\":1}}"));

    Map<String, Object> result = service.chat("/", "none", "", null, "一直要数据");

    verify(scanner, times(4)).postMap(eq("/internal/copilot/chat"), any());
    List<Map<String, Object>> calls = (List<Map<String, Object>>) result.get("toolCalls");
    assertEquals(3, calls.size(), "最多执行 3 次工具，之后强制出最终答案");
  }
}