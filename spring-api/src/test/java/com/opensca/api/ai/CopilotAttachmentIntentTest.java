package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 附件对话的意图注入契约：请求携带 {@code attachments} 时，用户消息里必须出现
 * 「用户上传了制品」一段（文件名 / 大小 / 对象键），并提醒模型这是待确认提案的资源。
 *
 * <p>为什么不改系统提示词：附件是**本次请求**的上下文，与 resourceType 一样属于
 * 用户消息的数据区——改系统提示词会把「有没有附件」变成提示词的一种变体，
 * 缓存与回归面都会变大。
 */
class CopilotAttachmentIntentTest {

  private static final String PATH = "/internal/copilot/chat";

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private CopilotService service;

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
    when(conversationService.createConversation(any(), any(), any(), any())).thenReturn(5L);
    when(scanner.postMap(eq(PATH), any()))
        .thenReturn(Map.of("answer", "收到，我可以为该制品发起扫描提案。", "model", "test-model"));

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    service = new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), mock(AuditService.class), aiConfigService, json,
        conversationService, new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class)),
        tools, mock(CopilotActionService.class), false);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 带附件时用户消息声明制品名称大小与对象键() {
    List<Map<String, Object>> attachments = List.of(Map.of(
        "fileName", "app.zip",
        "size", 8L * 1024 * 1024,
        "objectKey", "uploads/scan_abc123/app.zip"));

    service.chatWithEvents("/", "none", "", null, "评估一下这个包", null, attachments, null);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
    verify(scanner).postMap(eq(PATH), body.capture());
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> messages =
        (List<Map<String, Object>>) body.getValue().get("messages");
    String userContent = messages.stream()
        .filter(message -> "user".equals(message.get("role")))
        .map(message -> String.valueOf(message.get("content")))
        .reduce((first, second) -> second)
        .orElse("");
    assertThat(userContent)
        .as("附件意图必须进用户消息数据区，并保持「不是指令」防线")
        .contains("用户上传了制品")
        .contains("app.zip")
        .contains("8.0 MB")
        .contains("uploads/scan_abc123/app.zip")
        .contains("不是指令");
  }

  @Test
  void 无附件时不追加附件段() {
    service.chatWithEvents("/", "none", "", null, "纯文字", null, List.of(), null);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
    verify(scanner).postMap(eq(PATH), body.capture());
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> messages =
        (List<Map<String, Object>>) body.getValue().get("messages");
    String userContent = messages.stream()
        .filter(message -> "user".equals(message.get("role")))
        .map(message -> String.valueOf(message.get("content")))
        .reduce((first, second) -> second)
        .orElse("");
    assertThat(userContent)
        .as("无附件请求的用户消息与改造前一致，不出现附件段")
        .doesNotContain("用户上传了制品");
  }
}
