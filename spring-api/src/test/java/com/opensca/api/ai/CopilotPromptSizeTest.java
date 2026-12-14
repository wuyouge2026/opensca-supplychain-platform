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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 系统提示长度守卫。
 *
 * <p>scanner 的单条消息上限是 20000 字符（{@code MAX_MESSAGE_CHARS}），系统提示是最长的那条。
 * 结构化 tool calling 把「教模型手写 JSON/XML」的一大段换成了工具定义 + 一句兜底，理论上变短；
 * 但提示词只增不减是常态，所以把实测长度钉成断言：一旦越过上限，开启 Copilot 的对话会整轮 400。
 *
 * <p>取最坏情况：{@code remediation}（工具最多 + 有写动作，动作清单与工具协议两段都在）。
 */
class CopilotPromptSizeTest {

  /** scanner 的单条消息上限，与 {@code llm_gateway.MAX_MESSAGE_CHARS} 一致。 */
  private static final int SCANNER_MAX_MESSAGE_CHARS = 20_000;

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "好的。"));
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private static CopilotService service(
      ScannerBusinessClient scanner, AiConfigService aiConfigService) {
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    return new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), mock(AuditService.class), aiConfigService,
        new JsonSupport(new ObjectMapper()), mock(CopilotConversationService.class),
        knowledge, mock(CopilotTools.class), mock(CopilotActionService.class), true);
  }

  /** 发给上游的 system 消息。 */
  @SuppressWarnings("unchecked")
  private String systemContent() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, Object>> messages =
        (List<Map<String, Object>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return String.valueOf(messages.get(0).get("content"));
  }

  @Test
  void 系统提示长度不超过scanner单条上限() {
    service(scanner, aiConfigService).chat("/", "none", "", null, "你好", "remediation");

    int length = systemContent().length();
    // 打印实测值：报告里要给出改动后的准确长度（改动前 8523）
    System.out.println("[CopilotPromptSizeTest] remediation system prompt length = " + length);
    assertThat(length)
        .as("系统提示是单条最长消息，超过 scanner 的 20000 字符上限会让整轮对话 400")
        .isLessThan(SCANNER_MAX_MESSAGE_CHARS);
    assertThat(length)
        .as("提示词只该变短：结构化 tool calling 用工具定义取代了「教模型手写 JSON/XML」的长段")
        .isLessThan(9_000);
  }
}
