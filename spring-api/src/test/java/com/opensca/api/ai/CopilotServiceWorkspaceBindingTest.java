package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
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
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.AiConfigService;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 工作区 → 会话绑定（2026-12-18）的服务端契约：
 *
 * <p>前端「工作区」选择器把项目映射为 {@code resourceType='project'} + {@code resourceId}
 * 随对话请求下发。本测试锁定编排层的持久化语义：
 * <ul>
 *   <li><b>新会话</b>：请求携带的资源绑定原样进 {@code createConversation}
 *       （进而落库 resource_type/resource_id 两列）——这是「每个项目里的会话都展示在
 *       项目里」的数据前提；</li>
 *   <li><b>续聊</b>：一律以既有会话为准，**不再调用 createConversation**，请求里的
 *       资源字段被忽略——绑定对单条会话不可变（中途换工作区由前端开新对话，
 *       服务端绝不改绑既有会话）。</li>
 * </ul>
 *
 * <p>project 类型上下文走 {@code buildContext} → {@code ProjectService.getProject}，
 * 测试桩返回完整 ProjectDto（与页面工作区清单同一 id 口径）。
 */
class CopilotServiceWorkspaceBindingTest {

  private static final String PATH = "/internal/copilot/chat";

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotConversationService conversationService;
  private AuditService auditService;
  private ProjectService projectService;
  private CopilotService service;

  private final java.util.ArrayDeque<Map<String, Object>> scripted = new java.util.ArrayDeque<>();

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    json = new JsonSupport(new ObjectMapper());
    tools = mock(CopilotTools.class);
    conversationService = mock(CopilotConversationService.class);
    auditService = mock(AuditService.class);
    projectService = mock(ProjectService.class);

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(aiConfigService.resolveChannel(anyString())).thenReturn(null);

    when(conversationService.createConversation(
            anyString(), anyString(), anyString(), anyString(), anyString()))
        .thenReturn(501L);
    when(conversationService.historyEnabled()).thenReturn(true);

    // 工作区绑定走 project 上下文：给工作区清单里的项目提供可读数据
    when(projectService.getProject(69L)).thenReturn(new ProjectDto(
        69L, "数据安全风险评估", "DS-69", "示例供应商", "张三", "ACTIVE", "描述",
        Instant.parse("2026-12-01T00:00:00Z"), Instant.parse("2026-12-18T00:00:00Z"),
        1L, "示例客户"));

    when(scanner.postMap(eq(PATH), any())).thenAnswer(invocation -> {
      Map<String, Object> next = scripted.pollFirst();
      return next == null ? Map.of("answer", "（脚本已用尽）") : next;
    });

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    service = new CopilotService(scanner, mock(FindingService.class), projectService,
        mock(ScanService.class), auditService, aiConfigService, json,
        conversationService, knowledge, tools, mock(CopilotActionService.class), true);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /** 新会话：请求的工作区绑定（project/69）原样写入 createConversation 并回显 contextSummary。 */
  @Test
  void 新会话把工作区绑定写进会话() {
    scripted.add(Map.of("answer", "项目概况回答。", "model", "test-model"));

    Map<String, Object> response = service.chatWithEvents(
        "/copilot", "project", "69", null, "评估一下这个项目", "risk",
        java.util.List.of(), "single", true, null, null);

    ArgumentCaptor<String> typeCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> idCaptor = ArgumentCaptor.forClass(String.class);
    verify(conversationService).createConversation(
        eq("/copilot"), typeCaptor.capture(), idCaptor.capture(), eq("评估一下这个项目"), anyString());
    assertThat(typeCaptor.getValue()).isEqualTo("project");
    assertThat(idCaptor.getValue()).isEqualTo("69");

    // 上下文摘要回显绑定（type=project + 项目名，来自服务端按 id 取数）
    @SuppressWarnings("unchecked")
    Map<String, Object> summary = (Map<String, Object>) response.get("contextSummary");
    assertThat(summary.get("type")).isEqualTo("project");
    assertThat(summary.get("id")).isEqualTo(69L);
    assertThat(summary.get("name")).isEqualTo("数据安全风险评估");
    assertThat(response.get("conversationId")).isEqualTo(501L);
  }

  /** 续聊：请求携带的资源绑定被忽略，绝不改绑既有会话（绑定不可变）。 */
  @Test
  void 续聊不改绑既有会话的资源绑定() {
    when(conversationService.ownsConversation(88L)).thenReturn(true);
    when(conversationService.hasRoom(88L)).thenReturn(true);
    when(conversationService.recentMessages(eq(88L), anyInt())).thenReturn(java.util.List.of());
    when(conversationService.orchestrationOf(88L)).thenReturn("single");
    // 续聊按请求口径取上下文（服务端按 id 取数）；会话绑定本身不会被改动
    when(projectService.getProject(77L)).thenReturn(new ProjectDto(
        77L, "另一项目", "DS-77", "供应商", "李四", "ACTIVE", "描述",
        Instant.parse("2026-12-01T00:00:00Z"), Instant.parse("2026-12-18T00:00:00Z"),
        1L, "示例客户"));
    scripted.add(Map.of("answer", "续聊回答。", "model", "test-model"));

    // 请求故意带上与既有会话不同的绑定（77 ≠ 88 会话的绑定）
    Map<String, Object> response = service.chatWithEvents(
        "/copilot", "project", "77", 88L, "继续", "risk",
        java.util.List.of(), "single", true, null, null);

    // 绑定不可变：续聊不再建会话（请求里的 77 不会覆盖）
    verify(conversationService, never()).createConversation(
        anyString(), anyString(), anyString(), anyString(), anyString());
    verify(conversationService).appendMessage(eq(88L), eq("user"), eq("继续"),
        any(), any());
    assertThat(response.get("conversationId")).isEqualTo(88L);
  }

  /** none 语义不回归：未选工作区（none）时按旧口径建会话。 */
  @Test
  void 未选工作区时保持none绑定语义() {
    scripted.add(Map.of("answer", "通用回答。", "model", "test-model"));

    service.chatWithEvents("/copilot", "none", "", null, "通用问题", "risk",
        java.util.List.of(), "single", true, null, null);

    verify(conversationService).createConversation(
        eq("/copilot"), eq("none"), eq(""), eq("通用问题"), anyString());
  }
}
