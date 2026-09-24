package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.AiConfigService;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.core.io.ClassPathResource;

/**
 * Copilot 回答质量的**确定性一半**：黄金用例里的「该给模型的事实」是否真的进了提示词。
 *
 * <p>为什么需要它（与实跑评测的分工）：
 * <ul>
 *   <li>本类不需要大模型，随时可跑——它回答"模型有没有拿到依据"；</li>
 *   <li>{@code scripts/eval-copilot-qa.py} 才是"模型答得好不好"，需要真配一个大模型才能跑；</li>
 *   <li>两者共用同一份用例（{@code resources/ai/copilot-golden.json}），避免两处漂移。</li>
 * </ul>
 *
 * <p>用例里带 {@code fixture} 的那几条才在本类验证（其余是纯线上场景：它们的期望只能对着真实
 * 数据与大模型判，硬造 fixture 会测出一个假的结论）——但**每条用例都必须有 {@code answer_rules}**，
 * 否则那条用例在实跑侧等于没被检查，本类会因此红灯。
 */
class CopilotGoldenTest {

  private static final String GOLDEN_RESOURCE = "ai/copilot-golden.json";

  private final JsonSupport json = new JsonSupport(new ObjectMapper());

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private static Map<String, Object> golden() {
    try (InputStream in = new ClassPathResource(GOLDEN_RESOURCE).getInputStream()) {
      return new JsonSupport(new ObjectMapper()).readMap(new String(in.readAllBytes(), StandardCharsets.UTF_8));
    } catch (Exception e) {
      throw new IllegalStateException("读不到黄金用例（检查 resources/ai/copilot-golden.json）", e);
    }
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> cases() {
    return (List<Map<String, Object>>) golden().get("cases");
  }

  /** 用例不能"只问不验"：没有 answer_rules 的用例在实跑侧是空转。 */
  @Test
  void everyCaseCarriesAnswerRules() {
    List<String> empty = new ArrayList<>();
    for (Map<String, Object> item : cases()) {
      Map<String, Object> rules = asMap(item.get("answer_rules"));
      if (rules.isEmpty()) {
        empty.add(String.valueOf(item.get("id")));
      }
    }
    assertTrue(empty.isEmpty(), "这些用例没有 answer_rules，实跑侧等于没检查：" + empty);
  }

  /** 每条用例的问题不能为空（空问题的答案无意义）。 */
  @Test
  void everyCaseAsksSomething() {
    for (Map<String, Object> item : cases()) {
      String question = String.valueOf(item.getOrDefault("question", ""));
      assertFalse(question.isBlank(), "用例缺少 question：" + item.get("id"));
    }
  }

  /**
   * 核心断言：带 fixture 的用例，其 {@code prompt_facts} 必须出现在**发给模型的用户消息**里。
   *
   * <p>只查用户消息（数据区+问题），不查系统消息：系统消息是知识库，两者的失败含义不同——
   * 事实没进数据区，模型就只能靠知识库猜，这正是要防的。
   */
  @Test
  void fixtureFactsReachTheModel() {
    List<String> failures = new ArrayList<>();
    int checked = 0;
    for (Map<String, Object> item : cases()) {
      Map<String, Object> fixture = asMap(item.get("fixture"));
      if (fixture.isEmpty()) {
        continue;
      }
      checked++;
      String caseId = String.valueOf(item.get("id"));
      String userContent = userContentFor(item, fixture, caseId);
      for (Object fact : asList(item.get("prompt_facts"))) {
        String expected = String.valueOf(fact);
        if (!userContent.contains(expected)) {
          failures.add(caseId + " 缺少「" + expected + "」");
        }
      }
    }
    assertTrue(checked >= 4, "带 fixture 的用例太少（当前 " + checked + "），确定性一半覆盖不住");
    assertTrue(failures.isEmpty(), "以下事实没进发给模型的数据区：" + failures);
  }

  // ── 用例 → 真实服务装配（按 fixture 类型造 mock 数据） ────────────────

  @SuppressWarnings("unchecked")
  private String userContentFor(Map<String, Object> item, Map<String, Object> fixture, String caseId) {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    FindingService findingService = mock(FindingService.class);
    ProjectService projectService = mock(ProjectService.class);
    ScanService scanService = mock(ScanService.class);
    AuditService auditService = mock(AuditService.class);
    AiConfigService aiConfigService = mock(AiConfigService.class);
    CopilotConversationService conversations = mock(CopilotConversationService.class);

    Map<String, Object> config = new LinkedHashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-eval");
    config.put("llm_model", "eval-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(scanner.postMap(eq("/internal/copilot/chat"), any()))
        .thenReturn(Map.of("answer", "（评测用占位回答，不调真模型）", "model", "eval-model"));

    switch (String.valueOf(fixture.get("type"))) {
      case "finding" -> {
        Map<String, Object> finding = asMap(fixture.get("finding"));
        long id = ((Number) finding.get("id")).longValue();
        when(findingService.getFinding(eq(id))).thenReturn(findingDto(finding));
      }
      case "project" -> {
        Map<String, Object> project = asMap(fixture.get("project"));
        long id = ((Number) project.get("id")).longValue();
        when(projectService.getProject(eq(id))).thenReturn(new ProjectDto(
            id,
            String.valueOf(project.get("name")),
            String.valueOf(project.get("code")),
            null, null,
            String.valueOf(project.getOrDefault("status", "ACTIVE")),
            null, null, null));
      }
      default -> throw new IllegalStateException("未知 fixture 类型（用例 " + caseId + "）: "
          + fixture.get("type"));
    }

    CopilotService service = new CopilotService(scanner, findingService, projectService, scanService,
        auditService, aiConfigService, json, conversations, new CopilotKnowledge(), new CopilotTools(
            findingService, scanService, mock(com.opensca.api.checklist.ChecklistAssessmentService.class), json,
            new CopilotKnowledge()));
    TenantContext.set(new AuthService.SessionUser(1L, "eval", "Evaluator", "ADMIN", 0L, 1L));

    Map<String, Object> context = asMap(item.get("context"));
    String resourceId = String.valueOf(context.getOrDefault("resourceId", ""));
    if (!resourceId.matches("\\d{1,18}")) {
      // "AUTO" 表示“由评测侧发现真实 id”：确定性测试从 fixture 取，线上由脚本发现。
      resourceId = String.valueOf(fixtureId(fixture));
    }
    service.chat(
        "/eval",
        String.valueOf(context.getOrDefault("resourceType", "none")),
        resourceId,
        null,
        String.valueOf(item.get("question")));

    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    org.mockito.Mockito.verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    @SuppressWarnings("unchecked")
    List<Map<String, String>> messages =
        (List<Map<String, String>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return messages.get(messages.size() - 1).get("content");
  }

  /** fixture 自身的主键（确定性测试在 resourceId 为 AUTO 时用它）。 */
  private static long fixtureId(Map<String, Object> fixture) {
    Map<String, Object> inner = asMap(fixture.get(String.valueOf(fixture.get("type"))));
    return ((Number) inner.get("id")).longValue();
  }

  /** fixture 里只有展示字段；raw_json 的 extra 原样透传（平台口径就是从它算出来的）。 */
  private static FindingDto findingDto(Map<String, Object> fixture) {
    Map<String, Object> raw = new LinkedHashMap<>();
    raw.put("extra_data", asMap(fixture.get("extra")));
    raw.put("rule_id", fixture.get("ruleId"));
    raw.put("description", fixture.get("title"));
    return new FindingDto(
        ((Number) fixture.get("id")).longValue(),
        null,
        fixture.get("projectId") == null ? null : ((Number) fixture.get("projectId")).longValue(),
        String.valueOf(fixture.getOrDefault("title", "")),
        String.valueOf(fixture.getOrDefault("severity", "")),
        String.valueOf(fixture.getOrDefault("componentName", "")),
        String.valueOf(fixture.getOrDefault("componentVersion", "")),
        String.valueOf(fixture.getOrDefault("status", "OPEN")),
        null, null, null, null, null, raw, List.of(), List.of(), Instant.now(), Instant.now());
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> asMap(Object value) {
    return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
  }

  @SuppressWarnings("unchecked")
  private static List<Object> asList(Object value) {
    return value instanceof List<?> list ? (List<Object>) list : List.of();
  }
}
