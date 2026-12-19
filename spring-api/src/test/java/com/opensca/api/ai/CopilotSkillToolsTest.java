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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 技能工具（{@code skill} / {@code skill.script}）的分派与渐进式披露接线。
 *
 * <p>锁定：
 * <ul>
 *   <li>skill 工具返回完整技能包 JSON（manifest/正文/分节/文件清单），并写统计；</li>
 *   <li>skill.script 工具委托 CopilotSkillScriptRunner；</li>
 *   <li>两个工具对所有智能体可用（PRIVILEGED_TOOLS 特批，不随角色收敛消失）；
 *       内部名 {@code skill.script} 的线上名恰好是 {@code skill_script}（往返无损）；</li>
 *   <li>系统提示包含技能目录（name + description 逐行），不包含技能正文（渐进式披露）；</li>
 *   <li>目录超 2000 字符时截断并标注（提示预算纪律）。</li>
 * </ul>
 */
class CopilotSkillToolsTest {

  @TempDir
  Path root;

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private JsonSupport json;
  private CopilotTools tools;
  private CopilotSkillService skillService;
  private CopilotSkillScriptRunner scriptRunner;
  private CopilotSkillStats stats;
  private AuditService auditService;
  private CopilotService service;

  @BeforeEach
  void setUp() throws Exception {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    json = new JsonSupport(new ObjectMapper());
    tools = new CopilotTools(mock(FindingService.class), mock(ScanService.class),
        mock(com.opensca.api.checklist.ChecklistAssessmentService.class),
        mock(ProjectService.class), mock(com.opensca.api.license.LicensePolicyService.class),
        mock(com.opensca.api.report.ReportService.class),
        mock(com.opensca.api.asset.AssetService.class),
        mock(RemediationDraftService.class),
        mock(com.opensca.api.graph.GraphService.class), scanner,
        mock(com.opensca.api.compliance.ComplianceService.class),
        mock(com.opensca.api.score.ProjectRiskScoreService.class),
        mock(com.opensca.api.evidence.EvidenceService.class),
        mock(com.opensca.api.sbom.SbomService.class),
        mock(com.opensca.api.project.ProjectStageService.class),
        mock(com.opensca.api.project.ProjectExceptionService.class),
        json);
    skillService = new CopilotSkillService(root.toString(),
        mock(JdbcTemplate.class), mock(AuditService.class));
    stats = mock(CopilotSkillStats.class);
    auditService = mock(AuditService.class);
    scriptRunner = new CopilotSkillScriptRunner(skillService, stats, auditService);

    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "好的。"));

    // 部署一个出厂技能作为可加载对象
    Files.createDirectories(root.resolve("platform-operations"));
    Files.writeString(root.resolve("platform-operations").resolve("SKILL.md"),
        CopilotDefaultSkills.skillMd("platform-operations"), StandardCharsets.UTF_8);

    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    service = new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), auditService, aiConfigService, json,
        mock(CopilotConversationService.class),
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class)),
        tools, mock(CopilotActionService.class), true);
    service.setSkillCollaborators(skillService, scriptRunner, stats);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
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
  void skill工具_加载技能返回完整包并写统计() {
    Map<String, Object> result = tools.execute("skill", Map.of("name", "platform-operations"));

    assertThat(result.get("ok")).isEqualTo(true);
    Map<?, ?> data = (Map<?, ?>) result.get("data");
    assertThat(data.get("name")).isEqualTo("platform-operations");
    assertThat(String.valueOf(data.get("body"))).contains("平台操作地图");
    assertThat(data.get("files")).isInstanceOf(List.class);
    verify(stats).touch("platform-operations", true);
  }

  @Test
  void skill工具_技能不存在时返回可读错误并记失败() {
    Map<String, Object> result = tools.execute("skill", Map.of("name", "no-such-skill"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("不存在");
    verify(stats).touch("no-such-skill", false);
  }

  @Test
  void skill工具_缺name参数时拒绝() {
    Map<String, Object> result = tools.execute("skill", Map.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("name");
  }

  @Test
  void skill点script工具_委托脚本执行器() throws Exception {
    // 未部署脚本：走执行器的可读拒绝路径（这里验证的是委托，不是执行器细节）
    Map<String, Object> result = tools.execute("skill.script",
        Map.of("skill", "platform-operations", "script", "scripts/missing.cmd"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("脚本");
    // 执行器的结果要回写工具名（前端 toolCalls 列表展示用）
    assertThat(result.get("tool")).isEqualTo("skill.script");
  }

  @Test
  void skill点script工具_缺参数时拒绝() {
    Map<String, Object> result = tools.execute("skill.script", Map.of("skill", "x"));

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("script");
  }

  @Test
  void 技能工具_对所有角色可用_线上名往返无损() {
    for (Map<String, Object> agent : CopilotAgents.all()) {
      String id = String.valueOf(agent.get("id"));
      assertThat(CopilotAgents.allows(CopilotAgents.find(id), "skill"))
          .as("角色 %s 必须持有 skill 工具（渐进式披露的入口对全部角色开放）", id)
          .isTrue();
      assertThat(CopilotAgents.allows(CopilotAgents.find(id), "skill.script")).isTrue();
    }
    assertThat(CopilotTools.names()).contains("skill", "skill.script");
    // 单射不变式：两个名字都能无损换成线上名再换回来（CopilotToolNamesTest 全量守卫的子集）
    assertThat(CopilotToolNames.fromWire(CopilotToolNames.toWire("skill.script")))
        .isEqualTo("skill.script");
    assertThat(CopilotToolNames.toWire("skill.script")).isEqualTo("skill_script");
  }

  @Test
  void 系统提示包含技能目录_不含技能正文() {
    service.chat("/", "none", "", null, "你好", "risk");

    String prompt = systemContent();
    assertThat(prompt).contains("可用技能");
    assertThat(prompt).contains("platform-operations");
    // 渐进式披露的关键断言：目录只带 name + description，不带正文
    assertThat(prompt).contains("等保 2.0 第三级评估要点");
    assertThat(prompt).doesNotContain("## 否决门（veto gate）");
  }

  @Test
  void 结构化请求携带skill与skill点script工具定义() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    service.chat("/", "none", "", null, "你好", "risk");
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    Map<String, Object> body = (Map<String, Object>) payload.getValue();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> sentTools = (List<Map<String, Object>>) body.get("tools");

    List<String> names = sentTools.stream()
        .map(entry -> String.valueOf(((Map<?, ?>) entry.get("function")).get("name")))
        .toList();
    assertThat(names).as("skill 工具必须随结构化请求下发").contains("skill");
    assertThat(names).contains("skill_script");
  }

  @Test
  void 技能目录超限时截断并标注() {
    String truncated = CopilotService.skillDirectoryForPrompt(List.of(
        Map.of("name", "skill-one", "description", "d1".repeat(400)),
        Map.of("name", "skill-two", "description", "d2".repeat(400)),
        Map.of("name", "skill-three", "description", "d3".repeat(400)),
        Map.of("name", "skill-four", "description", "d4".repeat(400)),
        Map.of("name", "skill-five", "description", "d5".repeat(400)),
        Map.of("name", "skill-six", "description", "d6".repeat(400))));

    assertThat(truncated.length()).isLessThanOrEqualTo(2200);
    assertThat(truncated).contains("目录过长已截断");
    // 已放进去的条目完整；被截掉的技能名不出现
    assertThat(truncated).contains("skill-one");
    assertThat(truncated).doesNotContain("skill-six");
  }
}
