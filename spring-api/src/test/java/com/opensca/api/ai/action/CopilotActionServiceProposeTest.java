package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotConversationService;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.security.TenantContext;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 提案生成（解析 + 冻结 + 落库）的契约测试。
 *
 * <p>锁定的四类约束，失败任何一条都意味着「用户确认的东西」和「实际执行的东西」可能不一致：
 * <ul>
 *   <li><b>超限拒绝而不是截断</b>：命中 9 条却只冻结 5 条，用户会以为 9 条全改了；</li>
 *   <li><b>冻结具体 id</b>：args_json 里只能是解析后的 findingIds，不能留关键词——否则确认时
 *       模型再改一次筛选条件，执行的就是另一批数据；</li>
 *   <li><b>预览是给人看的</b>：每条目标都要能列出标题/严重度/组件，确认卡片才可核对；</li>
 *   <li><b>无权限不落库</b>：角色收敛失败必须发生在任何数据库交互之前。</li>
 * </ul>
 *
 * <p>纯 JUnit 5 + Mockito：没有 Spring 上下文。INSERT 参数通过捕获 {@code JdbcTemplate.update}
 * 的 varargs 快照断言，因此测试的是"服务要写什么"，不是"数据库最终存了什么"（后者由 Task 9
 * 在容器里核对）。
 */
class CopilotActionServiceProposeTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  /** INSERT 参数里的下标（与 CopilotActionService 的列顺序一一对应）。 */
  private static final int COL_TENANT_ID = 1;

  private static final int COL_USER_ID = 2;
  private static final int COL_CONVERSATION_ID = 3;
  private static final int COL_ACTION_ID = 4;
  private static final int COL_ARGS_JSON = 5;
  private static final int COL_PREVIEW_JSON = 6;
  private static final int COL_TARGET_COUNT = 7;

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private PermissionService permissionService;
  private CopilotConversationService conversationService;
  private JsonSupport json;
  private CopilotActionService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    findingService = mock(FindingService.class);
    projectService = mock(ProjectService.class);
    permissionService = mock(PermissionService.class);
    // 默认：当前用户（USER）被授予 finding:review。没有授权的用例自己覆盖这个桩。
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("finding:review"));
    // 真实 JsonSupport（真实序列化），只 mock 数据访问：断言要落在最终写进 args_json 的文本上。
    json = new JsonSupport(new ObjectMapper());
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    conversationService = mock(CopilotConversationService.class);
    service = new CopilotActionService(
        jdbcTemplate,
        findingService,
        projectService,
        json,
        mock(AuditService.class),
        permissionService,
        conversationService,
        mock(com.opensca.api.scan.ScanService.class),
        mock(com.opensca.api.report.ReportGenerationService.class),
        mock(com.opensca.api.report.ReportCompositeService.class),
        mock(com.opensca.api.checklist.ChecklistAssessmentService.class),
        mock(com.opensca.api.customer.CustomerService.class),
        mock(com.opensca.api.asset.AssetService.class),
        mock(com.opensca.api.ai.RemediationDraftService.class));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 命中超过上限时拒绝并说明条数() {
    when(findingService.listFindings(9L, null, null)).thenReturn(findings(9));

    IllegalArgumentException ex = assertThrows(
        IllegalArgumentException.class,
        () -> service.propose(
            "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED")),
        "命中 9 条、上限 5 条时必须抛错，不能悄悄只处理前 5 条");

    assertThat(ex.getMessage())
        .as("异常 message 直接给用户看，必须同时说明命中条数与上限")
        .contains("9")
        .contains("5");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 命中0条时拒绝() {
    when(findingService.listFindings(9L, null, null)).thenReturn(List.of());

    assertThatThrownBy(
            () -> service.propose(
                "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("没有命中");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 提案把解析后的id冻结进args_json() {
    when(projectService.searchProjects("支付平台", null))
        .thenReturn(List.of(project(9L, "支付平台", "PAY-1")));
    // 必须桩住 getProject：projectName 会在提案时一并冻结进 args_json（见 CopilotActionService
    // 第 7 步）。不桩的话 mock 返回 null → 项目名退化成空串，"args_json 不含项目名" 就成了
    // 一条在真实环境里反过来的断言（生产输出恰恰包含项目名）。
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台", "PAY-1"));
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(
            finding(101L, "log4j 反序列化", "critical", "log4j-core"),
            finding(102L, "jackson 反序列化", "high", "jackson-databind")));

    Map<String, Object> result = service.propose(
        "remediation",
        55L,
        "finding.review",
        Map.of(
            "projectKeyword", "支付平台",
            "status", "FIXED",
            "comment", "升级到 2.17.1"));

    Object[] insert = capturedInsertArgs();
    String argsJson = (String) insert[COL_ARGS_JSON];
    Map<String, Object> frozen = json.readMap(argsJson);

    assertThat(frozen.get("status"))
        .as("状态按校验通过的值原样冻结")
        .isEqualTo("FIXED");
    assertThat(frozen.get("comment")).isEqualTo("升级到 2.17.1");
    assertThat(((Number) frozen.get("projectId")).longValue())
        .as("项目关键词必须解析成具体 projectId 一并冻结")
        .isEqualTo(9L);
    @SuppressWarnings("unchecked")
    List<Integer> frozenIds = (List<Integer>) frozen.get("findingIds");
    assertThat(frozenIds)
        .as("冻结的是解析后的具体 id，确认时不再重新解析")
        .containsExactly(101, 102);
    assertThat(frozen)
        .as("项目名随参数一起冻结：刷新恢复的卡片读快照，不重新查项目")
        .containsEntry("projectName", "支付平台");
    assertThat(argsJson)
        .as(
            "关键词只是本次解析的输入，不得作为关键词进入执行参数；但解析出的项目名必须被冻结"
                + "（生产输出本来就包含它——断言「不含项目名」只会因为没桩 getProject 而假绿）")
        .doesNotContain("projectKeyword")
        .contains("支付平台");
    assertThat(((Number) insert[COL_TARGET_COUNT]).intValue()).isEqualTo(2);

    assertThat(insert[COL_TENANT_ID]).isEqualTo(7L);
    assertThat(insert[COL_USER_ID]).isEqualTo(1L);
    assertThat(insert[COL_CONVERSATION_ID]).isEqualTo(55L);
    assertThat(insert[COL_ACTION_ID]).isEqualTo("finding.review");
    assertThat(result)
        .containsEntry("actionId", "finding.review")
        .containsEntry("actionName", "风险复核")
        .containsEntry("targetCount", 2);
    assertThat(result.get("proposalId")).as("提案 id 使用 36 位 UUID 文本").isInstanceOf(String.class);
    assertThat(result.get("expiresAt")).isNotNull();
  }

  @Test
  void 预览逐条列出风险标题() throws Exception {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(
            finding(101L, "log4j 反序列化", "critical", "log4j-core"),
            finding(102L, "jackson 反序列化", "high", "jackson-databind")));

    service.propose(
        "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED"));

    String previewJson = (String) capturedInsertArgs()[COL_PREVIEW_JSON];
    List<Map<String, Object>> preview =
        MAPPER.readValue(previewJson, new TypeReference<List<Map<String, Object>>>() {});

    assertThat(preview).hasSize(2);
    assertThat(preview.get(0))
        .as("确认卡片要能逐条展示「改哪一条」")
        .containsEntry("findingId", 101)
        .containsEntry("title", "log4j 反序列化")
        .containsEntry("severity", "critical")
        .containsEntry("componentName", "log4j-core");
    assertThat(preview.get(1))
        .containsEntry("findingId", 102)
        .containsEntry("title", "jackson 反序列化")
        .containsEntry("severity", "high")
        .containsEntry("componentName", "jackson-databind");
  }

  @Test
  void 提案返回卡片需要的目标状态项目名与备注() {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j 反序列化", "critical", "log4j-core")));
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台", "PAY-1"));

    Map<String, Object> result =
        service.propose(
            "remediation",
            55L,
            "finding.review",
            Map.of("projectId", 9, "status", "fixed", "comment", "升级到 2.17.1"));

    assertThat(result)
        .as("确认卡片必须能写明「改成什么状态 / 哪个项目 / 什么备注」")
        .containsEntry("projectName", "支付平台")
        .containsEntry("status", "FIXED")
        .containsEntry("comment", "升级到 2.17.1");
  }

  @Test
  void 备注为空时提案返回空串而不是null() {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j 反序列化", "critical", "log4j-core")));

    Map<String, Object> result =
        service.propose(
            "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED"));

    // 前端按空串省略「备注」行；返回 null 会让契约多一种形态
    assertThat(result).containsEntry("comment", "");
  }

  @Test
  void 当前用户没有复核权限时拒绝且不落库() {
    // /chat 本身不需要权限，但「确认执行」需要 finding:review。若提案阶段不查，用户会拿到一张
    // 点下去必然 403 的卡片——死路必须在发卡之前断掉，而不是在点击之后。
    when(permissionService.grantedTo(Set.of("USER"))).thenReturn(Set.of("scan:create"));

    assertThatThrownBy(
            () -> service.propose(
                "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .as("异常 message 会直接成为聊天气泡的答案，必须说清缺哪个权限")
        .hasMessageContaining("finding:review")
        .hasMessageContaining("权限");

    verifyNoInteractions(jdbcTemplate, findingService, projectService);
  }

  @Test
  void 管理员即使授权表为空也允许提案() {
    // 与确认端点同口径：AuthInterceptor 对 ADMIN 恒定放行（权限表配错时不能把管理员锁死在门外）。
    // 提案侧若严格要求「授权集合必须包含 finding:review」，就会出现「管理员能确认、却不能提案」。
    TenantContext.set(new AuthService.SessionUser(2L, "root", "Root", "ADMIN", 0L, 7L));
    when(permissionService.grantedTo(Set.of("ADMIN"))).thenReturn(Set.of());
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j 反序列化", "critical", "log4j-core")));
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台", "PAY-1"));

    Map<String, Object> result =
        service.propose(
            "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "FIXED"));

    assertThat(result).containsEntry("targetCount", 1);
    verify(jdbcTemplate).update(anyString(), any(Object[].class));
  }

  @Test
  void 角色无权时不落库() {
    assertThatThrownBy(
            () -> service.propose(
                "risk", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("无权");

    verifyNoInteractions(jdbcTemplate);
    verifyNoInteractions(findingService, projectService);
  }

  @Test
  void 未知动作不落库() {
    assertThatThrownBy(
            () -> service.propose(
                "remediation", 55L, "finding.delete", Map.of("projectId", 9, "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不支持的动作");

    verifyNoInteractions(jdbcTemplate);
    verifyNoInteractions(findingService, projectService);
  }

  @Test
  void 复核状态带首尾空白时在落库前拒绝() {
    // 注册表的校验不做 trim：下游 submitReview 会 toUpperCase 后错过全部 case，静默不改状态。
    // 服务层必须原样把模型给的状态交给校验器，不能先 trim 掉空白。
    assertThatThrownBy(
            () -> service.propose(
                "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "CONFIRMED ")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("复核状态");

    verifyNoInteractions(jdbcTemplate);
    verifyNoInteractions(findingService, projectService);
  }

  @Test
  void 冻结状态统一为大写() {
    // 注册表大小写不敏感（"fixed" 合法），但下游 submitReview 只把 finding.status 上浮成 FIXED，
    // 却把原值写进 finding_review.status。冻结时归一，历史里才不会出现 fixed/FIXED 两种读法。
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j 反序列化", "critical", "log4j-core")));

    service.propose(
        "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "fixed"));

    Map<String, Object> frozen = json.readMap((String) capturedInsertArgs()[COL_ARGS_JSON]);
    assertThat(frozen)
        .as("小写输入也要冻结成大写，且不得 trim 后放行带空白的值")
        .containsEntry("status", "FIXED");
  }

  @Test
  void 项目关键字命中多个时拒绝而不是随便挑一个() {
    when(projectService.searchProjects("支付", null))
        .thenReturn(List.of(project(9L, "支付平台", "PAY-1"), project(10L, "支付网关", "PAY-2")));

    assertThatThrownBy(
            () -> service.propose(
                "remediation", 55L, "finding.review", Map.of("projectKeyword", "支付", "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("2")
        .hasMessageContaining("projectId");

    verifyNoInteractions(jdbcTemplate);
    verifyNoInteractions(findingService);
  }

  @Test
  void 项目关键字命中0个时拒绝() {
    when(projectService.searchProjects("不存在的项目", null)).thenReturn(List.of());

    assertThatThrownBy(
            () -> service.propose(
                "remediation",
                55L,
                "finding.review",
                Map.of("projectKeyword", "不存在的项目", "status", "CONFIRMED")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("没有找到");

    verifyNoInteractions(jdbcTemplate);
    verifyNoInteractions(findingService);
  }

  // ── helpers ──────────────────────────────────────────────

  /** 捕获唯一一次 INSERT，返回其 varargs 参数快照。 */
  private Object[] capturedInsertArgs() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sql.capture(), params.capture());
    assertThat(sql.getValue()).contains("INSERT INTO copilot_action_proposal");
    return params.getValue();
  }

  private List<FindingDto> findings(int count) {
    List<FindingDto> rows = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      rows.add(finding(101L + i, "风险 " + (i + 1), "high", "component-" + (i + 1)));
    }
    return rows;
  }

  private static FindingDto finding(long id, String title, String severity, String component) {
    Instant at = Instant.parse("2026-01-01T00:00:00Z");
    return new FindingDto(
        id,
        100L,
        9L,
        null,
        title,
        severity,
        component,
        "1.0.0",
        "OPEN",
        null,
        null,
        null,
        null,
        null,
        Map.of(),
        List.of(),
        List.of(),
        at,
        at);
  }

  private static ProjectDto project(long id, String name, String code) {
    return new ProjectDto(
        id, name, code, null, null, "ACTIVE", null, Instant.EPOCH, Instant.EPOCH, null, null);
  }
}