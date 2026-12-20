package com.opensca.api.ai.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.ai.RemediationDraftService;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerService;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.report.ReportCompositeService;
import com.opensca.api.report.ReportGenerationService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantContext;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * HITL（人机协同）关闭态的自动确认契约（V36 工具栏批次）。
 *
 * <p>锁定的安全边界：
 * <ul>
 *   <li><b>硬底线不可自动确认</b>：即使 hitl=false，破坏性动作
 *       （scan.create.repo / scan.create.upload / customer.create / project.create /
 *       asset.create / finding.retest）仍保持 PENDING，绝不自动执行；</li>
 *   <li><b>安全清单可自动确认一次</b>：hitl=false 时 report.generate / remediation.generate /
 *       scan.cancel / finding.review 在提案（propose）阶段即执行，提案状态直接进入 EXECUTED，
 *       审计带 {@code autoConfirmed:true}；</li>
 *   <li><b>hitl=true（默认）绝不改变现有行为</b>：任何动作都只提案，等用户点确认。</li>
 * </ul>
 *
 * <p>自动确认复用 {@link CopilotActionService#confirm} 的同一执行与审计路径（不重写第二份
 * 执行逻辑）；marker 列不存在于表结构中，审计旗标通过执行后回填 detail 的方式锁定。
 */
class CopilotActionServiceHitlTest {

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private PermissionService permissionService;
  private AuditService auditService;
  private CopilotActionService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    findingService = mock(FindingService.class);
    projectService = mock(ProjectService.class);
    permissionService = mock(PermissionService.class);
    auditService = mock(AuditService.class);
    // 自动确认需要执行权限：测试用户持有全部相关权限码
    when(permissionService.grantedTo(anySet()))
        .thenReturn(Set.of("finding:review", "report:export", "scan:cancel", "remediation:draft",
            "finding:retest"));
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台", "PAY-1"));
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service = new CopilotActionService(
        jdbcTemplate,
        findingService,
        projectService,
        new JsonSupport(new ObjectMapper()),
        auditService,
        permissionService,
        mock(CopilotConversationService.class),
        mock(ScanService.class),
        mock(ReportGenerationService.class),
        mock(ReportCompositeService.class),
        mock(ChecklistAssessmentService.class),
        mock(CustomerService.class),
        mock(AssetService.class),
        mock(RemediationDraftService.class),
        mock(com.opensca.api.project.ProjectStageService.class),
        mock(com.opensca.api.project.ProjectStageEvidenceService.class),
        mock(com.opensca.api.project.ProjectExceptionService.class));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 安全清单判定（纯静态口径，供 CopilotService 与本服务共用） ──

  @Test
  void 安全清单恰好包含四个动作() {
    assertThat(CopilotActionService.HITL_AUTO_CONFIRM_ACTIONS).containsExactlyInAnyOrder(
        "report.generate", "remediation.generate", "scan.cancel", "finding.review");
  }

  @Test
  void 硬底线动作不在安全清单内() {
    for (String destructive : List.of(
        CopilotActionRegistry.SCAN_CREATE_REPO,
        CopilotActionRegistry.SCAN_CREATE_UPLOAD,
        CopilotActionRegistry.CUSTOMER_CREATE,
        CopilotActionRegistry.PROJECT_CREATE,
        CopilotActionRegistry.ASSET_CREATE,
        CopilotActionRegistry.FINDING_RETEST,
        // 阶段编排三动作（2026-12-19）：提案≠执行，一律走确认闸门，不进自动确认清单
        CopilotActionRegistry.STAGE_TRANSITION,
        CopilotActionRegistry.EVIDENCE_ADD,
        CopilotActionRegistry.EXCEPTION_CREATE,
        // 例外撤销（2026-12-20 收尾批）：改既有审批状态，同样只走确认闸门
        CopilotActionRegistry.EXCEPTION_REVOKE)) {
      assertThat(CopilotActionService.HITL_AUTO_CONFIRM_ACTIONS)
          .as("破坏性动作 %s 绝不能进自动确认清单", destructive)
          .doesNotContain(destructive);
    }
  }

  // ── hitl=true（默认）：行为与改造前完全一致 ────────────────

  @Test
  void hitl默认开启时安全动作也只提案不执行() {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j", "high", "log4j-core")));

    Map<String, Object> result = service.propose(
        "remediation", 55L, "finding.review",
        Map.of("projectId", 9, "status", "CONFIRMED"), true);

    assertThat(result).containsEntry("actionId", "finding.review");
    assertThat(result).doesNotContainKey("executed");
    // 只有一次 INSERT（提案行），没有任何执行副作用
    verify(jdbcTemplate).update(anyString(), any(Object[].class));
  }

  // ── hitl=false：安全清单动作自动确认 ───────────────────────

  /** confirm 的 requireOwned 查询返回刚落库的 PENDING 提案（桩在 queryForObject 上）。 */
  private void givenProposalReadable(String proposalId, String actionId, String argsJson,
      String previewJson, int targetCount) {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(invocation -> {
          org.springframework.jdbc.core.RowMapper<?> mapper = invocation.getArgument(1);
          java.sql.ResultSet rs = org.mockito.Mockito.mock(java.sql.ResultSet.class);
          org.mockito.Mockito.when(rs.getString("id")).thenReturn(proposalId);
          org.mockito.Mockito.when(rs.getObject("conversation_id")).thenReturn(55L);
          org.mockito.Mockito.when(rs.getString("action_id")).thenReturn(actionId);
          org.mockito.Mockito.when(rs.getString("args_json")).thenReturn(argsJson);
          org.mockito.Mockito.when(rs.getString("preview_json")).thenReturn(previewJson);
          org.mockito.Mockito.when(rs.getInt("target_count")).thenReturn(targetCount);
          org.mockito.Mockito.when(rs.getString("status")).thenReturn("PENDING");
          org.mockito.Mockito.when(rs.getTimestamp("expires_at")).thenReturn(
              java.sql.Timestamp.from(Instant.now().plusSeconds(600)));
          org.mockito.Mockito.when(rs.getTimestamp("created_at")).thenReturn(
              java.sql.Timestamp.from(Instant.now()));
          return mapper.mapRow(rs, 0);
        });
    // MARK_EXECUTED 条件 UPDATE 命中 1 行
    when(jdbcTemplate.update(org.mockito.ArgumentMatchers.contains(
            "UPDATE copilot_action_proposal"), any(Object[].class))).thenReturn(1);
  }

  /** 从捕获的 INSERT varargs 里抽出行值，桥接到 confirm 的读路径（同一行数据往返）。 */
  private void givenProposalReadableFromInsert() {
    org.mockito.Mockito.when(jdbcTemplate.update(
            org.mockito.ArgumentMatchers.contains("INSERT INTO copilot_action_proposal"),
            any(Object[].class)))
        .thenAnswer(invocation -> {
          // INSERT 列顺序（varargs）：sql=0, proposalId=1, tenantId=2, userId=3,
          // conversationId=4, actionId=5, argsJson=6, previewJson=7, targetCount=8
          Object proposalIdArg = invocation.getArgument(1);
          Object actionIdArg = invocation.getArgument(5);
          Object argsJsonArg = invocation.getArgument(6);
          Object previewJsonArg = invocation.getArgument(7);
          Object targetCountArg = invocation.getArgument(8);
          givenProposalReadable(String.valueOf(proposalIdArg),
              String.valueOf(actionIdArg), String.valueOf(argsJsonArg),
              String.valueOf(previewJsonArg),
              ((Number) targetCountArg).intValue());
          return 1;
        });
  }

  @Test
  void hitl关闭时安全清单动作自动确认并带审计旗标() {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j", "high", "log4j-core")));

    // 先落库（捕获 INSERT 生成的提案 id），再让 confirm 能读回同一行
    givenProposalReadableFromInsert();

    Map<String, Object> result = service.propose(
        "remediation", 55L, "finding.review",
        Map.of("projectId", 9, "status", "CONFIRMED"), false);

    assertThat(result)
        .as("自动确认的提案直接返回执行结果")
        .containsEntry("executed", true)
        .containsEntry("autoConfirmed", true)
        .containsEntry("actionId", "finding.review");
    // 审计带 autoConfirmed:true
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(anyString(), anyString(), anyString(), anyString(), detail.capture());
    assertThat(detail.getValue()).containsEntry("autoConfirmed", true);
  }

  // ── 硬底线：hitl=false 也绝不自动执行 ─────────────────────

  @Test
  void hitl关闭时破坏性动作仍然只提案不执行() {
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j", "high", "log4j-core")));

    Map<String, Object> result = service.propose(
        "remediation", 55L, "finding.retest", Map.of("projectId", 9), false);

    assertThat(result)
        .as("复测是硬底线：关闭 HITL 也只提案")
        .doesNotContainKey("executed");
    assertThat(result).containsEntry("actionId", "finding.retest");
    verify(jdbcTemplate).update(anyString(), any(Object[].class));
    // 复测路径没有任何审计（未执行）：只要确认没有 record 调用即可
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void hitl关闭时报告生成自动确认() {
    ReportGenerationService reportGenerationService = mock(ReportGenerationService.class);
    when(reportGenerationService.generate(org.mockito.ArgumentMatchers.anyLong(), any()))
        .thenReturn(Map.of("id", 1L, "name", "report-1"));
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台", "PAY-1"));
    service = new CopilotActionService(
        jdbcTemplate,
        findingService,
        projectService,
        new JsonSupport(new ObjectMapper()),
        auditService,
        permissionService,
        mock(CopilotConversationService.class),
        mock(ScanService.class),
        reportGenerationService,
        mock(ReportCompositeService.class),
        mock(ChecklistAssessmentService.class),
        mock(CustomerService.class),
        mock(AssetService.class),
        mock(RemediationDraftService.class),
        mock(com.opensca.api.project.ProjectStageService.class),
        mock(com.opensca.api.project.ProjectStageEvidenceService.class),
        mock(com.opensca.api.project.ProjectExceptionService.class));
    givenProposalReadableFromInsert();

    Map<String, Object> result = service.propose(
        "report", 55L, "report.generate",
        Map.of("projectId", 9, "formats", List.of("html")), false);

    assertThat(result).containsEntry("executed", true).containsEntry("autoConfirmed", true);
    // 审计带 autoConfirmed:true
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> reportDetail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(anyString(), anyString(), anyString(), anyString(), reportDetail.capture());
    assertThat(reportDetail.getValue()).containsEntry("autoConfirmed", true);
  }

  // ── 权限闸门：自动确认同样要求执行权限 ─────────────────────

  @Test
  void hitl关闭但无权限时安全动作拒绝且不落库() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("scan:create"));
    when(findingService.listFindings(9L, null, null))
        .thenReturn(List.of(finding(101L, "log4j", "high", "log4j-core")));

    assertThatThrownBy(() -> service.propose(
        "remediation", 55L, "finding.review",
        Map.of("projectId", 9, "status", "CONFIRMED"), false))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("finding:review");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  // ── helpers ──────────────────────────────────────────────

  private static FindingDto finding(long id, String title, String severity, String component) {
    Instant at = Instant.parse("2026-01-01T00:00:00Z");
    return new FindingDto(
        id, 100L, 9L, null, title, severity, component, "1.0.0", "OPEN",
        null, null, null, null, null, Map.of(), List.of(), List.of(), at, at);
  }

  private static ProjectDto project(long id, String name, String code) {
    return new ProjectDto(
        id, name, code, null, null, "ACTIVE", null, Instant.EPOCH, Instant.EPOCH, null, null);
  }
}
