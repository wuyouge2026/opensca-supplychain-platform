package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.report.ReportCompositeService;
import com.opensca.api.report.ReportGenerationService;
import com.opensca.api.scan.ScanController.CreateRepoScanRequest;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
import com.opensca.api.security.TenantContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectService;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.web.server.ResponseStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 批次②三个写动作（report.generate / scan.create.repo / scan.cancel）的提案与确认契约。
 *
 * <p>沿用批次①两份测试的口径：纯 JUnit 5 + Mockito，无 Spring 上下文；INSERT / UPDATE 参数用
 * 捕获 varargs 断言。锁定的不变量：
 * <ul>
 *   <li><b>提案冻结具体 id 与参数</b>：report.generate 冻结 projectId + formats（+
 *       assessmentId），scan.create.repo 冻结 repoUrl/分支/preview，scan.cancel 冻结
 *       scanTaskId——确认时只读快照，绝不重新解析模型参数；</li>
 *   <li><b>可读拒绝</b>：格式非法、缺 repoUrl / scanTaskId、项目没有评估作业，都必须在落库前
 *       用一句人话说清怎么改，而不是 500；</li>
 *   <li><b>确认按动作分派到对应底层服务</b>并写 {@code source=copilot} 审计；扫描终态给出
 *       「已结束，无法取消」的可读失败而不是 500，配额 429 原样透出。</li>
 * </ul>
 */
class CopilotActionServiceBatch2Test {

  private static final String PROPOSAL_ID = "7c2d9a4e-1111-4c5e-8f90-1a2b3c4d5e6f";
  private static final Instant CREATED_AT = Instant.parse("2026-12-15T08:55:00Z");

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private AuditService auditService;
  private PermissionService permissionService;
  private CopilotConversationService conversationService;
  private ScanService scanService;
  private ReportGenerationService reportGenerationService;
  private ReportCompositeService reportCompositeService;
  private ChecklistAssessmentService assessmentService;
  private com.opensca.api.customer.CustomerService customerService;
  private com.opensca.api.asset.AssetService assetService;
  private com.opensca.api.ai.RemediationDraftService remediationDraftService;
  private JsonSupport json;
  private CopilotActionService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    findingService = mock(FindingService.class);
    projectService = mock(ProjectService.class);
    auditService = mock(AuditService.class);
    permissionService = mock(PermissionService.class);
    conversationService = mock(CopilotConversationService.class);
    scanService = mock(ScanService.class);
    reportGenerationService = mock(ReportGenerationService.class);
    reportCompositeService = mock(ReportCompositeService.class);
    assessmentService = mock(ChecklistAssessmentService.class);
    customerService = mock(com.opensca.api.customer.CustomerService.class);
    assetService = mock(com.opensca.api.asset.AssetService.class);
    remediationDraftService = mock(com.opensca.api.ai.RemediationDraftService.class);
    // 默认：当前用户被授予批次②涉及的三个权限码（+ 复核/复测，供通用路径复用）。
    when(permissionService.grantedTo(anySet())).thenReturn(
        Set.of("finding:review", "finding:retest", "report:export", "scan:create", "scan:cancel"));
    json = new JsonSupport(new ObjectMapper());
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service =
        new CopilotActionService(
            jdbcTemplate,
            findingService,
            projectService,
            json,
            auditService,
            permissionService,
            conversationService,
            scanService,
            reportGenerationService,
            reportCompositeService,
            assessmentService,
            customerService,
            assetService,
            remediationDraftService,
            mock(com.opensca.api.project.ProjectStageService.class),
            mock(com.opensca.api.project.ProjectStageEvidenceService.class),
            mock(com.opensca.api.project.ProjectExceptionService.class));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 提案：report.generate ───────────────────────────────────

  @Test
  void 标准报告提案冻结projectId_formats与摘要() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    Map<String, Object> result =
        service.propose(
            "report", 55L, "report.generate", Map.of("projectId", 9, "formats", List.of("HTML")));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("报告提案必须冻结具体项目与规范化后的格式，确认时不再重新解析")
        .containsEntry("projectId", 9)
        .containsEntry("projectName", "支付平台")
        .containsEntry("reportType", "standard")
        .containsEntry("formats", List.of("html"));
    assertThat(String.valueOf(frozen.get("summary")))
        .as("摘要要说明将基于最近一次已完成扫描生成哪些格式的报告")
        .contains("HTML")
        .contains("支付平台");
    assertThat(frozen.keySet())
        .as("关键词不得进入执行参数")
        .doesNotContain("projectKeyword");

    assertThat(result)
        .containsEntry("actionId", "report.generate")
        .containsEntry("actionName", "生成报告")
        .containsEntry("targetCount", 1)
        .containsEntry("projectName", "支付平台");
    assertThat(String.valueOf(result.get("summary"))).contains("HTML");
    assertThat(insert[4]).isEqualTo("report.generate");
    assertThat(((Number) insert[7]).intValue()).isEqualTo(1);
  }

  @Test
  void 报告格式缺省时默认html与json() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    service.propose("report", 55L, "report.generate", Map.of("projectId", 9));

    Map<String, Object> frozen = json.readMap((String) capturedInsertArgs()[5]);
    @SuppressWarnings("unchecked")
    List<String> formats = (List<String>) frozen.get("formats");
    assertThat(formats)
        .as("不指定 formats 时默认 html+json，与报告中心的默认一致")
        .containsExactly("html", "json");
  }

  @Test
  void 报告格式非法时拒绝且不落库() {
    assertThatThrownBy(
            () ->
                service.propose(
                    "report", 55L, "report.generate",
                    Map.of("projectId", 9, "formats", List.of("xlsx"))))
        .as("非法格式必须在提案阶段说清支持哪些，而不是确认后由渲染服务报错")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("xlsx")
        .hasMessageContaining("pdf");
    verifyNoInteractions(jdbcTemplate, reportGenerationService, reportCompositeService);
  }

  @Test
  void 综合报告带assessmentId时冻结作业id() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    service.propose(
        "report",
        55L,
        "report.generate",
        Map.of("projectId", 9, "reportType", "composite", "assessmentId", 33));

    Map<String, Object> frozen = json.readMap((String) capturedInsertArgs()[5]);
    assertThat(frozen)
        .containsEntry("reportType", "composite")
        .containsEntry("assessmentId", 33);
    assertThat(String.valueOf(frozen.get("summary"))).contains("综合报告").contains("33");
    verifyNoInteractions(assessmentService);
  }

  @Test
  void 综合报告未给assessmentId时自动解析最新作业() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));
    when(assessmentService.list(9L)).thenReturn(List.of(Map.of("assessmentId", 44L)));

    service.propose(
        "report", 55L, "report.generate", Map.of("projectId", 9, "reportType", "composite"));

    Map<String, Object> frozen = json.readMap((String) capturedInsertArgs()[5]);
    assertThat(frozen)
        .as("用户没给作业 id 时由服务端解析该项目最新作业并冻结，不把「最新」留给确认时再猜")
        .containsEntry("assessmentId", 44);
  }

  @Test
  void 综合报告且项目没有评估作业时给可读拒绝() {
    when(assessmentService.list(9L)).thenReturn(List.of());

    assertThatThrownBy(
            () ->
                service.propose(
                    "report", 55L, "report.generate",
                    Map.of("projectId", 9, "reportType", "composite")))
        .as("没有作业时不能沉默地降级成标准报告——用户要的是综合报告")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("综合报告")
        .hasMessageContaining("评估");
    verifyNoInteractions(jdbcTemplate, reportCompositeService);
  }

  @Test
  void 没有报告导出权限时拒绝且不落库() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("scan:create"));

    assertThatThrownBy(
            () -> service.propose("report", 55L, "report.generate", Map.of("projectId", 9)))
        .as("提案阶段必须与确认端点同一权限口径，否则用户拿到点下去必然 403 的卡片")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("report:export")
        .hasMessageContaining("权限");
    verifyNoInteractions(jdbcTemplate, reportGenerationService, reportCompositeService);
  }

  // ── 提案：scan.create.repo ──────────────────────────────────

  @Test
  void 仓库扫描提案冻结repoUrl并附配额与白名单提示() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    service.propose(
        "scan",
        55L,
        "scan.create.repo",
        Map.of("projectId", 9, "repoUrl", "https://git.example.com/a/b.git",
            "repoBranch", "dev", "preview", true));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .containsEntry("projectId", 9)
        .containsEntry("repoUrl", "https://git.example.com/a/b.git")
        .containsEntry("repoBranch", "dev")
        .containsEntry("preview", true);
    String summary = String.valueOf(frozen.get("summary"));
    assertThat(summary)
        .as("摘要必须带配额与白名单提示，让用户确认前就知道失败模式")
        .contains("2")
        .contains("白名单");
    verifyNoInteractions(scanService);
  }

  @Test
  void 仓库扫描缺少repoUrl时拒绝() {
    assertThatThrownBy(
            () -> service.propose("scan", 55L, "scan.create.repo", Map.of("projectId", 9)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("repoUrl");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  // ── 提案：scan.cancel ───────────────────────────────────────

  @Test
  void 取消扫描提案冻结scanTaskId与当前状态() {
    when(scanService.getTask(101L)).thenReturn(scanTask(101L, "RUNNING", "支付平台"));

    service.propose("scan", 55L, "scan.cancel", Map.of("scanTaskId", 101));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("取消提案冻结任务 id 与提案时的状态：确认时终态即给可读失败")
        .containsEntry("scanTaskId", 101)
        .containsEntry("scanStatus", "RUNNING");
    assertThat(String.valueOf(frozen.get("summary"))).contains("取消").contains("101");
    // getTask 就是租户校验：能读到的任务必然属于当前租户
  }

  @Test
  void 取消扫描任务不属于当前租户时拒绝() {
    when(scanService.getTask(101L)).thenThrow(new NotFoundException("扫描任务不存在: 101"));

    assertThatThrownBy(
            () -> service.propose("scan", 55L, "scan.cancel", Map.of("scanTaskId", 101)))
        .as("getTask 按租户过滤：他人的任务查不到，提案必须失败而不是照常落库")
        .isInstanceOf(NotFoundException.class);
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 取消扫描缺少scanTaskId时拒绝() {
    assertThatThrownBy(() -> service.propose("scan", 55L, "scan.cancel", Map.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("scanTaskId");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  @Test
  void 角色无权提案新动作时不落库() {
    assertThatThrownBy(
            () -> service.propose("report", 55L, "scan.cancel", Map.of("scanTaskId", 101)))
        .as("报告助手不应能取消扫描：角色收敛失败时不能有任何数据库交互")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("无权");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  // ── 确认：report.generate ───────────────────────────────────

  @Test
  void 确认标准报告调用生成服务并写copilot审计() {
    givenProposal(
        "report.generate",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "reportType", "standard",
            "formats", List.of("html", "json"),
            "summary", "将基于项目「支付平台」最近一次已完成的扫描生成 HTML/JSON 标准报告。"));
    when(reportGenerationService.generate(eq(9L), eq(List.of("html", "json"))))
        .thenReturn(Map.of("projectId", 9, "scanTaskId", 88, "reports", List.of()));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    assertThat(result).containsEntry("executed", true).containsEntry("targetCount", 1);
    verify(reportGenerationService).generate(9L, List.of("html", "json"));
    verifyNoInteractions(reportCompositeService);
    assertCopilotAudit("report.generate");
  }

  @Test
  void 确认综合报告调用综合报告服务() {
    givenProposal(
        "report.generate",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "reportType", "composite",
            "assessmentId", 33,
            "formats", List.of("html"),
            "summary", "将基于项目「支付平台」的检查表评估作业 #33 生成综合报告。"));
    when(reportCompositeService.generate(eq(9L), eq(33L), any()))
        .thenReturn(Map.of("reportId", 500L, "objectKey", "composite-reports/7/33/x.docx"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    assertThat(result).containsEntry("executed", true);
    verify(reportCompositeService).generate(eq(9L), eq(33L), any());
    verifyNoInteractions(reportGenerationService);
    assertCopilotAudit("report.generate");
  }

  // ── 确认：scan.create.repo ──────────────────────────────────

  @Test
  void 确认仓库扫描调用createRepoTask并回显扫描id() {
    givenProposal(
        "scan.create.repo",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "repoUrl", "https://git.example.com/a/b.git",
            "repoBranch", "dev",
            "preview", true,
            "formats", List.of("html", "json"),
            "summary", "将对项目「支付平台」发起仓库扫描。"));
    when(scanService.createRepoTask(any())).thenReturn(scanTask(501L, "QUEUED", "支付平台"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<CreateRepoScanRequest> request =
        ArgumentCaptor.forClass(CreateRepoScanRequest.class);
    verify(scanService).createRepoTask(request.capture());
    assertThat(request.getValue().projectId()).isEqualTo(9L);
    assertThat(request.getValue().repoUrl()).isEqualTo("https://git.example.com/a/b.git");
    assertThat(request.getValue().repoBranch()).isEqualTo("dev");
    assertThat(request.getValue().preview()).as("preview 布尔必须原样透传").isTrue();
    assertThat(request.getValue().formats())
        .as("CreateRepoScanRequest 的 formats 是 CSV 字符串，由冻结列表拼接而来")
        .isEqualTo("html,json");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("确认结果必须回显创建出的扫描任务 id，用户才知道去哪看进度")
        .containsEntry("scanTaskId", 501L)
        .containsEntry("ok", true);
    assertCopilotAudit("scan.create.repo");
  }

  @Test
  void 确认仓库扫描配额429原样透出() {
    givenProposal(
        "scan.create.repo",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "repoUrl", "https://git.example.com/a/b.git",
            "repoBranch", "",
            "preview", false,
            "summary", "将对项目「支付平台」发起仓库扫描。"));
    when(scanService.createRepoTask(any()))
        .thenThrow(
            new ResponseStatusException(
                org.springframework.http.HttpStatus.TOO_MANY_REQUESTS,
                "该项目正在运行的仓库扫描已达上限 2，请稍后重试"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("429 是底层服务的可读业务结果：原样透出给用户，不能变成 500，也不能标 EXECUTED")
        .isInstanceOf(ResponseStatusException.class)
        .satisfies(
            ex ->
                assertThat(((ResponseStatusException) ex).getStatusCode())
                    .isEqualTo(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 确认：scan.cancel ───────────────────────────────────────

  @Test
  void 确认取消扫描调用cancelTask并写审计() {
    givenProposal(
        "scan.cancel",
        Map.of("scanTaskId", 101, "scanStatus", "RUNNING", "summary", "将取消扫描任务 #101。"));
    when(scanService.cancelTask(101L)).thenReturn(scanTask(101L, "CANCELLED", "支付平台"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    assertThat(result).containsEntry("executed", true).containsEntry("targetCount", 1);
    verify(scanService).cancelTask(101L);
    assertCopilotAudit("scan.cancel");
  }

  @Test
  void 确认取消已终态扫描给可读失败() {
    givenProposal(
        "scan.cancel",
        Map.of("scanTaskId", 101, "scanStatus", "COMPLETED", "summary", "将取消扫描任务 #101。"));
    when(scanService.cancelTask(101L))
        .thenThrow(new StateConflictException("任务状态不允许取消: COMPLETED"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("终态扫描取消必须在确认时给出「已结束，无法取消」式的人话，而不是 500")
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("已结束")
        .hasMessageContaining("无法取消")
        .hasMessageContaining("COMPLETED");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 确认：权限与通用路径 ─────────────────────────────────────

  @Test
  void 确认端点按动作判权_无权限时403() {
    // 注解表达不了「按 action_id 变」的权限码：判权移入服务内，按提案动作取码。
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("scan:create"));
    givenProposal(
        "report.generate",
        Map.of(
            "projectId", 9,
            "reportType", "standard",
            "formats", List.of("html"),
            "summary", "将生成 HTML 标准报告。"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(com.opensca.api.common.ForbiddenException.class)
        .hasMessageContaining("report:export");
    verify(reportGenerationService, never()).generate(anyLong(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 待确认列表对新动作带摘要() {
    Map<String, Object> row =
        proposalRow(
            "scan.cancel",
            json.write(
                Map.of(
                    "scanTaskId", 101,
                    "scanStatus", "RUNNING",
                    "summary",
                    "将取消项目「支付平台」的扫描任务 #101（当前状态 RUNNING）。")),
            json.write(List.of(Map.of("scanTaskId", 101, "status", "RUNNING"))));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(row));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .as("刷新后的卡片要能显示「将做什么」：新动作没有 status/comment，摘要就是卡片主体")
        .containsEntry("actionId", "scan.cancel")
        .containsEntry("actionName", "取消扫描")
        .containsEntry("summary", "将取消项目「支付平台」的扫描任务 #101（当前状态 RUNNING）。");
  }

  @Test
  void 待确认列表显式下发提案生命周期proposalStatus且status保持动作参数值() {
    // status 键是「动作参数里的状态」（finding 复核目标 / 阶段目标状态），前端 finding 卡直接
    // 消费；提案自身的生命周期状态不能覆写它——SELECT_PENDING 只取 PENDING，显式命名
    // proposalStatus 消除「两个状态共用一个键」的歧义。
    Map<String, Object> row =
        proposalRow(
            "finding.review",
            json.write(Map.of("status", "FIXED", "comment", "升级到 2.17.1")),
            json.write(List.of(Map.of("findingId", 11, "title", "原型污染漏洞", "severity", "high"))));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(row));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .as("proposalStatus 是提案生命周期状态（恒 PENDING）；status 仍是动作参数里的状态")
        .containsEntry("proposalStatus", "PENDING")
        .containsEntry("status", "FIXED");
  }

  // ── 过期提案灰态（P2 过期 UX）────────────────────────────────

  @Test
  void 待确认列表过期条目带expired标记且SQL放宽到30分钟灰态窗口() {
    Map<String, Object> fresh = proposalRow("scan.cancel", json.write(Map.of("summary", "新提案")),
        json.write(List.of()));
    Map<String, Object> stale = proposalRow("scan.cancel", json.write(Map.of("summary", "旧提案")),
        json.write(List.of()), Instant.now().minusSeconds(60));

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    when(jdbcTemplate.query(sql.capture(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(fresh, stale));

    List<Map<String, Object>> items = service.pending();

    assertThat(sql.getValue().replaceAll("\\s+", " "))
        .as("WHERE 必须是 expires_at > cutoff（cutoff=now-30min）而不是 expires_at > now："
            + "已过期条目要回到列表里以灰态展示，被 confirm 走 EXPIRED 终态清理")
        .contains("status = 'PENDING' AND expires_at > ?")
        .contains("tenant_id = ? AND user_id = ?");
    assertThat(items).hasSize(2);
    assertThat(items.get(0)).containsEntry("expired", false);
    assertThat(items.get(1))
        .as("expires_at 已过的条目必须显式下发 expired=true，前端按它渲染灰态")
        .containsEntry("expired", true);
  }

  @Test
  void 确认过期提案先置EXPIRED终态再409_事务内独立提交() {
    org.springframework.transaction.PlatformTransactionManager tm =
        mock(org.springframework.transaction.PlatformTransactionManager.class);
    when(tm.getTransaction(any(org.springframework.transaction.TransactionDefinition.class)))
        .thenReturn(mock(org.springframework.transaction.TransactionStatus.class));
    service = new CopilotActionService(
        jdbcTemplate, findingService, projectService, json, auditService, permissionService,
        conversationService, scanService, reportGenerationService, reportCompositeService,
        assessmentService, customerService, assetService, remediationDraftService,
        mock(com.opensca.api.project.ProjectStageService.class),
        mock(com.opensca.api.project.ProjectStageEvidenceService.class),
        mock(com.opensca.api.project.ProjectExceptionService.class),
        tm);
    givenProposal(
        "scan.cancel",
        Map.of("scanTaskId", 101, "scanStatus", "RUNNING", "summary", "将取消扫描任务 #101。"));
    // 把提案行改成已过期：confirm 必须走「置 EXPIRED + 409」路径
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(
            proposalRow(
                "scan.cancel",
                json.write(Map.of("scanTaskId", 101, "summary", "将取消扫描任务 #101。")),
                json.write(List.of()),
                Instant.now().minusSeconds(60)));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("过期提案不可执行是硬约束：409 语义保持不变，只是库态先对齐 UI")
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("过期");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(sql.capture(), params.capture());
    assertThat(sql.getValue().replaceAll("\\s+", " "))
        .as("过期行要在 409 之前被置为 EXPIRED 终态（幂等 WHERE status='PENDING'），"
            + "且必须经 REQUIRES_NEW 独立事务提交——外层事务会随 409 回滚")
        .contains("SET status = 'EXPIRED'")
        .contains("status = 'PENDING'");
    assertThat(params.getValue())
        .as("owner 三参数 + proposal id，按 MARK_EXPIRED 的占位符顺序")
        .containsExactly(PROPOSAL_ID, 7L, 1L);
    verifyNoInteractions(auditService);
  }

  // ── helpers ────────────────────────────────────────────────

  private void givenProposal(String actionId, Map<String, Object> frozen) {
    Map<String, Object> row = proposalRow(actionId, json.write(frozen), json.write(List.of()));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(row);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
  }

  private Map<String, Object> proposalRow(String actionId, String argsJson, String previewJson) {
    return proposalRow(actionId, argsJson, previewJson, Instant.now().plusSeconds(600));
  }

  private Map<String, Object> proposalRow(
      String actionId, String argsJson, String previewJson, Instant expiresAt) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", PROPOSAL_ID);
    row.put("conversationId", null);
    row.put("actionId", actionId);
    row.put("argsJson", argsJson);
    row.put("previewJson", previewJson);
    row.put("targetCount", 1);
    row.put("status", "PENDING");
    row.put("expiresAt", expiresAt);
    row.put("createdAt", CREATED_AT);
    return row;
  }

  private void assertCopilotAudit(String expectedActionId) {
    ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService)
        .record(eq("alice"), action.capture(), anyString(), eq(PROPOSAL_ID), detail.capture());
    assertThat(action.getValue())
        .as("审计动作名是稳定契约，前端/排障都按它查")
        .isEqualTo("COPILOT_ACTION_EXECUTE");
    assertThat(detail.getValue())
        .as("动作执行审计必须带来源与提案 id：单独一条审计也能说清「谁确认了哪份提案」")
        .containsEntry("source", "copilot")
        .containsEntry("proposalId", PROPOSAL_ID)
        .containsEntry("actionId", expectedActionId);
  }

  /** 捕获唯一一次 INSERT，返回其 varargs 参数快照。 */
  private Object[] capturedInsertArgs() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sql.capture(), params.capture());
    assertThat(sql.getValue()).contains("INSERT INTO copilot_action_proposal");
    return params.getValue();
  }

  private static com.opensca.api.project.ProjectDto project(long id, String name) {
    return new com.opensca.api.project.ProjectDto(
        id, name, "PAY-1", null, null, "ACTIVE", null, Instant.EPOCH, Instant.EPOCH, null, null);
  }

  private static ScanTaskDto scanTask(long id, String status, String projectName) {
    return new ScanTaskDto(
        id,
        "scan_test",
        9L,
        projectName,
        "scanner-1",
        "",
        "",
        "",
        List.of("html"),
        status,
        0,
        Map.of(),
        null,
        null,
        null,
        Instant.EPOCH,
        Instant.EPOCH);
  }
}
