package com.opensca.api.ai.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanController;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scan.ScanTaskDto;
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
import org.springframework.web.server.ResponseStatusException;

/**
 * 上传制品扫描动作（{@code scan.create.upload}）的提案与确认契约。
 *
 * <p>沿用批次②③测试的口径：纯 JUnit 5 + Mockito，INSERT / UPDATE 参数用捕获 varargs 断言。
 * 锁定的不变量：
 * <ul>
 *   <li><b>提案冻结 objectKey</b>：附件对话端点已把文件落到对象存储，提案只冻结它上传时的
 *       对象键与原始文件名——确认时绝不重新解析模型参数；</li>
 *   <li><b>缺 objectKey 在落库前拒绝</b>：没有对象键的提案点下去必然失败；</li>
 *   <li><b>确认调 {@link ScanService#createObjectTask}</b>（与「已直传对象登记」同一服务路径），
 *       结果回显创建出的任务 id，审计带 {@code source=copilot}；配额 429 原样透出；</li>
 *   <li><b>权限码 {@code scan:create}</b>，提案与确认同一口径。</li>
 * </ul>
 */
class CopilotActionServiceUploadScanTest {

  private static final String PROPOSAL_ID = "8c2d9a4e-2222-4c5e-8f90-1a2b3c4d5e6f";

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private AuditService auditService;
  private PermissionService permissionService;
  private CopilotConversationService conversationService;
  private ScanService scanService;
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
    when(permissionService.grantedTo(anySet()))
        .thenReturn(Set.of("scan:create"));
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
            mock(com.opensca.api.report.ReportGenerationService.class),
            mock(com.opensca.api.report.ReportCompositeService.class),
            mock(com.opensca.api.checklist.ChecklistAssessmentService.class),
            mock(com.opensca.api.customer.CustomerService.class),
            mock(com.opensca.api.asset.AssetService.class),
            mock(com.opensca.api.ai.RemediationDraftService.class),
            mock(com.opensca.api.project.ProjectStageService.class),
            mock(com.opensca.api.project.ProjectStageEvidenceService.class),
            mock(com.opensca.api.project.ProjectExceptionService.class));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 注册表契约 ─────────────────────────────────────────────

  @Test
  void 上传扫描动作已登记且scan与risk角色可提案() {
    CopilotActionRegistry.ActionDef action = CopilotActionRegistry.find("scan.create.upload");
    assertThat(action).as("附件对话是上传扫描的唯一聊天入口，动作必须已登记").isNotNull();
    assertThat(action.permission()).isEqualTo("scan:create");
    assertThat(CopilotActionRegistry.belongsToAgent("scan", "scan.create.upload")).isTrue();
    // risk（默认角色）也允许提案上传扫描：用户在默认会话说「评估刚上传的制品」就要出提案卡
    assertThat(CopilotActionRegistry.belongsToAgent("risk", "scan.create.upload")).isTrue();
    assertThat(CopilotActionRegistry.belongsToAgent("report", "scan.create.upload")).isFalse();
  }

  // ── 提案 ───────────────────────────────────────────────────

  @Test
  void 上传扫描提案冻结objectKey与制品名并附大小() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    Map<String, Object> result =
        service.propose(
            "scan",
            55L,
            "scan.create.upload",
            Map.of(
                "projectId", 9,
                "objectKey", "uploads/scan_abc123/app.zip",
                "sourceObjectName", "app.zip",
                "sizeBytes", 1024L * 1024 * 8));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("提案冻结对象键与原始文件名；确认时按快照执行，不重新解析模型参数")
        .containsEntry("projectId", 9)
        .containsEntry("objectKey", "uploads/scan_abc123/app.zip")
        .containsEntry("sourceObjectName", "app.zip");
    assertThat(String.valueOf(frozen.get("summary")))
        .as("摘要要让人在确认前看清将扫哪个文件、多大、属于哪个项目")
        .contains("app.zip")
        .contains("8.0 MB")
        .contains("支付平台");
    assertThat(insert[4]).isEqualTo("scan.create.upload");
    assertThat(result).containsEntry("actionId", "scan.create.upload").containsEntry("targetCount", 1);
  }

  @Test
  void 上传扫描缺少objectKey时拒绝且不落库() {
    assertThatThrownBy(
            () -> service.propose("scan", 55L, "scan.create.upload", Map.of("projectId", 9)))
        .as("没有对象键的提案点下去必然失败：必须在落库前拒绝")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("objectKey");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  @Test
  void 上传扫描缺少projectId时拒绝() {
    assertThatThrownBy(
            () ->
                service.propose(
                    "scan", 55L, "scan.create.upload",
                    Map.of("objectKey", "uploads/scan_abc123/app.zip")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("projectId");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  @Test
  void 上传扫描提案无权限时拒绝() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("scan:cancel"));

    assertThatThrownBy(
            () ->
                service.propose(
                    "scan", 55L, "scan.create.upload",
                    Map.of("projectId", 9, "objectKey", "uploads/x/a.zip")))
        .as("提案阶段与确认端点同一权限口径，否则用户拿到点下去必然 403 的卡片")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("scan:create");
    verifyNoInteractions(jdbcTemplate, scanService);
  }

  // ── 确认 ───────────────────────────────────────────────────

  @Test
  void 确认上传扫描调用createObjectTask并回显扫描id() {
    givenProposal(
        "scan.create.upload",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "objectKey", "uploads/scan_abc123/app.zip",
            "sourceObjectName", "app.zip",
            "formats", List.of("html", "json"),
            "summary", "将基于上传制品「app.zip」(8.0 MB) 为项目「支付平台」发起扫描。"));
    when(scanService.createObjectTask(any())).thenReturn(scanTask(601L, "QUEUED", "支付平台"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<ScanController.CreateObjectScanRequest> request =
        ArgumentCaptor.forClass(ScanController.CreateObjectScanRequest.class);
    verify(scanService).createObjectTask(request.capture());
    assertThat(request.getValue().projectId()).isEqualTo(9L);
    assertThat(request.getValue().inputObjectKey())
        .as("确认走「已上传对象」同一服务路径，对象键来自提案快照")
        .isEqualTo("uploads/scan_abc123/app.zip");
    assertThat(request.getValue().sourceObjectName()).isEqualTo("app.zip");
    assertThat(request.getValue().formats()).isEqualTo("html,json");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("确认结果必须回显创建出的扫描任务 id，用户才知道去哪看进度")
        .containsEntry("scanTaskId", 601L)
        .containsEntry("ok", true);
    assertCopilotAudit("scan.create.upload");
  }

  @Test
  void 确认上传扫描缺objectKey时给可读失败() {
    givenProposal(
        "scan.create.upload",
        Map.of("projectId", 9, "objectKey", "", "summary", "将基于上传制品发起扫描。"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("冻结参数缺对象键属于坏数据：不能标 EXECUTED 而什么都没做")
        .isInstanceOf(com.opensca.api.common.StateConflictException.class)
        .hasMessageContaining("objectKey");
    verify(scanService, never()).createObjectTask(any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 确认上传扫描配额429原样透出() {
    givenProposal(
        "scan.create.upload",
        Map.of(
            "projectId", 9,
            "objectKey", "uploads/scan_abc123/app.zip",
            "sourceObjectName", "app.zip",
            "summary", "将基于上传制品「app.zip」发起扫描。"));
    when(scanService.createObjectTask(any()))
        .thenThrow(
            new ResponseStatusException(
                org.springframework.http.HttpStatus.TOO_MANY_REQUESTS,
                "平台正在运行的上传扫描已达上限 3，请稍后重试"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("429 是底层服务的可读业务结果：原样透出，不能变成 500，也不能标 EXECUTED")
        .isInstanceOf(ResponseStatusException.class)
        .satisfies(
            ex ->
                assertThat(((ResponseStatusException) ex).getStatusCode())
                    .isEqualTo(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 确认上传扫描无权限时403() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("report:export"));
    givenProposal(
        "scan.create.upload",
        Map.of(
            "projectId", 9,
            "objectKey", "uploads/scan_abc123/app.zip",
            "summary", "将基于上传制品发起扫描。"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(com.opensca.api.common.ForbiddenException.class)
        .hasMessageContaining("scan:create");
    verify(scanService, never()).createObjectTask(any());
    verifyNoInteractions(auditService);
  }

  @Test
  void 待确认列表能带出上传扫描摘要() {
    Map<String, Object> row =
        proposalRow(
            "scan.create.upload",
            json.write(
                Map.of(
                    "projectId", 9,
                    "objectKey", "uploads/scan_abc123/app.zip",
                    "summary", "将基于上传制品「app.zip」(8.0 MB) 为项目「支付平台」发起扫描。")),
            json.write(List.of(Map.of("objectKey", "uploads/scan_abc123/app.zip"))));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(row));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .containsEntry("actionId", "scan.create.upload")
        .containsEntry("summary", "将基于上传制品「app.zip」(8.0 MB) 为项目「支付平台」发起扫描。");
  }

  // ── helpers ────────────────────────────────────────────────

  private void givenProposal(String actionId, Map<String, Object> frozen) {
    Map<String, Object> row = proposalRow(actionId, json.write(frozen), json.write(List.of()));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(row);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
  }

  private Map<String, Object> proposalRow(String actionId, String argsJson, String previewJson) {
    Map<String, Object> row = new java.util.LinkedHashMap<>();
    row.put("id", PROPOSAL_ID);
    row.put("conversationId", null);
    row.put("actionId", actionId);
    row.put("argsJson", argsJson);
    row.put("previewJson", previewJson);
    row.put("targetCount", 1);
    row.put("status", "PENDING");
    row.put("expiresAt", Instant.now().plusSeconds(600));
    row.put("createdAt", Instant.parse("2026-12-16T08:55:00Z"));
    return row;
  }

  private void assertCopilotAudit(String expectedActionId) {
    ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService)
        .record(eq("alice"), action.capture(), anyString(), eq(PROPOSAL_ID), detail.capture());
    assertThat(action.getValue()).isEqualTo("COPILOT_ACTION_EXECUTE");
    assertThat(detail.getValue())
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
