package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotConversationService;
import com.opensca.api.ai.RemediationDraftService;
import com.opensca.api.asset.AssetController.UpsertAssetRequest;
import com.opensca.api.asset.AssetDto;
import com.opensca.api.asset.AssetService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.customer.CustomerService;
import com.opensca.api.project.ProjectController.CreateProjectRequest;
import com.opensca.api.report.ReportCompositeService;
import com.opensca.api.report.ReportGenerationService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectDto;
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
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 批次③四个写动作（customer.create / project.create / remediation.generate / asset.create）
 * 的提案与确认契约。
 *
 * <p>沿用批次①②的口径：纯 JUnit 5 + Mockito，无 Spring 上下文；INSERT 参数用捕获 varargs 断言。
 * 锁定的不变量：
 * <ul>
 *   <li><b>提案冻结具体 id 与参数</b>：project.create 冻结解析后的 customerId（关键字不进执行参数），
 *       remediation.generate 冻结 findingId，asset.create 冻结 projectId + name/version——确认时
 *       只读快照，绝不重新解析模型参数；</li>
 *   <li><b>可读拒绝</b>：客户名命中多个、跨租户 customerId、缺名称、AI 不可用，都必须在落库前
 *       用一句人话说清怎么改；</li>
 *   <li><b>确认按动作分派到对应底层服务</b>（CustomerService / ProjectService /
 *       RemediationDraftService / AssetService）并写 {@code source=copilot} 审计；</li>
 *   <li><b>AI 不可用的 503 原样透出</b>：那是带人话的业务结果，提案保持 PENDING 可重试。</li>
 * </ul>
 */
class CopilotActionServiceBatch3Test {

  private static final String PROPOSAL_ID = "3a9c1b2d-4444-4c5e-8f90-1a2b3c4d5e6f";
  private static final Instant CREATED_AT = Instant.parse("2026-12-15T09:10:00Z");

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private AuditService auditService;
  private PermissionService permissionService;
  private CopilotConversationService conversationService;
  private CustomerService customerService;
  private AssetService assetService;
  private RemediationDraftService remediationDraftService;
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
    customerService = mock(CustomerService.class);
    assetService = mock(AssetService.class);
    remediationDraftService = mock(RemediationDraftService.class);
    // 默认：当前用户被授予批次③涉及的三个权限码（+ 复核/复测，供通用路径复用）。
    when(permissionService.grantedTo(anySet())).thenReturn(
        Set.of("finding:review", "finding:retest", "project:edit", "remediation:draft",
            "asset:edit"));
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
            mock(ScanService.class),
            mock(ReportGenerationService.class),
            mock(ReportCompositeService.class),
            mock(ChecklistAssessmentService.class),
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

  // ── 提案：customer.create ───────────────────────────────────

  @Test
  void 客户建档提案冻结名称编号与描述() {
    Map<String, Object> result =
        service.propose(
            "risk", 55L, "customer.create",
            Map.of("name", "某市大数据局", "code", "CUST-001", "description", "2026 网络安全检查"));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("建档提案冻结的字段就是创建参数本身：没有 id 需要解析，也没有关键字可留")
        .containsEntry("name", "某市大数据局")
        .containsEntry("code", "CUST-001")
        .containsEntry("description", "2026 网络安全检查");
    assertThat(String.valueOf(frozen.get("summary")))
        .as("提案摘要按设计口径：将创建客户「X」")
        .contains("将创建客户")
        .contains("某市大数据局");

    assertThat(result)
        .containsEntry("actionId", "customer.create")
        .containsEntry("actionName", "创建客户")
        .containsEntry("targetCount", 1);
    assertThat(insert[4]).isEqualTo("customer.create");
    assertThat(((Number) insert[7]).intValue()).isEqualTo(1);
  }

  @Test
  void 客户建档缺少名称时拒绝() {
    assertThatThrownBy(() -> service.propose("risk", 55L, "customer.create", Map.of()))
        .as("名称是建档的最小信息：缺了必须在提案阶段说清，而不是确认后由服务层报错")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("name");
    verifyNoInteractions(jdbcTemplate, customerService);
  }

  @Test
  void 客户建档权限复用project_edit_无权限时拒绝() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("asset:edit"));

    assertThatThrownBy(
            () -> service.propose("risk", 55L, "customer.create", Map.of("name", "客户甲")))
        .as("客户建档复用 project:edit（权限表无 customer:edit）：提案与确认必须同一口径")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("project:edit")
        .hasMessageContaining("权限");
    verifyNoInteractions(jdbcTemplate, customerService);
  }

  // ── 提案：project.create ────────────────────────────────────

  @Test
  void 项目建档按关键字解析唯一客户并冻结customerId() {
    when(customerService.list())
        .thenReturn(List.of(customerRow(11L, "某市大数据局"), customerRow(12L, "某市卫健委")));
    when(customerService.get(11L)).thenReturn(customer(11L, "某市大数据局"));

    service.propose(
        "risk", 55L, "project.create",
        Map.of("name", "政务云供应链评估", "customerKeyword", "大数据局"));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("客户 id 由服务端解析并冻结：确认时不再按关键字重猜")
        .containsEntry("name", "政务云供应链评估")
        .containsEntry("customerId", 11);
    assertThat(frozen.keySet())
        .as("关键字不得进入执行参数")
        .doesNotContain("customerKeyword");
    assertThat(String.valueOf(frozen.get("summary"))).contains("某市大数据局");
  }

  @Test
  void 项目建档关键字命中多个客户时拒绝() {
    when(customerService.list())
        .thenReturn(List.of(customerRow(11L, "某市大数据局甲"), customerRow(12L, "某市大数据局乙")));

    assertThatThrownBy(
            () ->
                service.propose(
                    "risk", 55L, "project.create",
                    Map.of("name", "项目X", "customerKeyword", "大数据局")))
        .as("写操作按模糊匹配随便挑一个客户等于让用户确认了他没看过的归属关系")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("2")
        .hasMessageContaining("customerId");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 项目建档关键字没有命中客户时拒绝() {
    when(customerService.list()).thenReturn(List.of(customerRow(11L, "某市卫健委")));

    assertThatThrownBy(
            () ->
                service.propose(
                    "risk", 55L, "project.create",
                    Map.of("name", "项目X", "customerKeyword", "不存在客户")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不存在客户");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 项目建档跨租户customerId时拒绝() {
    // get 按 tenant_id 收窄：他人的客户查不到，统一 404（不泄露存在性）
    when(customerService.get(99L))
        .thenThrow(new NotFoundException("客户不存在: 99"));

    assertThatThrownBy(
            () ->
                service.propose(
                    "risk", 55L, "project.create", Map.of("name", "项目X", "customerId", 99)))
        .as("跨租户的 customerId 必须在提案阶段就失败，而不是确认时才发现")
        .isInstanceOf(NotFoundException.class);
    verifyNoInteractions(jdbcTemplate, projectService);
  }

  @Test
  void 项目建档不挂客户时合法() {
    service.propose("risk", 55L, "project.create", Map.of("name", "独立评估项目"));

    Map<String, Object> frozen = json.readMap((String) capturedInsertArgs()[5]);
    assertThat(frozen)
        .as("归属客户是可选项：两者都没给时项目暂不挂客户（建档后可在客户详情登记）")
        .containsEntry("name", "独立评估项目");
    assertThat(frozen.keySet()).doesNotContain("customerId");
  }

  // ── 提案：remediation.generate ──────────────────────────────

  @Test
  void 草稿生成提案冻结findingId并预检AI可用性() {
    when(findingService.getFinding(202L)).thenReturn(finding(202L, "log4j 远程代码执行", "critical"));
    when(remediationDraftService.status())
        .thenReturn(Map.of("enabled", true, "llmAvailable", true, "available", true));

    Map<String, Object> result =
        service.propose("remediation", 55L, "remediation.generate", Map.of("findingId", 202));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .as("草稿提案冻结 findingId 与风险摘要：确认时只按 id 生成，不重新解析")
        .containsEntry("findingId", 202)
        .containsEntry("findingTitle", "log4j 远程代码执行");
    assertThat(String.valueOf(frozen.get("summary"))).contains("草稿").contains("人工审核");

    assertThat(result).containsEntry("actionId", "remediation.generate").containsEntry("targetCount", 1);
    // status() 是提案阶段预检的合法交互；但 createDraft 只能发生在用户确认之后（提案本身照常落库）
    verify(remediationDraftService).status();
    verify(remediationDraftService, never()).createDraft(202L);
  }
  @Test
  void 草稿生成提案时AI未配置给可读拒绝() {
    when(findingService.getFinding(202L)).thenReturn(finding(202L, "log4j 远程代码执行", "critical"));
    when(remediationDraftService.status())
        .thenReturn(Map.of("enabled", true, "llmAvailable", false, "available", false));

    assertThatThrownBy(
            () -> service.propose("remediation", 55L, "remediation.generate", Map.of("findingId", 202)))
        .as("AI 不可用是「确认后必然失败」的失败模式：必须在提案阶段就告诉用户怎么修")
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("AI 大模型")
        .hasMessageContaining("Endpoint");
    verify(remediationDraftService, never()).createDraft(202L);
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 草稿生成提案时功能关闭给可读拒绝() {
    when(findingService.getFinding(202L)).thenReturn(finding(202L, "log4j 远程代码执行", "critical"));
    when(remediationDraftService.status())
        .thenReturn(Map.of("enabled", false, "llmAvailable", true, "available", false));

    assertThatThrownBy(
            () -> service.propose("remediation", 55L, "remediation.generate", Map.of("findingId", 202)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("已关闭");
    verify(remediationDraftService, never()).createDraft(202L);
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 草稿生成跨租户finding时拒绝() {
    when(findingService.getFinding(202L))
        .thenThrow(new NotFoundException("风险不存在: 202"));

    assertThatThrownBy(
            () -> service.propose("remediation", 55L, "remediation.generate", Map.of("findingId", 202)))
        .as("getFinding 按租户过滤：他人的风险查不到，提案必须失败而不是照常落库")
        .isInstanceOf(NotFoundException.class);
    verifyNoInteractions(jdbcTemplate, remediationDraftService);
  }

  // ── 提案：asset.create ──────────────────────────────────────

  @Test
  void 资产创建提案冻结projectId名称与版本() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    service.propose(
        "asset", 55L, "asset.create",
        Map.of("projectId", 9, "name", "commons-io", "version", "2.11.0"));

    Object[] insert = capturedInsertArgs();
    Map<String, Object> frozen = json.readMap((String) insert[5]);
    assertThat(frozen)
        .containsEntry("projectId", 9)
        .containsEntry("name", "commons-io")
        .containsEntry("version", "2.11.0");
    assertThat(String.valueOf(frozen.get("summary"))).contains("支付平台").contains("commons-io");
    assertThat(insert[4]).isEqualTo("asset.create");
  }

  @Test
  void 资产创建跨租户projectId时拒绝() {
    // getProject 按租户过滤：提案阶段先做租户校验，否则用户拿到点下去必然 403 的卡片
    when(projectService.getProject(9L)).thenThrow(new NotFoundException("项目不存在: 9"));

    assertThatThrownBy(
            () ->
                service.propose(
                    "asset", 55L, "asset.create", Map.of("projectId", 9, "name", "commons-io")))
        .isInstanceOf(NotFoundException.class);
    verifyNoInteractions(jdbcTemplate, assetService);
  }

  @Test
  void 资产创建缺少名称时拒绝() {
    when(projectService.getProject(9L)).thenReturn(project(9L, "支付平台"));

    assertThatThrownBy(() -> service.propose("asset", 55L, "asset.create", Map.of("projectId", 9)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("name");
    verifyNoInteractions(jdbcTemplate, assetService);
  }

  // ── 确认：customer.create ───────────────────────────────────

  @Test
  void 确认客户建档调用客户服务并写copilot审计() {
    givenProposal(
        "customer.create",
        Map.of("name", "某市大数据局", "code", "CUST-001", "description", "", "summary", "将创建客户「某市大数据局」。"));
    when(customerService.create(any(CustomerService.CreatePayload.class)))
        .thenReturn(Map.of("id", 71L, "name", "某市大数据局", "code", "CUST-001"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<CustomerService.CreatePayload> payload =
        ArgumentCaptor.forClass(CustomerService.CreatePayload.class);
    verify(customerService).create(payload.capture());
    assertThat(payload.getValue().name()).isEqualTo("某市大数据局");
    assertThat(payload.getValue().code()).isEqualTo("CUST-001");

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("确认结果回显客户 id，用户才知道去客户中心看什么")
        .containsEntry("ok", true)
        .containsEntry("customerId", 71L);
    assertCopilotAudit("customer.create");
  }

  @Test
  void 确认客户建档编号为空时传null走自动生成() {
    givenProposal(
        "customer.create",
        Map.of("name", "某市大数据局", "code", "", "description", "", "summary", "将创建客户「某市大数据局」。"));
    when(customerService.create(any(CustomerService.CreatePayload.class)))
        .thenReturn(Map.of("id", 72L, "name", "某市大数据局", "code", "CUST-20261215-1"));

    service.confirm(PROPOSAL_ID);

    ArgumentCaptor<CustomerService.CreatePayload> payload =
        ArgumentCaptor.forClass(CustomerService.CreatePayload.class);
    verify(customerService).create(payload.capture());
    assertThat(payload.getValue().code())
        .as("编号空串要转成 null：自动生成规则属于底层服务，这里不发明第二份")
        .isNull();
  }

  // ── 确认：project.create ────────────────────────────────────

  @Test
  void 确认项目建档调用项目服务并回显项目id() {
    givenProposal(
        "project.create",
        Map.of(
            "name", "政务云供应链评估",
            "code", "",
            "customerId", 11,
            "customerName", "某市大数据局",
            "summary", "将创建项目「政务云供应链评估」并挂到客户「某市大数据局」下。"));
    when(projectService.createProject(any(CreateProjectRequest.class)))
        .thenReturn(project(33L, "政务云供应链评估"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<CreateProjectRequest> request = ArgumentCaptor.forClass(CreateProjectRequest.class);
    verify(projectService).createProject(request.capture());
    assertThat(request.getValue().name()).isEqualTo("政务云供应链评估");
    assertThat(request.getValue().customerId())
        .as("客户归属来自冻结快照（提案时解析的 id），不是模型在确认请求里再给的任何值")
        .isEqualTo(11L);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("projectId", 33L)
        .containsEntry("projectName", "政务云供应链评估");
    assertCopilotAudit("project.create");
  }

  // ── 确认：remediation.generate ──────────────────────────────

  @Test
  void 确认草稿生成调用草稿服务并回显草稿id与状态() {
    givenProposal(
        "remediation.generate",
        Map.of(
            "findingId", 202,
            "findingTitle", "log4j 远程代码执行",
            "severity", "critical",
            "summary", "将为风险「log4j 远程代码执行」（#202）生成 AI 修复建议草稿。"));
    when(remediationDraftService.createDraft(202L))
        .thenReturn(Map.of("id", 501L, "status", "DRAFT", "findingId", 202L));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    verify(remediationDraftService).createDraft(202L);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("确认结果要回显草稿 id 与状态：用户才知道去草稿箱审核哪一份")
        .containsEntry("ok", true)
        .containsEntry("findingId", 202L)
        .containsEntry("draftId", 501L)
        .containsEntry("draftStatus", "DRAFT");
    assertCopilotAudit("remediation.generate");
  }

  @Test
  void 确认草稿生成AI不可用时503原样透出() {
    givenProposal(
        "remediation.generate",
        Map.of(
            "findingId", 202,
            "findingTitle", "log4j 远程代码执行",
            "severity", "critical",
            "summary", "将为风险「log4j 远程代码执行」（#202）生成 AI 修复建议草稿。"));
    when(remediationDraftService.createDraft(202L))
        .thenThrow(
            new ResponseStatusException(
                org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE,
                "AI 大模型未启用或未配置：请在「AI 大模型配置」中启用 LLM 并填写 Endpoint 与 API Key"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("503 是底层服务的可读业务结果：原样透出给用户，不能变成 500，也不能标 EXECUTED")
        .isInstanceOf(ResponseStatusException.class)
        .hasMessageContaining("AI 大模型未启用或未配置");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 确认：asset.create ──────────────────────────────────────

  @Test
  void 确认资产创建调用资产服务并回显资产id() {
    givenProposal(
        "asset.create",
        Map.of(
            "projectId", 9,
            "projectName", "支付平台",
            "name", "commons-io",
            "version", "2.11.0",
            "summary", "将在项目「支付平台」下创建资产「commons-io@2.11.0」。"));
    when(assetService.createAsset(any(UpsertAssetRequest.class)))
        .thenReturn(asset(88L, 9L, "commons-io", "2.11.0"));

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<UpsertAssetRequest> request = ArgumentCaptor.forClass(UpsertAssetRequest.class);
    verify(assetService).createAsset(request.capture());
    assertThat(request.getValue().projectId()).isEqualTo(9L);
    assertThat(request.getValue().name()).isEqualTo("commons-io");
    assertThat(request.getValue().version()).isEqualTo("2.11.0");
    assertThat(request.getValue().ecosystem())
        .as("聊天建档只给名称与版本：ecosystem/purl/license 留空由资产详情页补录")
        .isEmpty();

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("assetId", 88L)
        .containsEntry("projectId", 9L)
        .containsEntry("name", "commons-io")
        .containsEntry("version", "2.11.0");
    assertCopilotAudit("asset.create");
  }

  // ── 确认：权限与通用路径 ─────────────────────────────────────

  @Test
  void 确认端点按动作判权_草稿无权限时403() {
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of("project:edit"));
    givenProposal(
        "remediation.generate",
        Map.of("findingId", 202, "findingTitle", "log4j", "severity", "critical", "summary", "将生成草稿。"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(com.opensca.api.common.ForbiddenException.class)
        .hasMessageContaining("remediation:draft");
    verify(remediationDraftService, never()).createDraft(202L);
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 待确认列表对批次3动作带摘要() {
    Map<String, Object> row =
        proposalRow(
            "project.create",
            json.write(
                Map.of(
                    "name", "政务云供应链评估",
                    "customerId", 11,
                    "customerName", "某市大数据局",
                    "summary", "将创建项目「政务云供应链评估」并挂到客户「某市大数据局」下。")),
            json.write(List.of()));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(row));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .as("刷新后的卡片要能显示「将做什么」：建档动作没有 status/comment，摘要就是卡片主体")
        .containsEntry("actionId", "project.create")
        .containsEntry("actionName", "创建项目")
        .containsEntry("summary", "将创建项目「政务云供应链评估」并挂到客户「某市大数据局」下。");
  }

  // ── helpers ────────────────────────────────────────────────

  private void givenProposal(String actionId, Map<String, Object> frozen) {
    Map<String, Object> row = proposalRow(actionId, json.write(frozen), json.write(List.of()));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(row);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
  }

  private Map<String, Object> proposalRow(String actionId, String argsJson, String previewJson) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", PROPOSAL_ID);
    row.put("conversationId", null);
    row.put("actionId", actionId);
    row.put("argsJson", argsJson);
    row.put("previewJson", previewJson);
    row.put("targetCount", 1);
    row.put("status", "PENDING");
    row.put("expiresAt", Instant.now().plusSeconds(600));
    row.put("createdAt", CREATED_AT);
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

  private static Map<String, Object> customerRow(long id, String name) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", id);
    row.put("name", name);
    row.put("code", "CUST-" + id);
    return row;
  }

  private static Map<String, Object> customer(long id, String name) {
    Map<String, Object> row = customerRow(id, name);
    row.put("contact", "");
    return row;
  }

  private static FindingDto finding(long id, String title, String severity) {
    return new FindingDto(
        id, 1L, 9L, null, title, severity, "org.apache.logging.log4j", "2.14.1", "OPEN",
        null, null, null, null, null, Map.of(), List.of(), List.of(),
        Instant.EPOCH, Instant.EPOCH);
  }

  private static ProjectDto project(long id, String name) {
    return new ProjectDto(
        id, name, "PRJ-" + id, null, null, "ACTIVE", null, Instant.EPOCH, Instant.EPOCH, null, null);
  }

  private static AssetDto asset(long id, long projectId, String name, String version) {
    return new AssetDto(
        id, projectId, name, version, "java", "", "", "COMPONENT", "MEDIUM", null, 0, 0, 0,
        Instant.EPOCH, Instant.EPOCH);
  }
}
