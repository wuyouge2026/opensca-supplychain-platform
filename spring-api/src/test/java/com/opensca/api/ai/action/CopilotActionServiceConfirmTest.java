package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotConversationService;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.GateRejectedException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectExceptionService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.project.ProjectStageController;
import com.opensca.api.project.ProjectStageEvidenceService;
import com.opensca.api.project.ProjectStageService;
import com.opensca.api.security.TenantContext;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.annotation.Transactional;

/**
 * 确认执行 / 取消 / 待确认列表的契约测试。
 *
 * <p>这几个方法把「用户看过的预览」变成真实写操作，因此测试锁定的是安全不变量而不只是返回值：
 * <ul>
 *   <li><b>执行的是冻结快照</b>：{@code submitReview} 的 id 只能来自 {@code args_json.findingIds}，
 *       绝不能在确认时重新查一遍（否则模型/提示注入可在用户看过预览后换掉目标）；</li>
 *   <li><b>{@code reviewer} 来自登录态</b>：即使冻结参数里塞了 {@code reviewer}，也必须用当前用户名；</li>
 *   <li><b>他人提案一律 404</b>：查询本身按 {@code tenant_id + user_id} 收窄，返回 404 而不是 403，
 *       不泄露「这个 id 存在」；</li>
 *   <li><b>重复确认 409</b>：已 EXECUTED 的提案不能再执行一次；</li>
 *   <li><b>过期 409</b>：超过 {@code expires_at} 的快照不会被执行；</li>
 *   <li><b>先校验后写</b>：任一 {@code submitReview} 失败时，状态回写与审计都不发生——配合
 *       {@code confirm} 上的 {@code @Transactional}，整批改动回滚、提案保持 PENDING 可重试。</li>
 * </ul>
 *
 * <p>纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文：{@code @Transactional} 的注解语义无法在
 * 单元测试里证明，因此这里断言的是可观察行为（失败路径上零状态回写、零审计）；注解本身由
 * {@link #confirm标注了Transactional以保证单批全成或全败()} 用反射守住——它是「单事务全成或全败」
 * 的唯一执行者，被删掉时上面那些失败路径用例仍然全绿（mock 的 {@code submitReview} 不会回滚）。
 */
class CopilotActionServiceConfirmTest {

  private static final String PROPOSAL_ID = "6f1c5f7a-2b3d-4c5e-8f90-1a2b3c4d5e6f";
  private static final Instant CREATED_AT = Instant.parse("2026-12-13T08:55:00Z");

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ProjectService projectService;
  private AuditService auditService;
  private PermissionService permissionService;
  private CopilotConversationService conversationService;
  private ProjectStageService stageService;
  private ProjectStageEvidenceService evidenceService;
  private ProjectExceptionService exceptionService;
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
    stageService = mock(ProjectStageService.class);
    evidenceService = mock(ProjectStageEvidenceService.class);
    exceptionService = mock(ProjectExceptionService.class);
    // 提案路径（本类里的「提案把项目名一并冻结」用例）要求当前用户被授予 finding:review。
    // 授权按角色集合取并集（多角色），所以桩打在 Set 重载上。
    when(permissionService.grantedTo(anySet())).thenReturn(java.util.Set.of("finding:review"));
    // 真实 JsonSupport：断言要落在 args_json / preview_json 的真实序列化结果上。
    json = new JsonSupport(new ObjectMapper());
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service =
        new CopilotActionService(
            jdbcTemplate, findingService, projectService, json, auditService, permissionService,
            conversationService,
            mock(com.opensca.api.scan.ScanService.class),
            mock(com.opensca.api.report.ReportGenerationService.class),
            mock(com.opensca.api.report.ReportCompositeService.class),
            mock(com.opensca.api.checklist.ChecklistAssessmentService.class),
            mock(com.opensca.api.customer.CustomerService.class),
            mock(com.opensca.api.asset.AssetService.class),
            mock(com.opensca.api.ai.RemediationDraftService.class),
            stageService,
            evidenceService,
            exceptionService);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 结构：事务边界 ─────────────────────────────────────

  /**
   * {@code confirm} 必须是 {@code @Transactional}：设计文档第 5.3 步要求「单事务，任一失败则全部
   * 回滚，提案保持 PENDING 可重试」。
   *
   * <p>为什么用反射而不是跑一次真事务：本仓库没有 {@code @SpringBootTest} 基建，而「方法上有没有
   * 这个注解」是编译产物里的静态事实。这条断言不可替代——{@code confirm} 里的两条 {@code submitReview}
   * 在单测里是 mock，删掉注解后 {@link #任一失败则整体回滚并保持PENDING()} 依然全绿，线上却会留下
   * 「改了一半 + 提案仍 PENDING」的重复 {@code finding_review} 行。结构断言让这种回归在 CI 就红。
   *
   * <p>刻意不断言 {@code propose / cancel}：它们各自只有一条 INSERT / 一条按 {@code status='PENDING'}
   * 收窄的 UPDATE，本身就原子，多挂一个注解只会扩大事务范围，不构成设计契约。
   */
  @Test
  void confirm标注了Transactional以保证单批全成或全败() throws Exception {
    assertThat(CopilotActionService.class.getMethod("confirm", String.class))
        .as(
            "confirm 的 @Transactional 是设计里「单事务全成或全败」的唯一执行者；"
                + "删掉它单测仍会全绿，但线上会留下部分写入 + 可重复确认的提案")
        .matches(method -> method.isAnnotationPresent(Transactional.class));
  }

  // ── 执行：冻结参数 ─────────────────────────────────────

  @Test
  void 执行的是冻结参数而不是模型新输出() {
    Map<String, Object> frozen = frozen(List.of(202L, 101L), "FIXED", "升级到 2.17.1");
    // 冻结参数里塞一个 reviewer：执行时必须忽略它，用登录用户名。
    frozen.put("reviewer", "mallory");
    givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen)));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.confirm(PROPOSAL_ID);

    ArgumentCaptor<Long> executedIds = ArgumentCaptor.forClass(Long.class);
    verify(findingService, times(2))
        .submitReview(executedIds.capture(), anyString(), anyString(), anyString());
    assertThat(executedIds.getAllValues())
        .as("执行的 id 与顺序必须逐条来自 args_json，不能重新解析")
        .containsExactly(202L, 101L);
    verify(findingService).submitReview(101L, "alice", "FIXED", "升级到 2.17.1");
    verify(findingService, never()).listFindings(any(), any(), any());
  }

  @Test
  void 过期提案拒绝并先置EXPIRED终态() {
    givenProposal(
        proposalRow("PENDING", Instant.now().minusSeconds(60), json.write(defaultFrozen())));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("过期");

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
    verifyNoInteractions(auditService);
  }

  @Test
  void 重复确认不写任何库态() {
    givenProposal(proposalRow("EXECUTED", Instant.now().plusSeconds(600), json.write(defaultFrozen())));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("EXECUTED");

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
    // 终态行不该被任何回写触碰（EXPIRED 回写只针对 PENDING 过期行）
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 他人提案一律404不泄露存在性() {
    // 真库上「他人的提案」就是查询 0 行：WHERE 已按 tenant_id + user_id 收窄，服务层无二次过滤。
    doThrow(new EmptyResultDataAccessException(1))
        .when(jdbcTemplate)
        .queryForObject(anyString(), any(RowMapper.class), any(Object[].class));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("越权与不存在必须同一种响应，否则 403 就等于告诉攻击者「这个 id 存在」")
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("不存在");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .as("归属校验必须发生在 SQL 里，而不是取回后再判断")
        .contains("tenant_id = ?")
        .contains("user_id = ?");
    assertThat(args.getValue()).contains(PROPOSAL_ID, 7L, 1L);

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
    verifyNoInteractions(auditService);
  }

  @Test
  void 执行写审计含source与proposalId() {
    givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.confirm(PROPOSAL_ID);

    ArgumentCaptor<String> actor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> action = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> targetType = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> targetId = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService)
        .record(
            actor.capture(),
            action.capture(),
            targetType.capture(),
            targetId.capture(),
            detail.capture());

    assertThat(actor.getValue()).isEqualTo("alice");
    assertThat(action.getValue()).as("审计动作名是稳定契约，前端/排障都按它查").isEqualTo("COPILOT_ACTION_EXECUTE");
    assertThat(targetId.getValue()).isEqualTo(PROPOSAL_ID);
    assertThat(targetType.getValue()).isNotBlank();
    assertThat(detail.getValue())
        .as("detail 必须自带来源与提案 id，单独一条审计也能说清「谁确认了哪份提案」")
        .containsEntry("source", "copilot")
        .containsEntry("proposalId", PROPOSAL_ID);
    @SuppressWarnings("unchecked")
    List<Long> affected = (List<Long>) detail.getValue().get("findingIds");
    assertThat(affected)
        .as("生效的 id 一并留痕，事后可核对")
        .containsExactly(202L, 101L);
  }

  @Test
  void 任一失败则整体回滚并保持PENDING() {
    givenProposal(
        proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    doThrow(new NotFoundException("风险发现不存在: 101"))
        .when(findingService)
        .submitReview(eq(101L), anyString(), anyString(), anyString());

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("部分成功必须整体失败，否则用户会以为两条都改了")
        .isInstanceOf(NotFoundException.class);

    verify(findingService).submitReview(eq(202L), anyString(), anyString(), anyString());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 执行：成功路径 ─────────────────────────────────────

  @Test
  void 成功后置EXECUTED并逐条返回结果() {
    givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sql.capture(), args.capture());
    assertThat(sql.getValue())
        .as("只把 PENDING 改成 EXECUTED，并发下第二次确认改不动（幂等的数据库侧兜底）")
        .contains("SET status = 'EXECUTED'")
        .contains("executed_at = ?")
        .contains("status = 'PENDING'");
    assertThat(args.getValue()[0]).as("executed_at 记真正落库的时间").isInstanceOf(Timestamp.class);
    assertThat(args.getValue()).contains(PROPOSAL_ID, 7L, 1L);

    assertThat(result).containsEntry("executed", true).containsEntry("targetCount", 2);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results).hasSize(2);
    assertThat(results.get(0)).containsEntry("findingId", 202L).containsEntry("ok", true);
    assertThat(results.get(1)).containsEntry("findingId", 101L).containsEntry("ok", true);
  }

  @Test
  void 冻结目标为空时拒绝执行() {
    Map<String, Object> frozen = frozen(List.of(), "FIXED", "");
    givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen)));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("零目标却标记 EXECUTED 等于告诉用户「已执行」而什么也没做")
        .isInstanceOf(StateConflictException.class);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(findingService, auditService);
  }

  @Test
  void 冻结状态非法时拒绝执行而不是静默不改() {
    givenProposal(
        proposalRow(
            "PENDING", Instant.now().plusSeconds(600), json.write(frozen(List.of(202L), "DELETED", ""))));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("submitReview 的 switch 对未知状态会静默保留旧状态，必须在执行前拦住")
        .isInstanceOf(StateConflictException.class);

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 取消 ────────────────────────────────────────────

  @Test
  void 取消待确认提案置为CANCELLED() {
    givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.cancel(PROPOSAL_ID);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sql.capture(), args.capture());
    assertThat(sql.getValue())
        .contains("SET status = 'CANCELLED'")
        .contains("status = 'PENDING'");
    assertThat(args.getValue()).contains(PROPOSAL_ID, 7L, 1L);
    verifyNoInteractions(findingService, auditService);
  }

  @Test
  void 已执行提案不能取消() {
    givenProposal(proposalRow("EXECUTED", Instant.now().plusSeconds(600), json.write(defaultFrozen())));

    assertThatThrownBy(() -> service.cancel(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("EXECUTED");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  // ── 待确认列表 ───────────────────────────────────────

  @Test
  void 待确认列表只返回本人30分钟灰态窗口内提案并带预览() {
    givenPending(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));

    List<Map<String, Object>> pending = service.pending();

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .as("终态/30 分钟前的提案不能回到列表里；灰态窗口内的过期条目带 expired=true 返回")
        .contains("status = 'PENDING'")
        .contains("expires_at > ?")
        .contains("tenant_id = ?")
        .contains("user_id = ?");
    assertThat(args.getValue()).hasSize(3);
    assertThat(args.getValue()[0]).isEqualTo(7L);
    assertThat(args.getValue()[1]).isEqualTo(1L);
    assertThat(args.getValue()[2])
        .as("第三个参数是 cutoff = now - 30 分钟（覆盖 10 分钟有效期 + 最长 20 分钟灰态）")
        .isInstanceOf(java.sql.Timestamp.class);

    assertThat(pending).hasSize(1);
    Map<String, Object> item = pending.get(0);
    assertThat(item)
        .as("刷新后要能原样重绘卡片，字段与 /chat 的 proposedAction 对齐")
        .containsEntry("proposalId", PROPOSAL_ID)
        .containsEntry("actionId", "finding.review")
        .containsEntry("actionName", "风险复核")
        .containsEntry("targetCount", 2)
        .containsEntry("expired", false);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> preview = (List<Map<String, Object>>) item.get("preview");
    assertThat(preview).hasSize(2);
    assertThat(preview.get(0)).containsEntry("findingId", 202).containsEntry("title", "log4j 反序列化");
    assertThat(item.get("expiresAt")).as("有效期以 ISO-8601 文本返回").isInstanceOf(String.class);
  }

  @Test
  void 待确认列表补齐项目名状态与备注() {
    Map<String, Object> frozen = defaultFrozen();
    frozen.put("projectName", "支付平台");
    givenPending(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen)));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .as("刷新后的卡片必须与 /chat 的 proposedAction 同形，否则会缺「动作/项目/备注」三行")
        .containsEntry("projectName", "支付平台")
        .containsEntry("status", "FIXED")
        .containsEntry("comment", "升级到 2.17.1");
    // 展示字段一律来自冻结快照：项目后来改名/被删，也不能让刷新后的卡片与用户当时看到的不一致。
    verifyNoInteractions(projectService, findingService);
  }

  @Test
  void 待确认列表对缺项目名的旧提案返回空串且不回查项目() {
    givenPending(
        proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen())));

    Map<String, Object> item = service.pending().get(0);

    assertThat(item)
        .as("旧行没有冻结项目名时退化为空串（卡片省略该行），而不是去查项目表")
        .containsEntry("projectName", "")
        .containsEntry("status", "FIXED")
        .containsEntry("comment", "升级到 2.17.1");
    verifyNoInteractions(projectService);
  }

  @Test
  void 提案把项目名一并冻结进args_json() {
    Instant at = Instant.parse("2026-01-01T00:00:00Z");
    FindingDto finding =
        new FindingDto(
            101L,
            100L,
            9L,
            null,
            "log4j 反序列化",
            "critical",
            "log4j-core",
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
    when(findingService.listFindings(9L, null, null)).thenReturn(List.of(finding));
    when(projectService.getProject(9L))
        .thenReturn(
            new ProjectDto(
                9L, "支付平台", "PAY-1", null, null, "ACTIVE", null, Instant.EPOCH, Instant.EPOCH,
                null, null));

    Map<String, Object> result =
        service.propose(
            "remediation", 55L, "finding.review", Map.of("projectId", 9, "status", "FIXED"));

    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(anyString(), params.capture());
    Map<String, Object> frozen = json.readMap((String) params.getValue()[5]);
    assertThat(frozen)
        .as("项目名必须在提案时随参数冻结：刷新恢复时读快照，不重新查项目")
        .containsEntry("projectName", "支付平台");
    assertThat(result).containsEntry("projectName", "支付平台");
  }

  // ── helpers ──────────────────────────────────────────

  /** 默认冻结快照：两条目标、FIXED 状态。 */
  private Map<String, Object> defaultFrozen() {
    return frozen(List.of(202L, 101L), "FIXED", "升级到 2.17.1");
  }

  private static Map<String, Object> frozen(List<Long> findingIds, String status, String comment) {
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9);
    frozen.put("findingIds", findingIds);
    frozen.put("status", status);
    frozen.put("comment", comment);
    return frozen;
  }

  /** 模拟 requireOwned 查到的一行（键名与服务的行映射一致）。 */
  private Map<String, Object> proposalRow(String status, Instant expiresAt, String argsJson) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", PROPOSAL_ID);
    row.put("conversationId", null);
    row.put("actionId", "finding.review");
    row.put("argsJson", argsJson);
    row.put("previewJson", json.write(preview()));
    row.put("targetCount", 2);
    row.put("status", status);
    row.put("expiresAt", expiresAt);
    row.put("createdAt", CREATED_AT);
    return row;
  }

  private void givenProposal(Map<String, Object> row) {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(row);
  }

  /** 模拟 {@code pending()} 的列表查询（与 {@code givenProposal} 的区别是 query 而非 queryForObject）。 */
  private void givenPending(Map<String, Object> row) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(row));
  }

  private static List<Map<String, Object>> preview() {
    List<Map<String, Object>> rows = new ArrayList<>();
    Map<String, Object> first = new LinkedHashMap<>();
    first.put("findingId", 202);
    first.put("title", "log4j 反序列化");
    first.put("severity", "critical");
    first.put("componentName", "log4j-core");
    rows.add(first);
    Map<String, Object> second = new LinkedHashMap<>();
    second.put("findingId", 101);
    second.put("title", "jackson 反序列化");
    second.put("severity", "high");
    second.put("componentName", "jackson-databind");
    rows.add(second);
    return rows;
  }

  @Test
  void 存量提案的动作被下架后确认409() {
    // 场景：v1 发的 finding.review 提案还没确认，v2 下架了该动作（registry 移除）。
    // 如果 confirm 不再校验 action_id，存量提案会被同一条执行路径照常执行——
    // "下架动作"就只挡得住新提案。这里直接把 registry 挖空来模拟下架。
    try (org.mockito.MockedStatic<CopilotActionRegistry> mocked =
             org.mockito.Mockito.mockStatic(CopilotActionRegistry.class)) {
      mocked.when(() -> CopilotActionRegistry.find("finding.review")).thenReturn(null);

      Map<String, Object> frozen = frozen(List.of(202L), "FIXED", "升级到 2.17.1");
      givenProposal(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen)));

      assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
          .isInstanceOf(StateConflictException.class)
          .hasMessageContaining("已不再支持");
    }
  }

  // ── C3：执行后往会话补一条记录 ─────────────────────────────

  @Test
  void 执行成功后往提案所属会话补一条记录() {
    Map<String, Object> frozen = frozen(List.of(202L, 101L), "FIXED", "升级到 2.17.1");
    frozen.put("projectName", "支付平台");
    Map<String, Object> row = proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen));
    row.put("conversationId", 5L);
    givenProposal(row);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.confirm(PROPOSAL_ID);

    ArgumentCaptor<Long> conversation = ArgumentCaptor.forClass(Long.class);
    ArgumentCaptor<String> role = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> content = ArgumentCaptor.forClass(String.class);
    verify(conversationService).appendMessage(conversation.capture(), role.capture(), content.capture());

    assertThat(conversation.getValue()).as("写到发起提案的那个会话").isEqualTo(5L);
    assertThat(role.getValue()).as("执行结果是助手侧记录").isEqualTo("assistant");
    assertThat(content.getValue())
        .as("历史里要说清改了什么：项目、条数、动作、目标状态")
        .contains("支付平台")
        .contains("2 条")
        .contains("风险复核")
        .contains("已修复")
        .doesNotContain("{");  // 不得把原始 JSON 写进历史
  }

  @Test
  void 提案没有会话时不去写历史() {
    Map<String, Object> row =
        proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen(List.of(202L), "FIXED", "x")));
    givenProposal(row);  // conversationId 默认 null
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.confirm(PROPOSAL_ID);

    verify(conversationService, never()).appendMessage(any(), anyString(), anyString());
  }

  @Test
  void 写历史失败不影响已执行的业务数据() {
    Map<String, Object> row =
        proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(frozen(List.of(202L), "FIXED", "x")));
    row.put("conversationId", 5L);
    givenProposal(row);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    when(conversationService.appendMessage(any(), anyString(), anyString()))
        .thenThrow(new IllegalStateException("历史库挂了"));

    // 关键：不抛出，且风险复核照常执行
    assertThatCode(() -> service.confirm(PROPOSAL_ID)).doesNotThrowAnyException();
    verify(findingService).submitReview(202L, "alice", "FIXED", "x");
  }

  // ── stage.transition 执行（Task 4）───────────────────────

  /**
   * stage.transition 冻结快照。键契约 = Task 3 提案冻结：
   * projectId/projectName/stageNo/status/owner/note（+summary）。
   */
  private static Map<String, Object> stageFrozen(
      long projectId, int stageNo, String status, String owner, String note) {
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", projectId);
    frozen.put("projectName", "支付平台");
    frozen.put("stageNo", stageNo);
    frozen.put("status", status);
    frozen.put("owner", owner == null ? "" : owner);
    frozen.put("note", note == null ? "" : note);
    frozen.put("summary", "将把项目「支付平台」的阶段 " + stageNo + " 推进到 " + status + "。");
    return frozen;
  }

  /** 把 proposalRow 的 actionId 换成 stage.transition（其余字段沿用通用 helper）。 */
  private Map<String, Object> stageProposalRow(String status, String argsJson) {
    Map<String, Object> row = proposalRow(status, Instant.now().plusSeconds(600), argsJson);
    row.put("actionId", "stage.transition");
    return row;
  }

  @Test
  void 阶段流转成功时透传changeStatus参数并带from与to状态() {
    // 阶段流转的确认权限码是 project:edit（注册表定义），默认桩只有 finding:review
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(stageProposalRow(
        "PENDING",
        json.write(stageFrozen(9L, 2, "COMPLETED", "张三", "检测已完成"))));
    Map<String, Object> after = new LinkedHashMap<>();
    after.put("stageNo", 2);
    after.put("status", "COMPLETED");
    when(stageService.changeStatus(eq(9L), eq(2), any(ProjectStageController.StatusChangeRequest.class)))
        .thenReturn(after);
    // fromStatus 取执行前的 listStages（租户隔离既有读路径），需要桩
    Map<String, Object> stageItem = new LinkedHashMap<>();
    stageItem.put("stageNo", 2);
    stageItem.put("status", "IN_PROGRESS");
    Map<String, Object> stagesPayload = new LinkedHashMap<>();
    stagesPayload.put("items", List.of(stageItem));
    when(stageService.listStages(9L)).thenReturn(stagesPayload);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    // 冻结参数透传：status/owner/note 原样进 StatusChangeRequest，不重新解析模型参数
    ArgumentCaptor<ProjectStageController.StatusChangeRequest> request =
        ArgumentCaptor.forClass(ProjectStageController.StatusChangeRequest.class);
    verify(stageService).changeStatus(eq(9L), eq(2), request.capture());
    assertThat(request.getValue().status()).isEqualTo("COMPLETED");
    assertThat(request.getValue().owner()).isEqualTo("张三");
    assertThat(request.getValue().note()).isEqualTo("检测已完成");
    assertThat(result).containsEntry("executed", true).containsEntry("targetCount", 1);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("rows 与既有执行器同构：动作名 + ok/明细（fromStatus/toStatus）")
        .containsEntry("ok", true)
        .containsEntry("stageNo", 2)
        .containsEntry("fromStatus", "IN_PROGRESS")
        .containsEntry("toStatus", "COMPLETED");
  }

  @Test
  void 阶段流转门禁拒绝时留痕并抛冲突异常而不是折成ok为false() {
    // 事务归属由 recordGateRejection 的 REQUIRES_NEW 保证（ProjectStageServiceTest 结构断言钉住）：
    // 本用例在 mock 层只钉「调用序列」——catch 后先补留痕再包装 409；真库行为已于 2026-12-19
    // e2e 实证：阶段 4 SBOM 门禁拒绝后 PROJECT_STAGE_GATE_REJECTED 审计与 note 留痕落库、
    // 阶段状态未变、提案保持 PENDING。自动化集成用例见 StageGateRejectionIntegrationTest（真 MySQL + 真事务）。
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    List<Map<String, Object>> failures = List.of(
        Map.of("rule", "auto_scan_no_completed_scan", "message", "自动化检测未完成：尚无已完成的扫描任务"));
    givenProposal(stageProposalRow(
        "PENDING", json.write(stageFrozen(9L, 2, "COMPLETED", "", ""))));
    when(stageService.changeStatus(eq(9L), eq(2), any(ProjectStageController.StatusChangeRequest.class)))
        .thenThrow(new GateRejectedException("阶段 2 准出条件未通过：「自动化检测未完成：尚无已完成的扫描任务」", failures));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("门禁失败必须走异常回滚（提案保持 PENDING），绝不能折成 ok=false 的「已执行但没改」假卡")
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("自动化检测未完成");

    // 与 ProjectStageController 先例同款：catch 后先补 recordGateRejection 留痕
    verify(stageService).recordGateRejection(eq(9L), eq(2), eq(failures));
    // MARK_EXECUTED 与审计都不发生：confirm 的事务回滚后提案仍是 PENDING、可撤回
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 阶段流转冻结状态非法时拒绝执行() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(stageProposalRow("PENDING", json.write(stageFrozen(9L, 2, "NOT_STARTED", "", ""))));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class);
    verifyNoInteractions(auditService);
  }

  @Test
  void 阶段流转阶段清单不可读时rows不携带fromStatus键() {
    // I2：fromStatus 读取失败折叠 null 时不下键——null 值键会误导前端展示（多一种空形态）
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(stageProposalRow("PENDING", json.write(stageFrozen(9L, 2, "COMPLETED", "", ""))));
    Map<String, Object> after = new LinkedHashMap<>();
    after.put("stageNo", 2);
    after.put("status", "COMPLETED");
    when(stageService.changeStatus(eq(9L), eq(2), any(ProjectStageController.StatusChangeRequest.class)))
        .thenReturn(after);
    // 不桩 listStages：mock 默认返回 null，stageListItems 折叠为空清单
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .as("清单读不出来就没有 from：宁可缺键也不放 null 值键")
        .doesNotContainKey("fromStatus")
        .containsEntry("ok", true)
        .containsEntry("toStatus", "COMPLETED");
  }

  @Test
  void 证据登记链接非法scheme时拒绝执行() {
    // M1 对称：执行侧与提案侧同一 scheme 口径（提案侧只放行 http(s)，执行侧不能放旧快照混过）
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("stageNo", 2);
    frozen.put("kind", "link");
    frozen.put("linkUrl", "javascript:alert(1)");
    frozen.put("description", "");
    givenProposal(evidenceProposalRow("PENDING", json.write(frozen)));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("链接非法");
    verify(evidenceService, never()).addManual(anyLong(), anyInt(), any(), anyString(), any(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 例外创建findingId键缺失时拒绝执行() {
    // M2 fail-closed：键缺失 = 快照被改坏/旧版本数据，不能静默当项目级例外执行；
    // 键存在值 null 才是项目级例外（见 例外创建findingId冻结为空时走项目级例外）
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    Map<String, Object> frozen = exceptionFrozen(null, "high", "2026-02-28");
    frozen.remove("findingId");
    givenProposal(exceptionProposalRow("PENDING", json.write(frozen)));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("findingId");
    verify(exceptionService, never()).create(anyLong(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── evidence.add 执行（Task 4）───────────────────────────

  private Map<String, Object> evidenceProposalRow(String status, String argsJson) {
    Map<String, Object> row = proposalRow(status, Instant.now().plusSeconds(600), argsJson);
    row.put("actionId", "evidence.add");
    return row;
  }

  @Test
  void 证据登记链接类型走addManual且文件参数为null() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("projectName", "支付平台");
    frozen.put("stageNo", 2);
    frozen.put("kind", "link");
    frozen.put("linkUrl", "https://example.com/audit.pdf");
    frozen.put("objectKey", "");
    frozen.put("description", "外部审计报告");
    givenProposal(evidenceProposalRow("PENDING", json.write(frozen)));
    Map<String, Object> evidence = new LinkedHashMap<>();
    evidence.put("id", 33L);
    evidence.put("fileOrLink", "https://example.com/audit.pdf");
    when(evidenceService.addManual(eq(9L), eq(2), any(), eq("https://example.com/audit.pdf"),
            eq("外部审计报告"), eq("copilot"))).thenReturn(evidence);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    // file=null：链接型证据平台不持有内容，multipart 参数必须为 null（二选一约束靠它成立）；
    // 第 6 参 auditSource=copilot：执行器链路的审计口径与 addFromUpload 对齐
    verify(evidenceService).addManual(eq(9L), eq(2), eq(null),
        eq("https://example.com/audit.pdf"), eq("外部审计报告"), eq("copilot"));
    assertThat(result).containsEntry("executed", true);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("evidenceId", 33L)
        .containsEntry("kind", "link");
  }

  @Test
  void 证据登记文件类型走addFromUpload并带证据id与对象键() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("projectName", "支付平台");
    frozen.put("stageNo", 2);
    frozen.put("kind", "file");
    frozen.put("linkUrl", "");
    frozen.put("objectKey", "uploads/42/report.pdf");
    frozen.put("description", "本轮上传的扫描报告");
    givenProposal(evidenceProposalRow("PENDING", json.write(frozen)));
    Map<String, Object> evidence = new LinkedHashMap<>();
    evidence.put("id", 34L);
    evidence.put("fileOrLink", "evidence/7/9/2/uuid.pdf");
    when(evidenceService.addFromUpload(9L, 2, "uploads/42/report.pdf", "本轮上传的扫描报告"))
        .thenReturn(evidence);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    verify(evidenceService).addFromUpload(9L, 2, "uploads/42/report.pdf", "本轮上传的扫描报告");
    verify(evidenceService, never()).addManual(anyLong(), anyInt(), any(), anyString(), anyString(), any());
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("evidenceId", 34L)
        .containsEntry("objectKey", "uploads/42/report.pdf");
  }

  @Test
  void 证据登记附件已被清理时抛出404异常并保持提案可撤回() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("projectName", "支付平台");
    frozen.put("stageNo", 2);
    frozen.put("kind", "file");
    frozen.put("objectKey", "uploads/42/gone.pdf");
    frozen.put("description", "");
    givenProposal(evidenceProposalRow("PENDING", json.write(frozen)));
    when(evidenceService.addFromUpload(eq(9L), eq(2), eq("uploads/42/gone.pdf"), any()))
        .thenThrow(new NotFoundException(
            "所选附件已不存在于对象存储（可能已被清理），请重新上传: uploads/42/gone.pdf"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .as("MinIO 404 原样透出（可读文案），异常路径回滚后提案保持 PENDING 可撤回")
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("可能已被清理");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── exception.create 执行（Task 4）───────────────────────

  private Map<String, Object> exceptionProposalRow(String status, String argsJson) {
    Map<String, Object> row = proposalRow(status, Instant.now().plusSeconds(600), argsJson);
    row.put("actionId", "exception.create");
    return row;
  }

  private static Map<String, Object> exceptionFrozen(
      Long findingId, String riskLevel, String validUntil) {
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("projectName", "支付平台");
    frozen.put("findingId", findingId);
    frozen.put("riskLevel", riskLevel);
    frozen.put("reason", "闭源组件无法升级");
    frozen.put("compensation", "启用 WAF 规则并人工周检");
    frozen.put("approver", "王经理");
    frozen.put("validUntil", validUntil);
    return frozen;
  }

  @Test
  void 例外创建时组装六字段请求且有效期转为LocalDate() {
    // 例外审批的确认权限码同样是 project:edit
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(exceptionProposalRow(
        "PENDING", json.write(exceptionFrozen(501L, "high", "2026-02-28"))));
    Map<String, Object> created = new LinkedHashMap<>();
    created.put("id", 88L);
    created.put("validUntil", "2026-02-28");
    when(exceptionService.create(eq(9L), any(ProjectExceptionService.CreateRequest.class)))
        .thenReturn(created);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<ProjectExceptionService.CreateRequest> request =
        ArgumentCaptor.forClass(ProjectExceptionService.CreateRequest.class);
    verify(exceptionService).create(eq(9L), request.capture());
    assertThat(request.getValue().findingId()).isEqualTo(501L);
    assertThat(request.getValue().riskLevel()).isEqualTo("high");
    assertThat(request.getValue().reason()).isEqualTo("闭源组件无法升级");
    assertThat(request.getValue().compensation()).isEqualTo("启用 WAF 规则并人工周检");
    assertThat(request.getValue().approver()).isEqualTo("王经理");
    assertThat(request.getValue().validUntil()).isEqualTo(LocalDate.parse("2026-02-28"));
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("exceptionId", 88L)
        .containsEntry("validUntil", "2026-02-28");
  }

  @Test
  void 例外创建findingId冻结为空时走项目级例外() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(exceptionProposalRow(
        "PENDING", json.write(exceptionFrozen(null, "high", "2026-02-28"))));
    Map<String, Object> created = new LinkedHashMap<>();
    created.put("id", 89L);
    when(exceptionService.create(eq(9L), any(ProjectExceptionService.CreateRequest.class)))
        .thenReturn(created);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    ArgumentCaptor<ProjectExceptionService.CreateRequest> request =
        ArgumentCaptor.forClass(ProjectExceptionService.CreateRequest.class);
    verify(exceptionService).create(eq(9L), request.capture());
    assertThat(request.getValue().findingId()).as("项目级例外：findingId 传 null").isNull();
    assertThat(result).containsEntry("executed", true);
  }

  @Test
  void 例外创建非管理员时Forbidden异常透出且提案保持可撤回() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(exceptionProposalRow(
        "PENDING", json.write(exceptionFrozen(null, "high", "2026-02-28"))));
    // 真正的闸门在 ProjectExceptionService 的 AdminGuard：执行器不重复判角色，403 原样透出
    when(exceptionService.create(eq(9L), any(ProjectExceptionService.CreateRequest.class)))
        .thenThrow(new ForbiddenException("例外审批仅限管理员操作"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("管理员");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── exception.revoke 执行（收尾批） ──────────────────────

  private Map<String, Object> revokeProposalRow(String status, String argsJson) {
    Map<String, Object> row = proposalRow(status, Instant.now().plusSeconds(600), argsJson);
    row.put("actionId", "exception.revoke");
    return row;
  }

  private static Map<String, Object> revokeFrozen(Long exceptionId) {
    Map<String, Object> frozen = new LinkedHashMap<>();
    frozen.put("projectId", 9L);
    frozen.put("projectName", "支付平台");
    frozen.put("exceptionId", exceptionId);
    frozen.put("summary", "将为项目「支付平台」撤销例外审批 #88（high，有效期至 2026-02-28）："
        + "撤销后闭环阶段门禁立即恢复拦截。须管理员确认生效。");
    return frozen;
  }

  @Test
  void 例外撤销时调服务层revoke并带exceptionId结果行() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(revokeProposalRow("PENDING", json.write(revokeFrozen(88L))));
    Map<String, Object> revoked = new LinkedHashMap<>();
    revoked.put("id", 88L);
    revoked.put("status", "REVOKED");
    when(exceptionService.revoke(9L, 88L)).thenReturn(revoked);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.confirm(PROPOSAL_ID);

    verify(exceptionService).revoke(9L, 88L);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> results = (List<Map<String, Object>>) result.get("results");
    assertThat(results.get(0))
        .containsEntry("ok", true)
        .containsEntry("exceptionId", 88L)
        .containsEntry("status", "REVOKED");
    assertThat(result).containsEntry("executed", true);
  }

  @Test
  void 例外撤销非管理员时Forbidden透出且提案保持可撤回() {
    when(permissionService.grantedTo(anySet()))
        .thenReturn(java.util.Set.of("finding:review", "project:edit"));
    givenProposal(revokeProposalRow("PENDING", json.write(revokeFrozen(88L))));
    // 执行器不做角色前置，ProjectExceptionService.revoke 的 AdminGuard 是真闸门：
    // ForbiddenException 原样透出 → 全局异常处理器给 403，提案保持 PENDING。
    when(exceptionService.revoke(9L, 88L))
        .thenThrow(new ForbiddenException("撤销例外审批仅限管理员操作"));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("管理员");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 结构：Spring 构造器解析护栏（评审回归修复，ScanServiceTest 同款） ──

  /**
   * Spring 构造器解析的结构性护栏：候选公共构造器多于一个且都无 {@code @Autowired} 时，
   * 组件扫描回退 getDefaultConstructor 失败——应用上下文启动即 {@code BeanCreationException}
   * （ScanService 双公共构造器回归的同一坑，第二次踩在 CopilotActionService 上）。编译期与
   * mock 单测都不暴露（直调不走容器），只能在静态结构上钉死：必须恰好有一个
   * {@code @Autowired} 构造器，且它带 {@code PlatformTransactionManager}（过期终态回写的
   * REQUIRES_NEW 载体；防注解挂错到 17 参兼容构造器上，以及防兼容构造器漏传 null 之外的值）。
   * 仓库先例：ScanService（ScanServiceTest#scanService构造器可被Spring解析_唯一autowired候选）
   * 与 FindingService/AuditService 的「全参 @Autowired + 兼容短构造器委托」同款。
   *
   * <p>本机无 {@code @SpringBootTest} 基建起不了真容器，这条反射断言就是启动可行性的静态证明。
   */
  @Test
  void copilotActionService构造器可被Spring解析_唯一autowired候选() {
    java.lang.reflect.Constructor<?>[] constructors = CopilotActionService.class.getConstructors();
    java.util.List<java.lang.reflect.Constructor<?>> annotated =
        java.util.Arrays.stream(constructors)
            .filter(c -> c.isAnnotationPresent(
                org.springframework.beans.factory.annotation.Autowired.class))
            .toList();

    assertThat(annotated)
        .as("CopilotActionService 必须恰好有一个 @Autowired 构造器——多公共构造器且无注解时 "
                + "Spring 上下文启动抛 BeanCreationException（No default constructor found），"
                + "实际公共构造器 %d 个", constructors.length)
        .hasSize(1);
    assertThat(annotated.get(0).getParameterTypes())
        .as("@Autowired 必须落在全参构造器上（含 PlatformTransactionManager）")
        .contains(org.springframework.transaction.PlatformTransactionManager.class);
  }
}
