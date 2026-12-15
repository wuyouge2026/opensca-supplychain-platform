package com.opensca.api.ai.action;

import com.opensca.api.ai.CopilotConversationService;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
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
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.project.ProjectDto;
import com.opensca.api.project.ProjectService;
import com.opensca.api.security.TenantContext;
import java.sql.Timestamp;
import java.time.Instant;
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
            mock(com.opensca.api.ai.RemediationDraftService.class));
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
  void 重复确认返回409() {
    givenProposal(proposalRow("EXECUTED", Instant.now().plusSeconds(600), json.write(defaultFrozen())));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("EXECUTED");

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 过期提案拒绝() {
    givenProposal(
        proposalRow("PENDING", Instant.now().minusSeconds(60), json.write(defaultFrozen())));

    assertThatThrownBy(() -> service.confirm(PROPOSAL_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("过期");

    verify(findingService, never()).submitReview(anyLong(), anyString(), anyString(), anyString());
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
  void 待确认列表只返回本人未过期提案并带预览() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(proposalRow("PENDING", Instant.now().plusSeconds(600), json.write(defaultFrozen()))));

    List<Map<String, Object>> pending = service.pending();

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .as("过期/已消费的提案不能回到列表里，否则用户会对着点不动的卡片点确认")
        .contains("status = 'PENDING'")
        .contains("expires_at > ?")
        .contains("tenant_id = ?")
        .contains("user_id = ?");
    assertThat(args.getValue()).contains(7L, 1L);

    assertThat(pending).hasSize(1);
    Map<String, Object> item = pending.get(0);
    assertThat(item)
        .as("刷新后要能原样重绘卡片，字段与 /chat 的 proposedAction 对齐")
        .containsEntry("proposalId", PROPOSAL_ID)
        .containsEntry("actionId", "finding.review")
        .containsEntry("actionName", "风险复核")
        .containsEntry("targetCount", 2);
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
}
