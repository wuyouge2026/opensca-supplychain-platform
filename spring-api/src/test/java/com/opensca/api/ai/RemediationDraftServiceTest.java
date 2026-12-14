package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI 修复建议草稿的边界测试。
 *
 * <p>锁定四类必须成立的约束：**只有 DRAFT 可审核/可编辑**、归属隔离（越权统一 404 且无副作用）、
 * 审核动作**不回写业务数据**、审计**不记正文**。
 */
class RemediationDraftServiceTest {

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private FindingService findingService;
  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;
  private AppProperties properties;
  private RemediationDraftService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    findingService = mock(FindingService.class);
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    properties = new AppProperties();
    when(tenantScope.requireTenantId()).thenReturn(7L);
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service = new RemediationDraftService(jdbcTemplate, tenantScope, auditService,
        findingService, scanner, aiConfigService, properties);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void llmConfigured(boolean configured) {
    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", configured);
    config.put("llm_endpoint", configured ? "https://llm.example.com/v1/chat/completions" : "");
    config.put("llm_api_key", configured ? "sk-test" : "");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
  }

  private FindingDto finding(long id) {
    return new FindingDto(
        id, 3L, 9L, null, "lodash 存在已知漏洞", "high", "lodash", "4.17.11", "OPEN",
        "NOT_STARTED", null, "MANUAL", null, null,
        Map.of("rule_id", "TEST-1", "recommendation", "升级到修复版本"),
        List.of(), List.of(), Instant.now(), Instant.now());
  }

  private Map<String, Object> draftRow(long id, String status) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", id);
    row.put("findingId", 42L);
    row.put("status", status);
    row.put("content", "① 问题定位\n② 修复方案");
    return row;
  }

  // ── 开关与可用性 ──────────────────────────────────────

  @Test
  void disabledFeatureRejectsEverythingWithoutTouchingStorage() {
    properties.getRemediation().setEnabled(false);

    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.createDraft(42L));

    assertEquals(HttpStatus.FORBIDDEN, ex.getStatusCode());
    verifyNoInteractions(jdbcTemplate, scanner, findingService);
    assertEquals(false, service.status().get("enabled"));
  }

  @Test
  void statusReportsAvailabilityFromEnabledAndLlm() {
    llmConfigured(true);
    assertEquals(true, service.status().get("available"));

    llmConfigured(false);
    assertEquals(false, service.status().get("available"));
    assertEquals(false, service.status().get("llmAvailable"));
  }

  // ── 生成 ─────────────────────────────────────────────

  /** fail-closed：大模型未配置时明确 503，且**不产生任何草稿记录**。 */
  @Test
  void createDraftFailsClosedWhenLlmNotConfigured() {
    llmConfigured(false);
    when(findingService.getFinding(42L)).thenReturn(finding(42L));

    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.createDraft(42L));

    assertEquals(HttpStatus.SERVICE_UNAVAILABLE, ex.getStatusCode());
    verify(scanner, never()).postMap(anyString(), any());
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  @SuppressWarnings("unchecked")
  void createDraftSupersedesPreviousActiveDraftAndAuditsWithoutContent() {
    llmConfigured(true);
    when(findingService.getFinding(42L)).thenReturn(finding(42L));
    when(scanner.postMap(eq("/internal/ai/remediation"), any()))
        .thenReturn(Map.of("draft", "① 问题定位\n② 修复方案", "model", "test-model", "prompt_version", "v1"));
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 5L));
          return 1;
        });
    when(jdbcTemplate.update(startsWith("UPDATE remediation_draft SET status"), any(Object[].class)))
        .thenReturn(1);
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));

    Map<String, Object> created = service.createDraft(42L);

    assertEquals(5L, created.get("id"));

    // 先置旧稿为 SUPERSEDED，保证同一 finding 只留一份活跃草稿
    ArgumentCaptor<String> supersedeSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> supersedeArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(supersedeSql.capture(), supersedeArgs.capture());
    assertTrue(supersedeSql.getValue().startsWith("UPDATE remediation_draft SET status"));
    assertTrue(supersedeSql.getValue().contains("AND status = ?"));
    assertEquals("SUPERSEDED", supersedeArgs.getValue()[0]);

    // 审计只记元数据：不含正文
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"), eq("REMEDIATION_DRAFT_CREATE"),
        eq("remediation_draft"), eq("5"), detail.capture());
    assertFalse(detail.getValue().containsKey("content"));
    assertEquals("v1", detail.getValue().get("promptVersion"));
    assertEquals("test-model", detail.getValue().get("model"));
    assertFalse(String.valueOf(detail.getValue()).contains("问题定位"));
  }

  @Test
  void createDraftRejectsWhenUpstreamReturnsBlank() {
    llmConfigured(true);
    when(findingService.getFinding(42L)).thenReturn(finding(42L));
    when(scanner.postMap(eq("/internal/ai/remediation"), any()))
        .thenReturn(Map.of("draft", "   ", "model", "m", "prompt_version", "v1"));

    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.createDraft(42L));

    assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
    verifyNoInteractions(jdbcTemplate);
  }

  /** 生成消耗额度，必须限流；超限 429 且不触达上游。 */
  @Test
  void createDraftIsRateLimitedPerUser() {
    properties.getRemediation().setRateLimitPerMinute(1);
    llmConfigured(true);
    when(findingService.getFinding(42L)).thenReturn(finding(42L));
    when(scanner.postMap(eq("/internal/ai/remediation"), any()))
        .thenReturn(Map.of("draft", "内容", "model", "m", "prompt_version", "v1"));
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 5L));
          return 1;
        });
    when(jdbcTemplate.update(startsWith("UPDATE remediation_draft SET status"), any(Object[].class)))
        .thenReturn(1);
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));

    service.createDraft(42L);
    ResponseStatusException ex = assertThrows(ResponseStatusException.class,
        () -> service.createDraft(42L));

    assertEquals(HttpStatus.TOO_MANY_REQUESTS, ex.getStatusCode());
  }

  // ── 归属隔离 ──────────────────────────────────────────

  @Test
  void foreignDraftLooksLikeNotFound() {
    doThrow(new EmptyResultDataAccessException(1)).when(jdbcTemplate)
        .queryForObject(anyString(), any(RowMapper.class), any(Object[].class));

    assertThrows(NotFoundException.class, () -> service.getDraft(9L));
    assertThrows(NotFoundException.class, () -> service.updateContent(9L, "改一下"));
    assertThrows(NotFoundException.class, () -> service.review(9L, "APPROVE", ""));
    assertThrows(NotFoundException.class, () -> service.deleteDraft(9L));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 状态机 ────────────────────────────────────────────

  @Test
  void onlyDraftStateCanBeReviewedOrEdited() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "APPROVED"));

    IllegalArgumentException review = assertThrows(IllegalArgumentException.class,
        () -> service.review(5L, "REJECT", "想反悔"));
    assertTrue(review.getMessage().contains("APPROVED"));

    assertThrows(IllegalArgumentException.class, () -> service.updateContent(5L, "审核后再改"));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void reviewRejectsUnknownDecision() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));

    assertThrows(IllegalArgumentException.class, () -> service.review(5L, "MAYBE", ""));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void approveUpdatesStatusAndAuditsWithoutContent() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));
    when(jdbcTemplate.update(startsWith("UPDATE remediation_draft"), any(Object[].class)))
        .thenReturn(1);

    service.review(5L, "approve", "同意该方案");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sql.capture(), args.capture());
    assertTrue(sql.getValue().contains("SET status = ?"));
    // 状态推进与"仍为 DRAFT"的判定必须在同一句 SQL 内，避免并发改判
    assertTrue(sql.getValue().contains("AND status = ?"));
    assertEquals("APPROVED", args.getValue()[0]);
    assertEquals("DRAFT", args.getValue()[args.getValue().length - 1]);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"), eq("REMEDIATION_DRAFT_APPROVE"),
        eq("remediation_draft"), eq("5"), detail.capture());
    assertEquals("APPROVE", detail.getValue().get("decision"));
    assertFalse(String.valueOf(detail.getValue()).contains("同意该方案"));

    // 关键：审核只写草稿表，绝不触碰业务表
    verify(jdbcTemplate, never()).update(startsWith("UPDATE finding"), any(Object[].class));
  }

  /** 并发改判：SQL 影响 0 行时必须明确失败，而不是静默覆盖。 */
  @Test
  void reviewFailsWhenStateChangedConcurrently() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));
    when(jdbcTemplate.update(startsWith("UPDATE remediation_draft"), any(Object[].class)))
        .thenReturn(0);

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.review(5L, "APPROVE", ""));

    assertTrue(ex.getMessage().contains("已变更"));
  }

  // ── 编辑 ─────────────────────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void editingContentMarksHumanEditedAndKeepsProvenance() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));
    when(jdbcTemplate.update(startsWith("UPDATE remediation_draft SET content"), any(Object[].class)))
        .thenReturn(1);

    service.updateContent(5L, "人工修正后的方案");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), any(Object[].class));
    assertTrue(sql.getValue().contains("source = 'HUMAN_EDITED'"));

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"), eq("REMEDIATION_DRAFT_EDIT"),
        eq("remediation_draft"), eq("5"), detail.capture());
    assertFalse(String.valueOf(detail.getValue()).contains("人工修正后的方案"));
  }

  /** 内容未变属空操作：不写库、不记审计，避免污染审计流。 */
  @Test
  void editingWithIdenticalContentIsNoOp() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));

    service.updateContent(5L, "① 问题定位\n② 修复方案");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void editingRejectsBlankContent() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));

    assertThrows(IllegalArgumentException.class, () -> service.updateContent(5L, "   "));
  }

  // ── 列表 ─────────────────────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void listDraftsIsScopedToCurrentUserAndRejectsUnknownStatus() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    service.listDrafts(null, 10);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertTrue(sql.getValue().contains("WHERE tenant_id = ? AND user_id = ?"));
    // 列表不取正文，避免 30 条 × 20k 字符把响应撑爆
    assertFalse(sql.getValue().contains("content"));
    assertEquals(10, ((Number) args.getValue()[args.getValue().length - 1]).intValue());

    assertThrows(IllegalArgumentException.class, () -> service.listDrafts("NOT_A_STATUS", 10));
  }

  // ── 删除 ─────────────────────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void deleteDraftRemovesRowAndAudits() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(draftRow(5L, "DRAFT"));
    when(jdbcTemplate.update(startsWith("DELETE FROM remediation_draft"), any(Object[].class)))
        .thenReturn(1);

    service.deleteDraft(5L);

    verify(auditService).record(eq("alice"), eq("REMEDIATION_DRAFT_DELETE"),
        eq("remediation_draft"), eq("5"), any(Map.class));
  }
}