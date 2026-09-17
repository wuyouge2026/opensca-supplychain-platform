package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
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
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 对话历史持久化的边界测试。
 *
 * <p>锁定四类必须成立的约束：**留存 0 = 完全不落库**、归属隔离（越权/不存在统一 404 且不写入）、
 * 审计永不记录对话正文、到期清理只作用于本人。
 */
class CopilotConversationServiceTest {

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private AppProperties properties;
  private CopilotConversationService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    properties = new AppProperties();
    when(tenantScope.requireTenantId()).thenReturn(7L);
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service = new CopilotConversationService(jdbcTemplate, tenantScope, auditService, properties);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── 留存开关 ──────────────────────────────────────────

  @Test
  void retentionZeroDisablesHistoryCompletely() {
    properties.getCopilot().setRetentionDays(0);

    assertFalse(service.historyEnabled());
    assertEquals(0, service.retentionDays());
    assertNull(service.createConversation("/", "none", "", "你好"));
    assertFalse(service.appendMessage(1L, "user", "你好"));
    assertFalse(service.ownsConversation(1L));
    assertFalse(service.hasRoom(1L));
    assertEquals(List.of(), service.recentMessages(1L, 8));
    // 关闭历史时连一次数据库访问都不应发生
    verifyNoInteractions(jdbcTemplate);
  }

  /** 负留存没有业务含义，按"关闭"处理（fail-closed），而不是当成很大的留存天数。 */
  @Test
  void negativeRetentionIsTreatedAsDisabled() {
    properties.getCopilot().setRetentionDays(-5);

    assertFalse(service.historyEnabled());
    assertNull(service.createConversation("/", "none", "", "你好"));
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void createConversationReturnsGeneratedKey() {
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 42L));
          return 1;
        });

    Long created = service.createConversation("/risks/1", "finding", "1", "这个风险怎么修？");

    assertEquals(42L, created.longValue());
  }

  // ── 消息写入：归属 + 容量 ──────────────────────────────

  /** 会话不属于本人或已达上限时，条件 UPDATE 影响 0 行 → 不得插入消息。 */
  @Test
  void appendMessageSkipsWhenNotOwnedOrFull() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(0);

    assertFalse(service.appendMessage(5L, "user", "你好"));
    verify(jdbcTemplate, never())
        .update(startsWith("INSERT INTO copilot_message"), any(Object[].class));
  }

  @Test
  void appendMessageWritesWhenOwnedAndHasRoom() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    assertTrue(service.appendMessage(5L, "user", "你好"));
    verify(jdbcTemplate).update(startsWith("INSERT INTO copilot_message"), any(Object[].class));
  }

  /** 容量与自增在同一条 UPDATE 内判定，SQL 必须带上限条件，否则并发下会写超。 */
  @Test
  void appendMessageEnforcesLimitInsideTheSameUpdate() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.appendMessage(5L, "user", "你好");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, atLeastOnce()).update(sql.capture(), any(Object[].class));
    assertTrue(sql.getAllValues().stream().anyMatch(text -> text.contains("message_count < ?")));
  }

  @Test
  void appendMessageRejectsUnknownRole() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    assertThrows(IllegalArgumentException.class,
        () -> service.appendMessage(5L, "system", "试图注入系统角色"));
  }

  // ── 归属隔离：越权/不存在 → 404，且不产生副作用 ────────────

  @Test
  void getConversationThrowsNotFoundWhenNotOwned() {
    doThrow(new EmptyResultDataAccessException(1)).when(jdbcTemplate)
        .queryForObject(anyString(), any(RowMapper.class), any(Object[].class));

    assertThrows(NotFoundException.class, () -> service.getConversation(9L));
  }

  @Test
  void deleteConversationThrowsNotFoundAndSkipsSideEffectsWhenNotOwned() {
    doThrow(new EmptyResultDataAccessException(1)).when(jdbcTemplate)
        .queryForObject(anyString(), any(RowMapper.class), any(Object[].class));

    assertThrows(NotFoundException.class, () -> service.deleteConversation(9L));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  // ── 列表与清理 ────────────────────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void listConversationsIsScopedToCurrentUserAndPurgesOnlyOwnExpiredRows() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(0);
    doReturn(List.of()).when(jdbcTemplate)
        .query(anyString(), any(RowMapper.class), any(Object[].class));

    assertEquals(List.of(), service.listConversations(null));

    ArgumentCaptor<String> purgeSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> purgeArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(purgeSql.capture(), purgeArgs.capture());
    assertTrue(purgeSql.getValue().contains("DELETE FROM copilot_conversation"));
    assertTrue(purgeSql.getValue().contains("WHERE tenant_id = ? AND user_id = ?"));
    assertTrue(purgeSql.getValue().contains("expires_at <= NOW()"));
    assertEquals(2, purgeArgs.getValue().length);
    assertEquals(7L, purgeArgs.getValue()[0]);
    assertEquals(1L, purgeArgs.getValue()[1]);

    ArgumentCaptor<String> listSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(listSql.capture(), any(RowMapper.class), any(Object[].class));
    assertTrue(listSql.getValue().contains("WHERE tenant_id = ? AND user_id = ?"));
    assertTrue(listSql.getValue().contains("expires_at > NOW()"));
  }

  @Test
  void clearConversationsIsScopedToCurrentUserAndAuditedWithoutContent() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(3);

    assertEquals(3, service.clearConversations());

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), any(Object[].class));
    assertTrue(sql.getValue().contains("WHERE tenant_id = ? AND user_id = ?"));

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"), eq("COPILOT_CONVERSATIONS_CLEAR"),
        eq("copilot_conversation"), eq("-"), detail.capture());
    assertEquals(3, detail.getValue().get("deleted"));
    // 审计只记元数据：绝不能出现对话正文
    assertFalse(detail.getValue().containsKey("content"));
  }

  // ── 历史读取（模型上下文的来源） ─────────────────────────

  @Test
  void recentMessagesReturnsEmptyForForeignConversation() {
    when(jdbcTemplate.queryForObject(startsWith("SELECT COUNT(*)"), any(Class.class), any(Object[].class)))
        .thenReturn(0);

    assertEquals(List.of(), service.recentMessages(3L, 8));
    verify(jdbcTemplate, never())
        .query(startsWith("SELECT role, content"), any(RowMapper.class), any(Object[].class));
  }

  /**
   * SQL 按 {@code id DESC} 取"最近 N 条"，交给模型的上下文必须恢复为时间升序，
   * 否则模型的对话顺序是倒的。
   */
  @Test
  @SuppressWarnings("unchecked")
  void recentMessagesAreReturnedInChronologicalOrder() {
    when(jdbcTemplate.queryForObject(startsWith("SELECT COUNT(*)"), any(Class.class), any(Object[].class)))
        .thenReturn(1);
    doReturn(new ArrayList<>(List.of(
        Map.of("role", "assistant", "content", "第二个回答"),
        Map.of("role", "user", "content", "第一个问题"))))
        .when(jdbcTemplate)
        .query(startsWith("SELECT role, content"), any(RowMapper.class), any(Object[].class));

    List<Map<String, String>> history = service.recentMessages(3L, 8);

    assertEquals(List.of("第一个问题", "第二个回答"),
        history.stream().map(item -> item.get("content")).toList());
  }

  /** 单次读取必须被截断，避免超大会话把请求体撑爆上游模型。 */
  @Test
  @SuppressWarnings("unchecked")
  void recentMessagesClampsRequestedLimit() {
    when(jdbcTemplate.queryForObject(startsWith("SELECT COUNT(*)"), any(Class.class), any(Object[].class)))
        .thenReturn(1);
    doReturn(new ArrayList<>()).when(jdbcTemplate)
        .query(startsWith("SELECT role, content"), any(RowMapper.class), any(Object[].class));

    service.recentMessages(3L, 10_000);

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(startsWith("SELECT role, content"), any(RowMapper.class), args.capture());
    Object limit = args.getValue()[args.getValue().length - 1];
    assertTrue(((Number) limit).intValue() <= 50, "读取上限必须被收敛到硬上限内");
  }
}