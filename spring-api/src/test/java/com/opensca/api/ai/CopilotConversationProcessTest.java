package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;


import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 消息处理过程时间线的持久化（V35：process_json / duration_ms）。
 *
 * <p>锁定四条：时间线与回答**同路径写入**（assistant 消息）、掩码与截断后落库、
 * 会话详情把解析后的 {@code process} 数组与 durationMs 回给前端、旧消息
 * （NULL / 非法 JSON）不炸 DTO 构建。
 */
class CopilotConversationProcessTest {

  private JdbcTemplate jdbcTemplate;
  private CopilotConversationService service;
  private AppProperties properties;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    properties = new AppProperties();
    when(tenantScope.requireTenantId()).thenReturn(7L);
    TenantContext.set(new AuthService.SessionUser(1L, "alice", "Alice", "USER", 0L, 7L));
    service = new CopilotConversationService(jdbcTemplate, tenantScope,
        mock(AuditService.class), properties);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void appendMessage写入assistant时间线与耗时() {
    List<Map<String, Object>> timeline = List.of(
        Map.of("t", "2026-12-16T00:00:00Z", "kind", "thinking"),
        Map.of("t", "2026-12-16T00:00:01Z", "kind", "tool_call", "tool", "findings.stats"));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    boolean written = service.appendMessage(5L, "assistant", "答案", timeline, 1234);

    assertThat(written).isTrue();
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    // 容量 UPDATE 与 INSERT 都是 update(String, Object...) 形态；全捕获后按 SQL 过滤，
    // 避免 Mockito 的 startsWith 匹配器在 UPDATE 上也参与「参数不同」判定。
    verify(jdbcTemplate, org.mockito.Mockito.atLeast(2)).update(sql.capture(), args.capture());
    String insertSql = sql.getAllValues().stream()
        .filter(value -> value.startsWith("INSERT INTO copilot_message"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("INSERT 语句未出现: " + sql.getAllValues()));
    assertThat(insertSql).contains("process_json").contains("duration_ms");
    int insertIndex = sql.getAllValues().indexOf(insertSql);
    Object[] values = args.getAllValues().get(insertIndex);
    // (conversation_id, role, content, process_json, duration_ms)
    assertThat(values).hasSize(5);
    assertThat(values[4]).isEqualTo(1234);
    String processJson = String.valueOf(values[3]);
    assertThat(processJson).contains("\"kind\":\"thinking\"").contains("\"tool\":\"findings.stats\"");
  }

  @Test
  void appendMessage的user消息不带时间线_历史关闭不落库() {
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    service.appendMessage(5L, "user", "你好", List.of(), null);
    // user 消息：容量 UPDATE + INSERT 两次 update，但 INSERT 的 process_json 恒为 NULL
    ArgumentCaptor<Object[]> insertArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, org.mockito.Mockito.times(1))
        .update(org.mockito.ArgumentMatchers.startsWith("INSERT INTO copilot_message"), insertArgs.capture());
    assertThat(insertArgs.getValue()[3]).isNull();

    properties.getCopilot().setRetentionDays(0);
    assertThat(service.appendMessage(5L, "assistant", "答案",
        List.of(Map.of("kind", "thinking")), 10)).isFalse();
    // 关闭历史时不再产生新的数据库访问（与现有行为一致：仍只有上面的 2 次）
    verify(jdbcTemplate, org.mockito.Mockito.times(2))
        .update(anyString(), any(Object[].class));
  }

  @Test
  void appendMessage的时间线被裁剪到200条以内() {
    List<Map<String, Object>> timeline = new ArrayList<>();
    for (int i = 0; i < 500; i++) {
      timeline.add(Map.of("t", "2026-12-16T00:00:00Z", "kind", "tool_result", "summary", "s" + i));
    }
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.appendMessage(5L, "assistant", "答案", timeline, 10);

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(startsWith("INSERT INTO copilot_message"), args.capture());
    String processJson = String.valueOf(args.getValue()[3]);
    // 500 条被裁到 200：裁剪后的 JSON 里只剩最新 200 条的 summary
    assertThat(processJson).doesNotContain("s0\"");
    assertThat(processJson).contains("s499\"");
    assertThat(processJson.length()).isLessThan(200 * 80);
  }

  @Test
  void 会话详情把process数组与耗时回给前端() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new HashMap<>(Map.of("id", 12L)));
    List<Map<String, Object>> rows = new ArrayList<>();
    rows.add(row(1L, "user", "你好", null, null));
    rows.add(row(2L, "assistant", "答案",
        "[{\"t\":\"2026-12-16T00:00:00Z\",\"kind\":\"tool_result\",\"rows\":522}]", 210));
    doAnswer(invocation -> {
      RowMapper<Map<String, Object>> mapper = invocation.getArgument(1);
      List<Map<String, Object>> mapped = new ArrayList<>();
      for (Map<String, Object> item : rows) {
        mapped.add(mapper.mapRow(mockRow(item), 0));
      }
      return mapped;
    }).when(jdbcTemplate).query(anyString(), any(RowMapper.class), any(Object[].class));

    Map<String, Object> detail = service.getConversation(12L);

    List<Map<String, Object>> messages = (List<Map<String, Object>>) (List<?>) detail.get("messages");
    assertThat(messages.get(0)).doesNotContainKeys("process", "durationMs");
    assertThat(messages.get(1).get("durationMs")).isEqualTo(210);
    assertThat((List<?>) messages.get(1).get("process")).hasSize(1);
    assertThat(((Map<?, ?>) ((List<?>) messages.get(1).get("process")).get(0)).get("kind"))
        .isEqualTo("tool_result");
  }

  @Test
  void 会话详情对NULL或非法process_json保持宽容() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new HashMap<>(Map.of("id", 12L)));
    doAnswer(invocation -> {
      RowMapper<Map<String, Object>> mapper = invocation.getArgument(1);
      List<Map<String, Object>> mapped = new ArrayList<>();
      mapped.add(mapper.mapRow(mockRow(row(1L, "user", "你好", null, null)), 0));
      mapped.add(mapper.mapRow(mockRow(row(2L, "assistant", "旧消息", "不是JSON", 5)), 0));
      mapped.add(mapper.mapRow(mockRow(row(3L, "assistant", "旧消息2", "  ", null)), 0));
      return mapped;
    }).when(jdbcTemplate).query(anyString(), any(RowMapper.class), any(Object[].class));

    Map<String, Object> detail = service.getConversation(12L);

    List<Map<String, Object>> messages = (List<Map<String, Object>>) (List<?>) detail.get("messages");
    assertThat(messages.get(1)).doesNotContainKey("process");
    assertThat(messages.get(2)).doesNotContainKey("process");
    assertThat(messages.get(1).get("durationMs")).isEqualTo(5);
    assertThat(messages.get(2).get("durationMs")).isNull();
  }

  private static Map<String, Object> row(
      long id, String role, String content, String processJson, Integer durationMs) {
    Map<String, Object> item = new HashMap<>();
    item.put("id", id);
    item.put("role", role);
    item.put("content", content);
    if (processJson != null) {
      item.put("process_json", processJson);
    }
    if (durationMs != null) {
      item.put("duration_ms", durationMs);
    }
    return item;
  }

  /** 最小 ResultSet 桩：RowMapper 只会按名字读这些列。 */
  @SuppressWarnings("unchecked")
  private static java.sql.ResultSet mockRow(Map<String, Object> item) throws java.sql.SQLException {
    java.sql.ResultSet rs = mock(java.sql.ResultSet.class);
    when(rs.getLong("id")).thenReturn((Long) item.get("id"));
    when(rs.getString("role")).thenReturn((String) item.get("role"));
    when(rs.getString("content")).thenReturn((String) item.get("content"));
    when(rs.getString("process_json")).thenReturn((String) item.get("process_json"));
    Number duration = (Number) item.get("duration_ms");
    org.mockito.Mockito.when(rs.getInt("duration_ms"))
        .thenReturn(duration == null ? 0 : duration.intValue());
    org.mockito.Mockito.when(rs.wasNull()).thenReturn(duration == null);
    java.sql.Timestamp created = java.sql.Timestamp.from(java.time.Instant.EPOCH);
    when(rs.getTimestamp("created_at")).thenReturn(created);
    return rs;
  }
}
