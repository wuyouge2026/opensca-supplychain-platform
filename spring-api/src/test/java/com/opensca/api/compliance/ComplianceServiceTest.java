package com.opensca.api.compliance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 合规发现载荷构建（纯单元测试，无 Spring 上下文）。
 *
 * <p>锁定：租户归属沿用 scoped SELECT；优先 raw_json，缺失/非法时回退列值并保留
 * extra_data.source；任务不存在（或跨租户）抛 NotFoundException；读取有上限。
 */
class ComplianceServiceTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private ComplianceService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(3L);
    service = new ComplianceService(
        jdbcTemplate, tenantScope, new JsonSupport(new ObjectMapper()));
  }

  private void stubScopedTask() {
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenReturn(Map.of(
            "scanner_task_id", "scan-9",
            "project_name", "历史项目"));
  }

  @SuppressWarnings("unchecked")
  private void stubFindingRow(
      String ruleId, String severity, String source, String rawJson) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(invocation -> {
          RowMapper<Object> mapper = invocation.getArgument(1);
          ResultSet rs = mock(ResultSet.class);
          when(rs.getString("rule_id")).thenReturn(ruleId);
          when(rs.getString("severity")).thenReturn(severity);
          when(rs.getString("source")).thenReturn(source);
          when(rs.getString("raw_json")).thenReturn(rawJson);
          return List.of(mapper.mapRow(rs, 0));
        });
  }

  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> findingsOf(Map<String, Object> payload) {
    return (List<Map<String, Object>>) payload.get("findings");
  }

  @Test
  void 载荷优先使用可解析的raw_json并带上任务元信息() {
    stubScopedTask();
    stubFindingRow(
        "COLUMN_RULE",
        "low",
        "column_source",
        "{\"rule_id\":\"MALICIOUS_001\",\"severity\":\"high\","
            + "\"extra_data\":{\"source\":\"malicious\"}}");

    Map<String, Object> payload = service.findingsPayloadForTenant(7L);

    assertThat(payload)
        .containsEntry("project_name", "历史项目")
        .containsEntry("scan_id", "scan-9");
    assertThat(findingsOf(payload)).containsExactly(Map.of(
        "rule_id", "MALICIOUS_001",
        "severity", "high",
        "extra_data", Map.of("source", "malicious")));
  }

  @Test
  void raw_json缺失时回退到rule_id_severity_source列() {
    stubScopedTask();
    stubFindingRow("MALICIOUS_001", "high", "malicious", null);

    Map<String, Object> payload = service.findingsPayloadForTenant(7L);

    assertThat(findingsOf(payload)).containsExactly(Map.of(
        "rule_id", "MALICIOUS_001",
        "severity", "high",
        "extra_data", Map.of("source", "malicious")));
  }

  @Test
  void raw_json不可解析时回退到列值() {
    stubScopedTask();
    stubFindingRow("MALICIOUS_001", "high", "malicious", "{not-json");

    Map<String, Object> payload = service.findingsPayloadForTenant(7L);

    assertThat(findingsOf(payload)).containsExactly(Map.of(
        "rule_id", "MALICIOUS_001",
        "severity", "high",
        "extra_data", Map.of("source", "malicious")));
  }

  @Test
  void 任务查询按当前租户限定_跨租户视为不存在() {
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.findingsPayloadForTenant(7L))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("7");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForMap(sql.capture(), args.capture());
    assertThat(sql.getValue())
        .contains("st.id = ?")
        .contains("st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)");
    assertThat(args.getValue()).containsExactly(7L, 3L);
    verify(jdbcTemplate, never())
        .query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  void 发现查询按任务并受上限约束() {
    stubScopedTask();
    stubFindingRow("MALICIOUS_001", "high", "malicious", null);

    service.findingsPayloadForTenant(7L);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .contains("WHERE scan_task_id = ?")
        .contains("LIMIT " + ComplianceService.MAX_COMPLIANCE_FINDINGS);
    assertThat(args.getValue()).containsExactly(7L);
  }
}
