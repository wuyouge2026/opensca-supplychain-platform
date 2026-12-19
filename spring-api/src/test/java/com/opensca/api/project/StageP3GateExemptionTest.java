package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * P3 阶段 6 门禁与例外联动（2026-12-19）：ACTIVE 且未过期（valid_until >= CURRENT_DATE）
 * 的例外把其覆盖的高危发现排除在「未闭环」之外——
 * 发现级（finding_id = f.id）或项目级（finding_id IS NULL 且 risk_level = severity）。
 * EXPIRED / REVOKED / 已过期 ACTIVE 不豁免。
 */
class StageP3GateExemptionTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectStageService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    service = new ProjectStageService(jdbcTemplate, tenantScope, auditService);
  }

  @SuppressWarnings("unchecked")
  private String gateSql(int unhandled) {
    when(jdbcTemplate.queryForObject(contains("FROM finding"), eq(Integer.class),
        any(Object[].class))).thenReturn(unhandled);
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    // 评估一次以捕获 SQL
    Map<String, Object> gate = service.evaluateCompletionGate(6, PROJECT_ID);
    verify(jdbcTemplate).queryForObject(sql.capture(), eq(Integer.class), any(Object[].class));
    assertThat(gate).containsKey("passed");
    return sql.getValue();
  }

  @Test
  void 门禁SQL_嵌入ACTIVE未过期例外豁免_NOT_EXISTS() {
    String sql = gateSql(0);

    assertThat(sql.replaceAll("\\s+", " "))
        .contains("NOT EXISTS ( SELECT 1 FROM project_exception_approval")
        .contains("status = 'ACTIVE'")
        .contains("valid_until >= CURRENT_DATE")
        .contains("finding_id = f.id")
        .contains("finding_id IS NULL")
        .contains("LOWER(exc.risk_level) = LOWER(f.severity)");
    // 既有处置计划豁免与高危未闭环口径保留
    assertThat(sql)
        .contains("LOWER(f.severity) IN ('critical', 'high')")
        .contains("NOT EXISTS (SELECT 1 FROM remediation_plan rp");
  }

  @Test
  void 因例外豁免后剩余未处置数为0_门禁放行() {
    when(jdbcTemplate.queryForObject(contains("FROM finding"), eq(Integer.class),
        any(Object[].class))).thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(6, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> failures = (List<Map<String, Object>>) gate.get("failures");
    assertThat(failures).isEmpty();
  }

  @Test
  void 仍有未处置高危_门禁失败且文案保持可读() {
    when(jdbcTemplate.queryForObject(contains("FROM finding"), eq(Integer.class),
        any(Object[].class))).thenReturn(2);

    Map<String, Object> gate = service.evaluateCompletionGate(6, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> failures = (List<Map<String, Object>>) gate.get("failures");
    assertThat(failures.get(0).get("rule")).isEqualTo("closed_loop_unhandled_high_risk");
    assertThat(String.valueOf(failures.get(0).get("message")))
        .isEqualTo("存在高危未闭环发现且无处置计划");
  }
}
