package com.opensca.api.enterprise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * P1-2：企业仪表板合规率口径回归。
 *
 * <p>修复前 SQL 把 {@code CONFIRMED}（已确认漏洞，仍是开放风险）算进“合规/已关闭”，
 * 导致 KPI 虚高。修复后已关闭集合与
 * {@code FindingService.RESOLVED_STATUSES} / 统一评分口径一致，且大小写不敏感。
 */
class EnterpriseDashboardMetricTest {

  private static final long TENANT_ID = 1L;
  private static final long CUSTOMER_ID = 3L;
  private static final long TOTAL_FINDINGS = 10L;
  private static final long RESOLVED_FINDINGS = 4L;
  private static final long FIXED_FINDINGS = 2L;

  private JdbcTemplate jdbcTemplate;
  private EnterpriseController controller;
  private String resolvedSql;
  private String fixedSql;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    Mockito.when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    CustomerScope customerScope = mock(CustomerScope.class);
    Mockito.when(customerScope.requireOwnedCustomer(CUSTOMER_ID)).thenReturn(CUSTOMER_ID);
    Mockito.when(customerScope.projectFilter(eq(CUSTOMER_ID), anyString()))
        .thenReturn(new CustomerScope.ProjectFilter(
            "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)",
            List.of(TENANT_ID, CUSTOMER_ID)));

    when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenReturn(List.of());
    when(jdbcTemplate.queryForObject(anyString(), eq(Double.class), any(Object[].class)))
        .thenReturn(31.3);
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("LOWER(status) IN ('false_positive','fixed','wont_fix')")) {
            resolvedSql = sql;
            return (int) RESOLVED_FINDINGS;
          }
          if (sql.contains("LOWER(status) = 'fixed'")) {
            fixedSql = sql;
            return (int) FIXED_FINDINGS;
          }
          if (sql.contains("FROM finding") && sql.contains("COUNT(*)")) {
            return (int) TOTAL_FINDINGS;
          }
          return 0;
        });

    controller = new EnterpriseController(jdbcTemplate, tenantScope, customerScope);
  }

  @Test
  void 已关闭口径_包含FIXED_FALSE_POSITIVE_WONT_FIX_排除CONFIRMED_且大小写不敏感() {
    Map<String, Object> result = controller.dashboard(CUSTOMER_ID);

    assertThat(resolvedSql).isNotNull();
    assertThat(resolvedSql)
        .as("CONFIRMED 是已确认漏洞，仍是开放风险，绝不能算作合规/已关闭")
        .contains("LOWER(status) IN ('false_positive','fixed','wont_fix')")
        .doesNotContainIgnoringCase("confirmed");
    assertThat(resolvedSql).contains("LOWER(status)");
    assertThat(fixedSql).isNotNull();
    assertThat(fixedSql).contains("LOWER(status) = 'fixed'").doesNotContainIgnoringCase("confirmed");

    verify(jdbcTemplate).queryForObject(
        contains("LOWER(status) IN ('false_positive','fixed','wont_fix')"),
        eq(Integer.class), eq(TENANT_ID), eq(CUSTOMER_ID));
    verify(jdbcTemplate).queryForObject(
        contains("LOWER(status) = 'fixed'"),
        eq(Integer.class), eq(TENANT_ID), eq(CUSTOMER_ID));

    @SuppressWarnings("unchecked")
    Map<String, Object> kpi = (Map<String, Object>) result.get("kpi");
    assertThat(kpi)
        .containsKeys("total_projects", "total_scans", "total_assets",
            "total_findings", "overall_avg_score", "compliance_rate", "fix_rate");
    // compliance_rate = 已关闭(4)/全部(10) = 40；fix_rate = FIXED(2)/全部(10) = 20
    assertThat(kpi.get("compliance_rate")).isEqualTo(40.0);
    assertThat(kpi.get("fix_rate")).isEqualTo(20.0);
    assertThat(kpi.get("total_findings")).isEqualTo((int) TOTAL_FINDINGS);
    verify(jdbcTemplate, times(1)).queryForObject(
        contains("LOWER(status) IN ('false_positive','fixed','wont_fix')"),
        eq(Integer.class), eq(TENANT_ID), eq(CUSTOMER_ID));
  }

  @Test
  void 零发现时合规率为100() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenAnswer(inv -> 0);

    Map<String, Object> result = controller.dashboard(CUSTOMER_ID);

    @SuppressWarnings("unchecked")
    Map<String, Object> kpi = (Map<String, Object>) result.get("kpi");
    assertThat(kpi.get("compliance_rate")).isEqualTo(100.0);
    assertThat(kpi.get("fix_rate")).isEqualTo(100.0);
  }
}
