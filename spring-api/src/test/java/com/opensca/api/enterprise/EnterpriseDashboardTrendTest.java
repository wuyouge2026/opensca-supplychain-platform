package com.opensca.api.enterprise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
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
 * 企业仪表板聚合（trend 修复回归，2026-12-09）。
 *
 * <p>回归背景：trend SQL 的 findings 列此前硬编码 0——前端图例有「发现数」
 * 但恒为 0，误导用户以为无发现增长。修复后按 finding.created_at 与任务数
 * UNION 成同轴双序列。
 */
class EnterpriseDashboardTrendTest {

  private JdbcTemplate jdbcTemplate;
  private EnterpriseController controller;
  private String capturedTrendSql;

  @BeforeEach
  @SuppressWarnings("unchecked")
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    Mockito.when(tenantScope.requireTenantId()).thenReturn(1L);
    CustomerScope customerScope = mock(CustomerScope.class);
    // 客户 3：project_id IN (子查询)，参数 [3, 1]（customer 归属校验 + 租户）
    Mockito.when(customerScope.requireOwnedCustomer(3L)).thenReturn(3L);
    Mockito.when(customerScope.projectFilter(eq(3L), anyString()))
        .thenReturn(new CustomerScope.ProjectFilter(
            "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)",
            List.of(1L, 3L)));

    // 全部 queryForList 捕获 SQL 并返回空列表（dashboard 里多次调用，顺序无关）
    when(jdbcTemplate.queryForList(anyString(), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("SUM(scans)")) {
            capturedTrendSql = sql;
          }
          return List.of();
        });
    // queryForObject：avgScore 形态 (sql, Double.class, varargs params)
    Mockito.when(jdbcTemplate.queryForObject(anyString(), eq(Double.class), any(Object[].class)))
        .thenReturn(31.3);
    // getCount 形态 (sql, Integer.class, varargs params)
    Mockito.when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    controller = new EnterpriseController(jdbcTemplate, tenantScope, customerScope);
  }

  @Test
  void trend_SQL包含finding按日聚合分支() {
    controller.dashboard(3L);

    assertThat(capturedTrendSql).isNotNull();
    // 两个分支都在：scan_task 按日 + finding 按日
    assertThat(capturedTrendSql).contains("FROM scan_task st");
    assertThat(capturedTrendSql).contains("FROM finding f");
    // findings 不再硬编码 0（SELECT DATE(f.created_at) 分支的 COUNT(*)）
    assertThat(capturedTrendSql).contains("SUM(findings) AS findings");
    assertThat(capturedTrendSql).contains("UNION ALL");
    // 两个占位符都填充（formatted 两次 inProject）
    assertThat(capturedTrendSql).doesNotContain("%s");
  }

  @Test
  void dashboard_返回KPI结构() {
    Map<String, Object> result = controller.dashboard(3L);

    @SuppressWarnings("unchecked")
    Map<String, Object> kpi = (Map<String, Object>) result.get("kpi");
    assertThat(kpi).containsKeys("total_projects", "total_scans", "total_assets",
        "total_findings", "overall_avg_score", "compliance_rate");
    // KPI 来自 mock 的计数（0），avgScore=31.3
    assertThat(kpi.get("overall_avg_score")).isEqualTo(31.3);
  }
}
