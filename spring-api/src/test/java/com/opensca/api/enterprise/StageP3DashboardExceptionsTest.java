package com.opensca.api.enterprise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * P3 企业仪表盘 exceptions 汇总块（2026-12-19）。
 *
 * <p>口径（不依赖惰性到期）：ACTIVE 且未过期 = active；ACTIVE 且 valid_until 30 天内 =
 * expiringSoon30d；EXPIRED 或 ACTIVE 但已过期 = expired；REVOKED 不计。
 */
class StageP3DashboardExceptionsTest {

  private static final long TENANT_ID = 1L;
  private static final long CUSTOMER_ID = 3L;

  private JdbcTemplate jdbcTemplate;
  private EnterpriseController controller;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    CustomerScope customerScope = mock(CustomerScope.class);
    when(customerScope.requireOwnedCustomer(CUSTOMER_ID)).thenReturn(CUSTOMER_ID);
    when(customerScope.projectFilter(eq(CUSTOMER_ID), anyString()))
        .thenReturn(new CustomerScope.ProjectFilter(
            "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)",
            List.of(TENANT_ID, CUSTOMER_ID)));
    when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenAnswer(inv -> {
      String sql = inv.getArgument(0);
      if (sql.contains("FROM project_exception_approval")) {
        return List.of(Map.of(
            "active", 2L,
            "expiring_soon_30d", 1L,
            "expired", 3L));
      }
      return List.of();
    });
    when(jdbcTemplate.queryForObject(anyString(), eq(Double.class), any(Object[].class)))
        .thenReturn(31.3);
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);
    controller = new EnterpriseController(jdbcTemplate, tenantScope, customerScope);
  }

  @Test
  @SuppressWarnings("unchecked")
  void 仪表盘追加exceptions汇总_按租户范围且使用非惰性口径() {
    Map<String, Object> result = controller.dashboard(CUSTOMER_ID);

    Map<String, Object> exceptions = (Map<String, Object>) result.get("exceptions");
    assertThat(exceptions)
        .containsEntry("active", 2)
        .containsEntry("expiringSoon30d", 1)
        .containsEntry("expired", 3);

    // 捕获 exceptions 统计 SQL 与参数：租户过滤 + 三种状态口径
    List<String> sqls = new ArrayList<>();
    List<Object[]> argsList = new ArrayList<>();
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    org.mockito.Mockito.verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
        .queryForList(sqlCaptor.capture(), argsCaptor.capture());
    sqls.addAll(sqlCaptor.getAllValues());
    argsList.addAll(argsCaptor.getAllValues());

    String exceptionSql = sqls.stream()
        .filter(s -> s.contains("FROM project_exception_approval"))
        .findFirst().orElseThrow();
    assertThat(exceptionSql)
        .contains("status = 'ACTIVE' AND valid_until >= CURRENT_DATE")
        .contains("DATE_ADD(CURRENT_DATE, INTERVAL 30 DAY)")
        .contains("status = 'EXPIRED'")
        .contains("status = 'ACTIVE' AND valid_until < CURRENT_DATE")
        .doesNotContain("'REVOKED'");

    Object[] exceptionArgs = argsList.stream()
        .filter(a -> a.length == 2 && a[0].equals(TENANT_ID) && a[1].equals(CUSTOMER_ID))
        .findFirst().orElseThrow();
    assertThat(exceptionArgs).containsExactly(TENANT_ID, CUSTOMER_ID);
  }
}
