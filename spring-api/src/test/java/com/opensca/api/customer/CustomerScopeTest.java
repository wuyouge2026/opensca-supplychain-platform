package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 客户归属判定（CustomerScope）：fail-closed 契约——
 * 未登录/未绑定租户 403；客户不存在或不属于当前租户 404（不泄露存在性）；
 * projectFilter 生成 SQL 与参数在"全部客户/指定客户"两种形态下均按位正确。
 */
class CustomerScopeTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final CustomerScope scope = new CustomerScope(jdbcTemplate, tenantScope);

  @Test
  void 空客户id_不校验直接放行_生成仅租户过滤() {
    assertThat(scope.requireOwnedCustomer(null)).isNull();

    when(tenantScope.requireTenantId()).thenReturn(1L);
    var filter = scope.projectFilter(null, "a.project_id");
    assertThat(filter.sql())
        .isEqualTo("a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)");
    assertThat(filter.params()).containsExactly(1L);
  }

  @Test
  void 客户归属当前租户_校验通过并叠加customer过滤() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer WHERE id = ? AND tenant_id = ?"), eq(Long.class), eq(7L), eq(1L)))
        .thenReturn(7L);

    assertThat(scope.requireOwnedCustomer(7L)).isEqualTo(7L);

    var filter = scope.projectFilter(7L, "f.project_id");
    assertThat(filter.sql()).isEqualTo(
        "f.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)");
    assertThat(filter.params()).containsExactly(1L, 7L);
  }

  @Test
  void 客户属于其他租户_404不泄露存在性() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer WHERE id = ? AND tenant_id = ?"), eq(Long.class), eq(9L), eq(1L)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> scope.requireOwnedCustomer(9L))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("客户不存在");
  }

  @Test
  void 未绑定租户_403拒绝访问() {
    when(tenantScope.requireTenantId()).thenThrow(new ForbiddenException("未绑定租户"));

    assertThatThrownBy(() -> scope.requireOwnedCustomer(7L))
        .isInstanceOf(ForbiddenException.class);
  }

  @Test
  void projectFilter_列名按调用方透传() {
    when(tenantScope.requireTenantId()).thenReturn(3L);
    var filter = scope.projectFilter(null, "s.project_id");
    assertThat(filter.sql()).startsWith("s.project_id IN (");
    assertThat(filter.params()).containsExactly(3L);
  }
}
