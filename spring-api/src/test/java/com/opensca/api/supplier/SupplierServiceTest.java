package com.opensca.api.supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 供应商列表 · 客户过滤（2026-11-04）：
 * - 占位符顺序契约：子查询内 (p.tenant_id, p.customer_id) 在前，外层 s.tenant_id 在后——
 *   回归锁定（此前参数序错导致服务端内部错误）；
 * - 无 customerId 时仅租户过滤，行为与历史一致。
 */
class SupplierServiceTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final CustomerScope customerScope = mock(CustomerScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final SupplierService service =
      new SupplierService(jdbcTemplate, auditService, tenantScope, customerScope);

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(customerScope.requireOwnedCustomer(null)).thenReturn(null);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void 客户过滤_参数按占位符顺序传递_三参() {
    when(customerScope.requireOwnedCustomer(7L)).thenReturn(7L);

    service.listSuppliers(7L);

    // SQL 占位符顺序：外层 s.tenant_id → 子查询 p.tenant_id → p.customer_id
    verify(jdbcTemplate).query(contains("s.name IN (SELECT p.supplier_name FROM project p"),
        any(RowMapper.class), eq(1L), eq(1L), eq(7L));
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void 无客户过滤_仅租户参数_行为不变() {
    service.listSuppliers(null);

    verify(jdbcTemplate).query(contains("WHERE s.tenant_id = ?"),
        any(RowMapper.class), eq(1L));
    verify(jdbcTemplate).query(contains("ORDER BY s.name ASC"),
        any(RowMapper.class), eq(1L));
  }

  @Test
  void 客户过滤SQL_包含供应商名称子查询与安全级别无关列() {
    when(customerScope.requireOwnedCustomer(7L)).thenReturn(7L);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          assertThat(sql).contains("p.supplier_name IS NOT NULL");
          assertThat(sql).contains("p.customer_id = ?");
          return List.of();
        });
    service.listSuppliers(7L);
  }
}
