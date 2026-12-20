package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 客户服务测试：CRUD 契约、租户隔离、删除保护（有软件/评估引用时拒绝）。
 */
class CustomerServiceTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final CustomerService service = new CustomerService(
      jdbcTemplate, tenantScope, auditService, new JsonSupport(new com.fasterxml.jackson.databind.ObjectMapper()),
      mock(io.minio.MinioClient.class), new com.opensca.api.config.AppProperties());

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 创建_自动生成编号并审计() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(inv -> {
          KeyHolder kh = inv.getArgument(1);
          kh.getKeyList().add(Map.of("GENERATED_KEY", 7L));
          return 1;
        });
    // get(id) 回读（rowMapper 实际产出 LinkedHashMap，可变）
    Map<String, Object> row = new java.util.LinkedHashMap<>(Map.of("id", 7L, "name", "某航空公司"));
    when(jdbcTemplate.query(contains("FROM customer c"), any(org.springframework.jdbc.core.RowMapper.class),
        eq(7L), eq(1L))).thenReturn(List.of(row));

    Map<String, Object> result = service.create("某航空公司", null, "张工", "民航", "");

    assertThat(result).containsEntry("name", "某航空公司");
    verify(auditService).record(eq(null), eq(AuditService.ACTION_CUSTOMER_CREATE),
        eq("customer"), eq("7"), any());
  }

  @Test
  void 删除_客户下有软件时拒绝() {
    // delete 现要求管理员（P1-1 服务层 AdminGuard）：本用例守的是"有软件拒绝"的删除保护，
    // 会话角色只是让守卫放行的测试前置。
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, 1L));
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.queryForObject(contains("FROM customer WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(7L), eq(1L))).thenReturn(1);
    when(jdbcTemplate.queryForObject(contains("FROM project WHERE customer_id = ?"),
        eq(Integer.class), eq(7L))).thenReturn(3);

    assertThatThrownBy(() -> service.delete(7L))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("3 个软件");
  }

  @Test
  void 详情_越权与不存在同一错误() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.query(contains("FROM customer c"), any(org.springframework.jdbc.core.RowMapper.class),
        eq(9L), eq(1L))).thenReturn(List.of());

    assertThatThrownBy(() -> service.get(9L)).isInstanceOf(NotFoundException.class);
  }
}
