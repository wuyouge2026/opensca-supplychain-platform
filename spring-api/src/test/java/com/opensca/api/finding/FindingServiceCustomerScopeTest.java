package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** 发现详情必须同时校验租户与当前会话客户归属，防止复用发现 id 跨客户读取。 */
class FindingServiceCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private FindingService service;

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new FindingService(jdbc, mock(JsonSupport.class), mock(AuditService.class), tenantScope,
        new CustomerScope(jdbc, tenantScope));
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void getFinding_appliesSessionCustomerFilter() {
    when(jdbc.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.getFinding(33L)).isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).queryForObject(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("f.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)");
    assertThat(sql.getValue()).contains("f.scan_task_id IN (SELECT id FROM scan_task WHERE tenant_id = ? AND customer_id = ?)");
    assertThat(params.getValue()).containsExactly(33L, 1L, 1L, 7L, 1L, 7L);
  }
}
