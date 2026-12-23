package com.opensca.api.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** 报告接口必须遵守当前会话客户上下文，不能凭请求参数或报告 id 绕过。 */
class ReportServiceCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private ReportService service;

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new ReportService(jdbc, null, new AppProperties(), tenantScope, mock(AuditService.class));
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void listReports_rejectsCustomerIdDifferentFromSession() {
    assertThatThrownBy(() -> service.listReports(null, 8L, null))
        .isInstanceOf(ForbiddenException.class);
  }

  @Test
  void listReports_usesSessionCustomerWhenRequestOmitsIt() {
    when(jdbc.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    service.listReports(null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).query(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("r.customer_id = ?");
    assertThat(params.getValue()).containsExactly(1L, 7L, 7L, 7L, 7L);
  }

  @Test
  void getReport_appliesSessionCustomerFilter() {
    when(jdbc.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.getReport(12L))
        .isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).queryForObject(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("AND (r.customer_id = ? OR ca.customer_id = ?");
    assertThat(params.getValue()).containsExactly(1L, 12L, 7L, 7L, 7L, 7L);
  }
}
