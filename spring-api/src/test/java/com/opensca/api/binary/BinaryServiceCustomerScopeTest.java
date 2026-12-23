package com.opensca.api.binary;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;

/** 二进制分析历史列表必须按当前会话客户过滤。 */
class BinaryServiceCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private BinaryService service;

  @BeforeEach
  void setUp() {
    org.mockito.Mockito.when(tenantScope.requireTenantId()).thenReturn(1L);
    AppProperties properties = new AppProperties();
    properties.getBinary().setMaxSize(org.springframework.util.unit.DataSize.ofMegabytes(500));
    service = new BinaryService(mock(ScannerBusinessClient.class), jdbc, tenantScope,
        mock(AuditService.class), properties);
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void list_filtersBySessionCustomer() {
    service.list(10);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).query(sql.capture(), any(RowCallbackHandler.class), params.capture());
    assertThat(sql.getValue()).contains("WHERE tenant_id = ? AND customer_id = ?");
    assertThat(params.getValue()).containsExactly(1L, 7L, 10);
  }
}
