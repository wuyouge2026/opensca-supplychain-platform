package com.opensca.api.sbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** SBOM 详情必须绑定到当前会话客户的项目。 */
class SbomServiceCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private SbomService service;

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new SbomService(jdbc, mock(MinioClient.class), new AppProperties(),
        mock(JsonSupport.class), tenantScope, new CustomerScope(jdbc, tenantScope));
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void getSbom_filtersBySessionCustomer() {
    when(jdbc.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.getSbom(5L)).isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).queryForObject(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("AND s.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)");
    assertThat(params.getValue()).containsExactly(5L, 1L, 7L);
  }
}
