package com.opensca.api.score;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** 风险评分与历史必须按会话客户校验项目归属。 */
class ProjectRiskScoreCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private ProjectRiskScoreService service;

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new ProjectRiskScoreService(jdbc, tenantScope);
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
    when(jdbc.query(anyString(), any(RowMapper.class), any(Object[].class))).thenReturn(List.of());
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void getProjectRiskScore_filtersProjectBySessionCustomer() {
    assertThatThrownBy(() -> service.getProjectRiskScore(9L))
        .isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).query(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("AND customer_id = ?");
    assertThat(params.getValue()).containsExactly(9L, 1L, 7L);
  }
}
