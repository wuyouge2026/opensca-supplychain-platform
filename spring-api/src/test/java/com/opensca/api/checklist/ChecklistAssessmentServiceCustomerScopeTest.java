package com.opensca.api.checklist;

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
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** 检查表作业详情必须限制在当前会话客户范围内。 */
class ChecklistAssessmentServiceCustomerScopeTest {

  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private ChecklistAssessmentService service;

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new ChecklistAssessmentService(
        jdbc, tenantScope, mock(AuditService.class), mock(ChecklistFactAssembler.class),
        mock(ChecklistEngineClient.class), mock(JsonSupport.class), mock(MinioClient.class),
        new AppProperties());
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
  void getAssessment_filtersBySessionCustomer() {
    assertThatThrownBy(() -> service.get(10L)).isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbc).query(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("a.customer_id = ?");
    assertThat(sql.getValue()).contains("a.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)");
    assertThat(params.getValue()).containsExactly(10L, 1L, 7L, 1L, 7L);
  }
}
