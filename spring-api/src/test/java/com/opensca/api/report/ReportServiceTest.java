package com.opensca.api.report;

import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

class ReportServiceTest {
  @Test
  void listReportsShouldAcceptOptionalScanTaskId() {
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    AppProperties properties = new AppProperties();
    TenantScope tenantScope = new TenantScope();
    // 资源查询现在按租户过滤（fail-closed）：测试必须显式提供已绑定租户的登录用户
    TenantContext.set(new AuthService.SessionUser(1L, "tester", "Tester", "ADMIN", 0L, 7L));
    try {
      ReportService service = new ReportService(jdbcTemplate, null, properties, tenantScope);

      doReturn(java.util.List.of())
          .when(jdbcTemplate)
          .query(anyString(), any(RowMapper.class), any(Object.class));

      assertThat(service.listReports(null)).isEmpty();
    } finally {
      TenantContext.clear();
    }
  }
}
