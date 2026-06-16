package com.opensca.api.report;

import com.opensca.api.config.AppProperties;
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
    ReportService service = new ReportService(jdbcTemplate, null, properties);

    doReturn(java.util.List.of()).when(jdbcTemplate).query(anyString(), any(RowMapper.class));

    assertThat(service.listReports(null)).isEmpty();
  }
}
