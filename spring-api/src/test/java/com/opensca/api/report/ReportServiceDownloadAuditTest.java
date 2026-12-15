package com.opensca.api.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.GetObjectArgs;
import io.minio.GetObjectResponse;
import io.minio.MinioClient;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/** 报告下载审计：REPORT_DOWNLOADED 带报告、项目与格式，不含令牌/密码。 */
class ReportServiceDownloadAuditTest {

  private JdbcTemplate jdbcTemplate;
  private MinioClient minioClient;
  private AuditService auditService;
  private ReportService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    minioClient = mock(MinioClient.class);
    auditService = mock(AuditService.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(7L);
    AppProperties properties = new AppProperties();
    properties.getMinio().setBucket("opensca-artifacts");
    service = new ReportService(jdbcTemplate, minioClient, properties, tenantScope, auditService);
  }

  private void stubReport(ReportDto report) throws Exception {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(report);
    StatObjectResponse stat = mock(StatObjectResponse.class);
    when(stat.size()).thenReturn(123L);
    when(minioClient.statObject(any(StatObjectArgs.class))).thenReturn(stat);
    when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(mock(GetObjectResponse.class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void openDownload_recordsReportDownloadedAudit() throws Exception {
    ReportDto report =
        new ReportDto(
            21L, 9L, "biz-1", "report.html", "html", "reports/r.html",
            Instant.now(), null, "甲方科技有限公司", 50L);
    stubReport(report);

    service.openDownload(21L);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        any(),
        eq(AuditService.ACTION_REPORT_DOWNLOADED),
        eq("report"),
        eq("21"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("reportId", 21L)
        .containsEntry("projectId", 50L)
        .containsEntry("format", "html")
        .doesNotContainKeys("password", "token");
    assertThat(detail.getValue().toString()).doesNotContain("Bearer");
  }

  @Test
  @SuppressWarnings("unchecked")
  void openDownload_withoutProject_stillRecordsNullProjectId() throws Exception {
    ReportDto report =
        new ReportDto(
            22L, null, "cust:5", "客户报告.html", "html", "reports/c.html",
            Instant.now(), 5L, "甲方科技有限公司", null);
    stubReport(report);

    service.openDownload(22L);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        any(),
        eq(AuditService.ACTION_REPORT_DOWNLOADED),
        eq("report"),
        eq("22"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("reportId", 22L)
        .containsEntry("format", "html")
        .containsKey("projectId")
        .containsEntry("projectId", null);
  }
}
