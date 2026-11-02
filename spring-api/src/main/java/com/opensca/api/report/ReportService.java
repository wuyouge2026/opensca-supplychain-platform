package com.opensca.api.report;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.GetObjectArgs;
import io.minio.MinioClient;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import java.io.InputStream;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import org.springframework.core.io.InputStreamResource;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;

@Service
public class ReportService {
  private final JdbcTemplate jdbcTemplate;
  private final MinioClient minioClient;
  private final AppProperties properties;
  private final TenantScope tenantScope;

  public ReportService(JdbcTemplate jdbcTemplate, MinioClient minioClient, AppProperties properties, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.minioClient = minioClient;
    this.properties = properties;
    this.tenantScope = tenantScope;
  }

  public List<ReportDto> listReports(Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    String sql = """
        SELECT id, scan_task_id, business_task_id, name, format, object_key, created_at
        FROM report
        WHERE scan_task_id IN (
          SELECT st.id FROM scan_task st
          JOIN project p ON p.id = st.project_id
          WHERE p.tenant_id = ?
        )
           OR assessment_id IN (
          SELECT ca.id FROM checklist_assessment ca WHERE ca.tenant_id = ?
        )
           OR customer_id IN (
          SELECT c.id FROM customer c WHERE c.tenant_id = ?
        )
        """;
    if (scanTaskId == null) {
      return jdbcTemplate.query(sql + " ORDER BY id DESC", mapper(), tenantId, tenantId, tenantId);
    }
    return jdbcTemplate.query(
        "SELECT id, scan_task_id, business_task_id, name, format, object_key, created_at "
            + "FROM report WHERE scan_task_id = ? AND scan_task_id IN ("
            + "SELECT st.id FROM scan_task st JOIN project p ON p.id = st.project_id "
            + "WHERE p.tenant_id = ?) ORDER BY id DESC",
        mapper(), scanTaskId, tenantId);
  }

  public ReportDto getReport(long id) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, scan_task_id, business_task_id, name, format, object_key, created_at
          FROM report
          WHERE id = ? AND (
            scan_task_id IN (
              SELECT st.id FROM scan_task st
              JOIN project p ON p.id = st.project_id
              WHERE p.tenant_id = ?
            )
            OR assessment_id IN (
              SELECT ca.id FROM checklist_assessment ca WHERE ca.tenant_id = ?
            )
            OR customer_id IN (
              SELECT c.id FROM customer c WHERE c.tenant_id = ?
            )
          )
          """,
          mapper(),
          id,
          tenantId,
          tenantId,
          tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("报告不存在: " + id);
    }
  }

  public ReportDownload openDownload(long id) {
    ReportDto report = getReport(id);
    try {
      String bucket = properties.getMinio().getBucket();
      StatObjectResponse stat = minioClient.statObject(StatObjectArgs.builder()
          .bucket(bucket)
          .object(report.objectKey())
          .build());
      InputStream stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(bucket)
          .object(report.objectKey())
          .build());
      return new ReportDownload(
          report,
          new InputStreamResource(stream),
          stat.size(),
          mediaType(report));
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取报告文件失败: " + ex.getMessage(), ex);
    }
  }

  private MediaType mediaType(ReportDto report) {
    String format = report.format() == null ? "" : report.format().toLowerCase();
    String name = report.name() == null ? "" : report.name().toLowerCase();
    if ("html".equals(format) || name.endsWith(".html") || name.endsWith(".htm")) {
      return MediaType.TEXT_HTML;
    }
    if ("json".equals(format) || "cyclonedx".equals(format) || name.endsWith(".json")) {
      return MediaType.APPLICATION_JSON;
    }
    if ("pdf".equals(format) || name.endsWith(".pdf")) {
      return MediaType.APPLICATION_PDF;
    }
    return MediaType.APPLICATION_OCTET_STREAM;
  }

  private RowMapper<ReportDto> mapper() {
    return (rs, rowNum) -> new ReportDto(
        rs.getLong("id"),
        nullableLong(rs, "scan_task_id"),
        rs.getString("business_task_id"),
        rs.getString("name"),
        rs.getString("format"),
        rs.getString("object_key"),
        instant(rs, "created_at"));
  }

  private Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }

  public record ReportDownload(
      ReportDto report,
      InputStreamResource resource,
      long contentLength,
      MediaType mediaType) {}
}
