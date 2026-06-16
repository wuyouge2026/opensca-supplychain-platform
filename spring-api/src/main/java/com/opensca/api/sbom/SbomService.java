package com.opensca.api.sbom;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import io.minio.GetObjectArgs;
import io.minio.MinioClient;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import java.io.InputStream;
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
public class SbomService {
  private final JdbcTemplate jdbcTemplate;
  private final MinioClient minioClient;
  private final AppProperties properties;

  public SbomService(JdbcTemplate jdbcTemplate, MinioClient minioClient, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  public List<SbomDto> listSboms(Long projectId, Long scanTaskId) {
    var sql = new StringBuilder("""
        SELECT id, scan_task_id, project_id, format, object_key, created_at
        FROM sbom_record
        WHERE 1=1
        """);
    if (projectId != null) {
      sql.append(" AND project_id = ?");
    }
    if (scanTaskId != null) {
      sql.append(" AND scan_task_id = ?");
    }
    sql.append(" ORDER BY created_at DESC");

    if (projectId != null && scanTaskId != null) {
      return jdbcTemplate.query(sql.toString(), mapper(), projectId, scanTaskId);
    }
    if (projectId != null) {
      return jdbcTemplate.query(sql.toString(), mapper(), projectId);
    }
    if (scanTaskId != null) {
      return jdbcTemplate.query(sql.toString(), mapper(), scanTaskId);
    }
    return jdbcTemplate.query(sql.toString(), mapper());
  }

  public SbomDto getSbom(long id) {
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, scan_task_id, project_id, format, object_key, created_at
          FROM sbom_record
          WHERE id = ?
          """,
          mapper(),
          id);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("SBOM 记录不存在: " + id);
    }
  }

  public SbomDownload openDownload(long id) {
    SbomDto sbom = getSbom(id);
    try {
      String bucket = properties.getMinio().getBucket();
      StatObjectResponse stat = minioClient.statObject(StatObjectArgs.builder()
          .bucket(bucket)
          .object(sbom.objectKey())
          .build());
      InputStream stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(bucket)
          .object(sbom.objectKey())
          .build());
      return new SbomDownload(
          sbom,
          new InputStreamResource(stream),
          stat.size(),
          "json".equals(sbom.format()) || "cyclonedx".equals(sbom.format())
              ? MediaType.APPLICATION_JSON
              : MediaType.APPLICATION_OCTET_STREAM);
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取 SBOM 文件失败: " + ex.getMessage(), ex);
    }
  }

  private RowMapper<SbomDto> mapper() {
    return (rs, rowNum) -> new SbomDto(
        rs.getLong("id"),
        nullableLong(rs, "scan_task_id"),
        nullableLong(rs, "project_id"),
        rs.getString("format"),
        rs.getString("object_key"),
        instant(rs, "created_at"));
  }

  private Long nullableLong(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }

  public record SbomDownload(
      SbomDto sbom,
      InputStreamResource resource,
      long contentLength,
      MediaType mediaType) {}
}
