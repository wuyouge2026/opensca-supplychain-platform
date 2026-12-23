package com.opensca.api.report;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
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
  private final AuditService auditService;

  @Autowired
  public ReportService(
      JdbcTemplate jdbcTemplate,
      MinioClient minioClient,
      AppProperties properties,
      TenantScope tenantScope,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.minioClient = minioClient;
    this.properties = properties;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
  }

  /** 兼容不注入审计的旧调用方（历史单测等）；生产装配走带 {@link AuditService} 的构造器。 */
  public ReportService(
      JdbcTemplate jdbcTemplate,
      MinioClient minioClient,
      AppProperties properties,
      TenantScope tenantScope) {
    this(jdbcTemplate, minioClient, properties, tenantScope, null);
  }

  /**
   * 报告列表的基础 SELECT：
   * <p>三类报告的归属链各自 LEFT JOIN customer，得到统一的 customer_id / customer_name 列：
   * <ul>
   *   <li>{@code cust:} 客户整体报告 —— {@code report.customer_id} 直连（V21 已回填）；</li>
   *   <li>{@code composite:} / {@code chk:} 评估类报告 —— {@code assessment_id → checklist_assessment}，
   *       scope=CUSTOMER 取 {@code ca.customer_id}，scope=PROJECT 取作业所属项目 {@code ap.customer_id}；</li>
   *   <li>技术扫报告 —— {@code scan_task_id → scan_task → project.customer_id}。</li>
   * </ul>
   * 各 JOIN 均按主键 1:1 命中，不产生行放大；客户名列按上述优先级取第一可用值。
   */
  private static final String REPORT_SELECT = """
      SELECT r.id, r.scan_task_id, r.business_task_id, r.name, r.format, r.object_key,
             r.created_at, r.customer_id,
             COALESCE(rc.name, cc.name, ac.name, pc.name) AS customer_name,
             COALESCE(st.project_id, ca.project_id) AS project_id
      FROM report r
      LEFT JOIN customer rc ON rc.id = r.customer_id
      LEFT JOIN checklist_assessment ca ON ca.id = r.assessment_id
      LEFT JOIN customer cc ON cc.id = ca.customer_id
      LEFT JOIN project ap ON ap.id = ca.project_id
      LEFT JOIN customer ac ON ac.id = ap.customer_id
      LEFT JOIN scan_task st ON st.id = r.scan_task_id
      LEFT JOIN project p ON p.id = st.project_id
      LEFT JOIN customer pc ON pc.id = p.customer_id
      WHERE r.tenant_id = ?
      """;

  /**
   * P3（2026-12-19）：租户过滤从三条归属链子查询切到落库列 {@code r.tenant_id = ?}
   * （V41 已回填 + 新写入带值；NULL fail-closed，推不出租户的历史行对租户查询不可见）。
   */

  public List<ReportDto> listReports(Long scanTaskId, Long customerId) {
    return listReports(scanTaskId, customerId, null);
  }

  /**
   * 报告列表（支持按项目过滤）。
   *
   * <p>报告表没有 project_id 列（B2）：技术报告经 {@code scan_task.project_id} 归属项目，
   * 综合/整体报告经 {@code checklist_assessment.project_id} 归属项目。所以按项目过滤必须
   * 同时看这两条链，不能只滤 {@code st.project_id}。
   *
   * @param projectId 项目 id；null 表示不按项目过滤
   */
  public List<ReportDto> listReports(Long scanTaskId, Long customerId, Long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    customerId = effectiveCustomerId(customerId);
    StringBuilder sql = new StringBuilder(REPORT_SELECT);
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    if (customerId != null) {
      sql.append(" AND (r.customer_id = ? OR ca.customer_id = ? OR ap.customer_id = ? OR p.customer_id = ?)");
      params.add(customerId);
      params.add(customerId);
      params.add(customerId);
      params.add(customerId);
    }
    if (scanTaskId != null) {
      sql.append(" AND r.scan_task_id = ?");
      params.add(scanTaskId);
    }
    if (projectId != null) {
      // 两条归属链：技术报告看 scan_task.st（已 JOIN 为 st），综合报告看 checklist_assessment ca
      sql.append(" AND (st.project_id = ? OR ca.project_id = ?)");
      params.add(projectId);
      params.add(projectId);
    }
    sql.append(" ORDER BY r.id DESC");
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  public ReportDto getReport(long id) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      return getReportForCustomer(id, sessionCustomerId);
    }
    Long tenantId = tenantScope.requireTenantId();
    try {
      // getReport 与列表共用同一 SELECT（含客户归属列），保证 mapper 列一致
      return jdbcTemplate.queryForObject(
          REPORT_SELECT + " AND r.id = ?",
          mapper(),
          tenantId,
          id);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("报告不存在: " + id);
    }
  }

  /**
   * 报告详情（带客户归属约束，供客户门户使用）。
   *
   * <p>与 {@link #listReports(Long, Long, Long)} 的客户过滤条件逐条一致：
   * {@code report.customer_id}、综合报告经 {@code checklist_assessment}、
   * 技术报告经 {@code scan_task → project}，任一条链命中绑定客户即可；
   * 同时保留 {@link #REPORT_SELECT} 内的租户过滤。不属于该客户/当前租户一律 404，
   * 避免用报告 id 横向探测其它客户的报告。
   *
   * @param id         报告 id
   * @param customerId 已由会话绑定的客户 id
   * @throws NotFoundException 报告不存在或不归该客户所有
   */
  public ReportDto getReportForCustomer(long id, long customerId) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null && sessionCustomerId != customerId) {
      throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
    }
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject(
          REPORT_SELECT
              + " AND r.id = ?"
              + " AND (r.customer_id = ? OR ca.customer_id = ? OR ap.customer_id = ? OR p.customer_id = ?)",
          mapper(),
          tenantId,
          id,
          customerId,
          customerId,
          customerId,
          customerId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("报告不存在: " + id);
    }
  }

  public ReportDownload openDownload(long id) {
    return openDownload(getReport(id));
  }

  /** 会话选定客户时以会话为准；显式传入其他客户直接拒绝，防止 query 参数绕过。 */
  private Long effectiveCustomerId(Long requestedCustomerId) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId == null) {
      return requestedCustomerId;
    }
    if (requestedCustomerId != null && !sessionCustomerId.equals(requestedCustomerId)) {
      throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
    }
    return sessionCustomerId;
  }

  /** 客户门户下载：先按绑定客户校验归属，再读取文件对象。 */
  public ReportDownload openDownloadForCustomer(long id, long customerId) {
    return openDownload(getReportForCustomer(id, customerId));
  }

  private ReportDownload openDownload(ReportDto report) {
    StatObjectResponse stat;
    InputStream stream;
    try {
      String bucket = properties.getMinio().getBucket();
      stat = minioClient.statObject(StatObjectArgs.builder()
          .bucket(bucket)
          .object(report.objectKey())
          .build());
      stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(bucket)
          .object(report.objectKey())
          .build());
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取报告文件失败: " + ex.getMessage(), ex);
    }
    recordReportDownloaded(report);
    return new ReportDownload(
        report,
        new InputStreamResource(stream),
        stat.size(),
        mediaType(report));
  }

  /** 下载成功打开文件后记录审计；projectId 对客户级报告可能为空，仍保留该字段。 */
  private void recordReportDownloaded(ReportDto report) {
    if (auditService == null) {
      return;
    }
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("reportId", report.id());
    detail.put("projectId", report.projectId());
    detail.put("format", report.format());
    auditService.record(
        null,
        AuditService.ACTION_REPORT_DOWNLOADED,
        "report",
        String.valueOf(report.id()),
        detail);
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
        instant(rs, "created_at"),
        rs.getObject("customer_id") == null ? null : rs.getLong("customer_id"),
        rs.getString("customer_name"),
        nullableLong(rs, "project_id"));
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
