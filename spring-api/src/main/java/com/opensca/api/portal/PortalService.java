package com.opensca.api.portal;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.report.ReportService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 客户门户只读查询服务。
 *
 * <p>安全边界（fail-closed）：
 * <ul>
 *   <li><b>客户只从会话用户推导</b>：每个入口先读当前会话用户在 {@code sys_user.customer_id} 上的
 *       绑定，并校验该客户仍属于当前租户；请求参数里没有任何 customerId 可用。绑定缺失/客户不属于
 *       租户一律 403（「当前账号未绑定客户，请联系管理员」），不会退化成"看全部客户"。</li>
 *   <li><b>两层过滤</b>：所有 SQL 同时带 {@code tenant_id} 与 {@code customer_id}
 *       （租户隔离 + 客户隔离），子资源（项目/报告）不属于绑定客户时按仓库惯例返回 404，
 *       不泄露其是否存在。</li>
 *   <li><b>只读</b>：本服务没有任何写操作；报告的归属链与列表/下载复用
 *       {@link ReportService}，下载前先做客户归属校验。</li>
 * </ul>
 *
 * <p>「未关闭风险」口径：{@code finding.status} 不在
 * {@code fixed / false_positive / wont_fix / closed / accepted / resolved}（大小写不敏感）之内。
 * 该口径与仓库既有统计口径（如检查表 t36 的 false_positive/closed）保持一致，并额外把已修复、
 * 不修复、已接受、已解决视为处置完成，避免把已闭环风险算进门户的待处理数字。
 *
 * <p>严重程度兼容历史数据里的英文小写与中文标签（critical/极危、high/高危、medium/中危、low/低危）。
 */
@Service
public class PortalService {

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final ReportService reportService;

  public PortalService(JdbcTemplate jdbcTemplate, TenantScope tenantScope, ReportService reportService) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.reportService = reportService;
  }

  /** 总览：客户名称 + 项目数 + 未关闭风险（按严重度）+ 报告数。 */
  public PortalOverview overview() {
    Binding binding = requireBinding();
    Long projectCount = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE tenant_id = ? AND customer_id = ?",
        Long.class,
        binding.tenantId(),
        binding.customerId());
    Map<String, Object> counts = jdbcTemplate.queryForMap("""
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN LOWER(f.severity) IN ('critical','极危') THEN 1 ELSE 0 END), 0) AS critical,
               COALESCE(SUM(CASE WHEN LOWER(f.severity) IN ('high','高危') THEN 1 ELSE 0 END), 0) AS high,
               COALESCE(SUM(CASE WHEN LOWER(f.severity) IN ('medium','中危') THEN 1 ELSE 0 END), 0) AS medium,
               COALESCE(SUM(CASE WHEN LOWER(f.severity) IN ('low','低危') THEN 1 ELSE 0 END), 0) AS low
        FROM finding f
        JOIN project p ON p.id = f.project_id
        WHERE p.tenant_id = ? AND p.customer_id = ?
          AND LOWER(f.status) NOT IN
              ('fixed','false_positive','wont_fix','closed','accepted','resolved')
        """, binding.tenantId(), binding.customerId());
    long reportCount = reportService.listReports(null, binding.customerId(), null).size();
    OpenFindingSummary openFindings = new OpenFindingSummary(
        longOf(counts.get("total")),
        longOf(counts.get("critical")),
        longOf(counts.get("high")),
        longOf(counts.get("medium")),
        longOf(counts.get("low")));
    return new PortalOverview(
        binding.customerId(),
        binding.customerName(),
        projectCount == null ? 0L : projectCount,
        openFindings,
        reportCount);
  }

  /** 绑定客户的项目列表（含未关闭风险数与最近扫描时间）。 */
  public List<PortalProject> projects() {
    Binding binding = requireBinding();
    return jdbcTemplate.query("""
        SELECT p.id, p.name, p.code, p.status,
               (SELECT COUNT(*) FROM finding f
                 WHERE f.project_id = p.id
                   AND LOWER(f.status) NOT IN
                       ('fixed','false_positive','wont_fix','closed','accepted','resolved')) AS open_findings,
               (SELECT MAX(st.created_at) FROM scan_task st
                 WHERE st.project_id = p.id AND st.tenant_id = p.tenant_id) AS last_scan_at
        FROM project p
        WHERE p.tenant_id = ? AND p.customer_id = ?
        ORDER BY p.id DESC
        """, (rs, rowNum) -> {
      Timestamp lastScan = rs.getTimestamp("last_scan_at");
      return new PortalProject(
          rs.getLong("id"),
          rs.getString("name"),
          rs.getString("code"),
          rs.getString("status"),
          rs.getLong("open_findings"),
          lastScan == null ? null : lastScan.toInstant());
    }, binding.tenantId(), binding.customerId());
  }

  /**
   * 项目下只读风险列表。
   *
   * @param projectId 项目 id（必须属于绑定客户与当前租户，否则 404）
   * @param severity  可选严重度过滤（大小写不敏感，精确匹配）
   */
  public List<PortalFinding> projectFindings(long projectId, String severity) {
    Binding binding = requireBinding();
    requireOwnedProject(projectId, binding);
    StringBuilder sql = new StringBuilder("""
        SELECT f.id, f.title, f.severity, f.status, f.component_name, f.component_version
        FROM finding f
        WHERE f.project_id = ?
          AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)
        """);
    List<Object> params = new ArrayList<>();
    params.add(projectId);
    params.add(binding.tenantId());
    params.add(binding.customerId());
    if (severity != null && !severity.isBlank()) {
      sql.append(" AND LOWER(f.severity) = LOWER(?)");
      params.add(severity.trim());
    }
    sql.append(" ORDER BY f.id DESC");
    return jdbcTemplate.query(sql.toString(), (rs, rowNum) -> new PortalFinding(
        rs.getLong("id"),
        rs.getString("title"),
        rs.getString("severity"),
        rs.getString("status"),
        rs.getString("component_name"),
        rs.getString("component_version")), params.toArray());
  }

  /** 绑定客户的报告列表（技术报告 / 综合报告 / 客户整体报告，归属链与 ReportService 一致）。 */
  public List<PortalReport> reports() {
    Binding binding = requireBinding();
    return reportService.listReports(null, binding.customerId(), null).stream()
        .map(report -> new PortalReport(
            report.id(), report.name(), report.format(), report.createdAt()))
        .toList();
  }

  /**
   * 下载绑定客户的报告文件。
   *
   * <p>先经 {@link ReportService#openDownloadForCustomer(long, long)} 做客户归属校验（跨客户/不存在 → 404），
   * 再读取 MinIO 对象；不会因为知道报告 id 就下载到同租户其它客户的报告。
   */
  public ReportService.ReportDownload reportDownload(long reportId) {
    Binding binding = requireBinding();
    return reportService.openDownloadForCustomer(reportId, binding.customerId());
  }

  private void requireOwnedProject(long projectId, Binding binding) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
        Integer.class,
        projectId,
        binding.tenantId(),
        binding.customerId());
    if (count == null || count == 0) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
  }

  /**
   * 解析当前会话用户绑定的客户。
   *
   * <p>用户 id 来自会话（{@link TenantContext}），不读任何请求参数；同时校验用户行属于当前租户、
   * 绑定客户仍属于当前租户且未被删除。任一条件不满足都是 403，避免把「绑定失效」当成「全部客户」。
   */
  private Binding requireBinding() {
    Long tenantId = tenantScope.requireTenantId();
    AuthService.SessionUser user = TenantContext.get();
    if (user == null) {
      throw new ForbiddenException("未识别到登录用户，拒绝访问业务数据");
    }
    Long customerId;
    try {
      customerId = jdbcTemplate.queryForObject(
          "SELECT customer_id FROM sys_user WHERE id = ? AND tenant_id = ?",
          Long.class,
          user.id(),
          tenantId);
    } catch (EmptyResultDataAccessException ex) {
      customerId = null;
    }
    if (customerId == null) {
      throw new ForbiddenException("当前账号未绑定客户，请联系管理员");
    }
    String customerName;
    try {
      customerName = jdbcTemplate.queryForObject(
          "SELECT name FROM customer WHERE id = ? AND tenant_id = ?",
          String.class,
          customerId,
          tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new ForbiddenException("当前账号未绑定客户，请联系管理员");
    }
    if (customerName == null) {
      customerName = "";
    }
    return new Binding(tenantId, customerId, customerName);
  }

  private static long longOf(Object value) {
    return value instanceof Number number ? number.longValue() : 0L;
  }

  /** 当前会话用户的有效绑定（租户 + 客户 + 客户名）。 */
  private record Binding(long tenantId, long customerId, String customerName) {}

  /** 门户总览。 */
  public record PortalOverview(
      long customerId,
      String customerName,
      long projectCount,
      OpenFindingSummary openFindings,
      long reportCount) {}

  /** 未关闭风险按严重度汇总。 */
  public record OpenFindingSummary(
      long total, long critical, long high, long medium, long low) {}

  /** 门户项目行。 */
  public record PortalProject(
      long id,
      String name,
      String code,
      String status,
      long openFindings,
      Instant lastScanAt) {}

  /** 门户风险行（只读字段）。 */
  public record PortalFinding(
      long id,
      String title,
      String severity,
      String status,
      String componentName,
      String componentVersion) {}

  /** 门户报告行（只读字段，不暴露 objectKey）。 */
  public record PortalReport(long id, String name, String format, Instant createdAt) {}
}
