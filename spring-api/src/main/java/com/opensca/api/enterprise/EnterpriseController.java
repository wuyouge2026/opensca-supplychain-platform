package com.opensca.api.enterprise;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.finding.FindingService;
import com.opensca.api.security.TenantScope;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/enterprise")
public class EnterpriseController {
  /**
   * 已关闭发现的唯一口径：直接由 {@link FindingService#RESOLVED_STATUSES} 派生并转小写，
   * LOWER(status) 兼容库里历史行的大小写混用。
   *
   * <p>注意：CONFIRMED 是“已确认漏洞”，仍是开放风险，绝不能算进合规/已关闭。
   */
  private static final String RESOLVED_STATUS_SQL =
      FindingService.RESOLVED_STATUSES.stream()
          .sorted()
          .map(status -> "'" + status.toLowerCase(Locale.ROOT) + "'")
          .collect(Collectors.joining(",", "LOWER(status) IN (", ")"));

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final CustomerScope customerScope;

  public EnterpriseController(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      CustomerScope customerScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
  }

  @GetMapping("/dashboard")
  public Map<String, Object> dashboard(@RequestParam(required = false) Long customerId) {
    customerId = customerScope.requireOwnedCustomer(customerId);
    var filter = customerScope.projectFilter(customerId, "project_id");
    Object[] fp = filter.params().toArray();
    // project 集合子查询（scan_task/asset/finding 经 project_id 关联）
    String inProject = filter.sql();
    // project 自身统计时把关联列换成 id
    String selfWhere = filter.sql().replace("project_id", "id");
    // KPI — 租户过滤为基底，客户过滤叠加在 project 维度（project 为归属根，其余资源经 project 关联）
    int totalProjects = getCount("SELECT COUNT(*) FROM project WHERE " + selfWhere, fp);
    int totalScans = getCount(
        "SELECT COUNT(*) FROM scan_task WHERE " + inProject, fp);
    int totalAssets = getCount(
        "SELECT COUNT(*) FROM asset WHERE " + inProject, fp);
    int totalFindings = getCount(
        "SELECT COUNT(*) FROM finding WHERE " + inProject, fp);

    // Average score from scan_result（经 scan_task → project 归入租户/客户）
    Double avgScore = jdbcTemplate.queryForObject(
        ("""
        SELECT COALESCE(AVG(rs.overall_score), 0)
        FROM scan_result rs
        JOIN scan_task st ON st.id = rs.scan_task_id
        WHERE rs.overall_score IS NOT NULL
          AND st.%s
        """).formatted(inProject),
        Double.class,
        fp);

    // Severity distribution
    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        ("""
        SELECT COALESCE(f.severity, 'unknown') AS name, COUNT(*) AS value
        FROM finding f
        WHERE f.%s
        GROUP BY f.severity
        ORDER BY value DESC
        """).formatted(inProject),
        fp);

    // Trend — last 7 days: 每日新增任务数 + 每日新增 finding 数（两条独立序列，
    // UNION 成同轴日期对齐；2026-12-09 修复：findings 此前硬编码 0，图例有
    // 「发现数」但恒为 0，误导用户以为无发现增长）
    List<Map<String, Object>> trend = jdbcTemplate.queryForList(("""
        SELECT date, SUM(scans) AS scans, SUM(findings) AS findings
        FROM (
          SELECT DATE(st.created_at) AS date, COUNT(*) AS scans, 0 AS findings
          FROM scan_task st
          WHERE st.created_at >= DATE_SUB(CURRENT_DATE, INTERVAL 7 DAY)
            AND st.%s
          GROUP BY DATE(st.created_at)
          UNION ALL
          SELECT DATE(f.created_at) AS date, 0 AS scans, COUNT(*) AS findings
          FROM finding f
          WHERE f.created_at >= DATE_SUB(CURRENT_DATE, INTERVAL 7 DAY)
            AND f.%s
          GROUP BY DATE(f.created_at)
        ) combined
        GROUP BY date
        ORDER BY date ASC
        """).formatted(inProject, inProject),
        trendParams(fp));


    List<Map<String, Object>> topRiskProjects = jdbcTemplate.queryForList(("""
        SELECT p.id, p.name,
               COUNT(f.id) AS finding_count,
               SUM(CASE WHEN f.severity IN ('critical','CRITICAL') THEN 1 ELSE 0 END) AS critical_count
        FROM project p
        LEFT JOIN finding f ON f.project_id = p.id
        WHERE p.%s
        GROUP BY p.id, p.name
        ORDER BY critical_count DESC, finding_count DESC
        LIMIT 10
        """).formatted(selfWhere), fp);

    // Compliance rate = 已关闭发现 / 全部发现；已关闭口径与 FindingService.RESOLVED_STATUSES
    // 一致（FIXED / FALSE_POSITIVE / WONT_FIX，大小写不敏感）。CONFIRMED 是开放风险，不计入。
    int totalResolved = getCount(
        ("""
        SELECT COUNT(*) FROM finding
        WHERE %s
          AND %s
        """).formatted(RESOLVED_STATUS_SQL, inProject),
        fp);
    int totalFixed = getCount(
        ("""
        SELECT COUNT(*) FROM finding
        WHERE LOWER(status) = 'fixed'
          AND %s
        """).formatted(inProject),
        fp);
    double complianceRate = totalFindings > 0 ? Math.round((double) totalResolved / totalFindings * 100.0) : 100.0;
    double fixRate = totalFindings > 0 ? Math.round((double) totalFixed / totalFindings * 100.0) : 100.0;

    // 例外审批汇总（P3，2026-12-19）：不依赖列表端的惰性到期写回，按日期口径自行判定——
    // ACTIVE 且 valid_until >= CURRENT_DATE = active；其中 30 天内到期 = expiringSoon30d；
    // EXPIRED 或 ACTIVE 但已过期的按 EXPIRED 规则统计；REVOKED 不计。
    // 范围与其它 KPI 一致：租户基底 + 可选客户（project 归属过滤）。
    List<Map<String, Object>> exceptionRows = jdbcTemplate.queryForList(
        ("""
        SELECT COALESCE(SUM(CASE WHEN status = 'ACTIVE' AND valid_until >= CURRENT_DATE
                                 THEN 1 ELSE 0 END), 0) AS active,
               COALESCE(SUM(CASE WHEN status = 'ACTIVE' AND valid_until >= CURRENT_DATE
                                  AND valid_until <= DATE_ADD(CURRENT_DATE, INTERVAL 30 DAY)
                                 THEN 1 ELSE 0 END), 0) AS expiring_soon_30d,
               COALESCE(SUM(CASE WHEN status = 'EXPIRED'
                                  OR (status = 'ACTIVE' AND valid_until < CURRENT_DATE)
                                 THEN 1 ELSE 0 END), 0) AS expired
        FROM project_exception_approval
        WHERE %s
        """).formatted(inProject),
        fp);
    Map<String, Object> exceptions = new LinkedHashMap<>();
    if (!exceptionRows.isEmpty() && exceptionRows.get(0) != null) {
      Map<String, Object> exceptionRow = exceptionRows.get(0);
      exceptions.put("active", toInt(exceptionRow.get("active")));
      exceptions.put("expiringSoon30d", toInt(exceptionRow.get("expiring_soon_30d")));
      exceptions.put("expired", toInt(exceptionRow.get("expired")));
    } else {
      exceptions.put("active", 0);
      exceptions.put("expiringSoon30d", 0);
      exceptions.put("expired", 0);
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("kpi", Map.of(
        "total_projects", totalProjects,
        "total_scans", totalScans,
        "total_assets", totalAssets,
        "total_findings", totalFindings,
        "overall_avg_score", avgScore != null ? Math.round(avgScore * 10.0) / 10.0 : 0,
        "compliance_rate", complianceRate,
        "fix_rate", fixRate));
    result.put("severity_distribution", severityRows);
    result.put("trend", trend);
    result.put("top_risk_projects", topRiskProjects);
    result.put("exceptions", exceptions);
    return result;
  }

  /** 两个百分比占位符分支各带同一份过滤参数：把 fp 复制成两份拼接。 */
  private Object[] trendParams(Object[] fp) {
    Object[] doubled = new Object[fp.length * 2];
    System.arraycopy(fp, 0, doubled, 0, fp.length);
    System.arraycopy(fp, 0, doubled, fp.length, fp.length);
    return doubled;
  }


  @GetMapping("/dashboard/export")
  public Map<String, Object> export(@RequestParam(required = false) Long customerId) {
    customerId = customerScope.requireOwnedCustomer(customerId);
    var filter = customerScope.projectFilter(customerId, "project_id");
    Object[] fp = filter.params().toArray();
    String inProject = filter.sql();
    String selfWhere = filter.sql().replace("project_id", "id");
    StringBuilder csv = new StringBuilder("name,value\n");
    int totalProjects = getCount("SELECT COUNT(*) FROM project WHERE " + selfWhere, fp);
    int totalScans = getCount(
        "SELECT COUNT(*) FROM scan_task WHERE " + inProject, fp);
    int totalFindings = getCount(
        "SELECT COUNT(*) FROM finding WHERE " + inProject, fp);
    csv.append("total_projects,").append(totalProjects).append("\n");
    csv.append("total_scans,").append(totalScans).append("\n");
    csv.append("total_findings,").append(totalFindings).append("\n");

    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        ("""
        SELECT f.severity, COUNT(*) AS cnt
        FROM finding f
        WHERE f.%s
        GROUP BY f.severity
        ORDER BY cnt DESC
        """).formatted(inProject),
        fp);
    for (Map<String, Object> row : severityRows) {
      csv.append("severity_").append(row.get("severity")).append(",").append(row.get("cnt")).append("\n");
    }

    return Map.of("csv", csv.toString(), "filename", "opensca-enterprise-dashboard.csv");
  }

  private int getCount(String sql, Object... params) {
    Integer count = jdbcTemplate.queryForObject(sql, Integer.class, params);
    return count != null ? count : 0;
  }

  private static int toInt(Object value) {
    return value instanceof Number number ? number.intValue() : 0;
  }
}
