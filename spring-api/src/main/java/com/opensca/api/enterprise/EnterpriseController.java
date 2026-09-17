package com.opensca.api.enterprise;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.opensca.api.security.TenantScope;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/enterprise")
public class EnterpriseController {
  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;

  public EnterpriseController(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
  }

  @GetMapping("/dashboard")
  public Map<String, Object> dashboard() {
    Long tenantId = tenantScope.requireTenantId();
    // KPI — 全部按当前租户统计（project 为租户归属根，其余资源经 project 关联）
    int totalProjects = getCount("SELECT COUNT(*) FROM project WHERE tenant_id = ?", tenantId);
    int totalScans = getCount(
        "SELECT COUNT(*) FROM scan_task WHERE project_id IN (SELECT id FROM project WHERE tenant_id = ?)", tenantId);
    int totalAssets = getCount(
        "SELECT COUNT(*) FROM asset WHERE project_id IN (SELECT id FROM project WHERE tenant_id = ?)", tenantId);
    int totalFindings = getCount(
        "SELECT COUNT(*) FROM finding WHERE project_id IN (SELECT id FROM project WHERE tenant_id = ?)", tenantId);

    // Average score from scan_result（经 scan_task → project 归入租户）
    Double avgScore = jdbcTemplate.queryForObject(
        """
        SELECT COALESCE(AVG(rs.overall_score), 0)
        FROM scan_result rs
        JOIN scan_task st ON st.id = rs.scan_task_id
        WHERE rs.overall_score IS NOT NULL
          AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        """,
        Double.class,
        tenantId);

    // Severity distribution
    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        """
        SELECT COALESCE(f.severity, 'unknown') AS name, COUNT(*) AS value
        FROM finding f
        WHERE f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        GROUP BY f.severity
        ORDER BY value DESC
        """,
        tenantId);

    // Trend — last 7 days scan/finding counts
    List<Map<String, Object>> trend = jdbcTemplate.queryForList("""
        SELECT DATE(st.created_at) AS date,
               COUNT(*) AS scans,
               0 AS findings
        FROM scan_task st
        WHERE st.created_at >= DATE_SUB(CURRENT_DATE, INTERVAL 7 DAY)
          AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        GROUP BY DATE(st.created_at)
        ORDER BY date ASC
        """, tenantId);

    // Top risk projects
    List<Map<String, Object>> topRiskProjects = jdbcTemplate.queryForList("""
        SELECT p.id, p.name,
               COUNT(f.id) AS finding_count,
               SUM(CASE WHEN f.severity IN ('critical','CRITICAL') THEN 1 ELSE 0 END) AS critical_count
        FROM project p
        LEFT JOIN finding f ON f.project_id = p.id
        WHERE p.tenant_id = ?
        GROUP BY p.id, p.name
        ORDER BY critical_count DESC, finding_count DESC
        LIMIT 10
        """, tenantId);

    // Compliance rate — approximate: findings with status=FIXED or CONFIRMED as "compliant"
    int totalResolved = getCount(
        """
        SELECT COUNT(*) FROM finding
        WHERE status IN ('FIXED','CONFIRMED','FALSE_POSITIVE','WONT_FIX')
          AND project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        """,
        tenantId);
    double complianceRate = totalFindings > 0 ? Math.round((double) totalResolved / totalFindings * 100.0) : 100.0;

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("kpi", Map.of(
        "total_projects", totalProjects,
        "total_scans", totalScans,
        "total_assets", totalAssets,
        "total_findings", totalFindings,
        "overall_avg_score", avgScore != null ? Math.round(avgScore * 10.0) / 10.0 : 0,
        "compliance_rate", complianceRate));
    result.put("severity_distribution", severityRows);
    result.put("trend", trend);
    result.put("top_risk_projects", topRiskProjects);
    return result;
  }

  @GetMapping("/dashboard/export")
  public Map<String, Object> export() {
    Long tenantId = tenantScope.requireTenantId();
    StringBuilder csv = new StringBuilder("name,value\n");
    int totalProjects = getCount("SELECT COUNT(*) FROM project WHERE tenant_id = ?", tenantId);
    int totalScans = getCount(
        "SELECT COUNT(*) FROM scan_task WHERE project_id IN (SELECT id FROM project WHERE tenant_id = ?)", tenantId);
    int totalFindings = getCount(
        "SELECT COUNT(*) FROM finding WHERE project_id IN (SELECT id FROM project WHERE tenant_id = ?)", tenantId);
    csv.append("total_projects,").append(totalProjects).append("\n");
    csv.append("total_scans,").append(totalScans).append("\n");
    csv.append("total_findings,").append(totalFindings).append("\n");

    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        """
        SELECT f.severity, COUNT(*) AS cnt
        FROM finding f
        WHERE f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        GROUP BY f.severity
        ORDER BY cnt DESC
        """,
        tenantId);
    for (Map<String, Object> row : severityRows) {
      csv.append("severity_").append(row.get("severity")).append(",").append(row.get("cnt")).append("\n");
    }

    return Map.of("csv", csv.toString(), "filename", "opensca-enterprise-dashboard.csv");
  }

  private int getCount(String sql, Object... params) {
    Integer count = jdbcTemplate.queryForObject(sql, Integer.class, params);
    return count != null ? count : 0;
  }
}