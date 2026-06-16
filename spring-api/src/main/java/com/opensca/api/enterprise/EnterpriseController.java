package com.opensca.api.enterprise;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/enterprise")
public class EnterpriseController {
  private final JdbcTemplate jdbcTemplate;

  public EnterpriseController(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  @GetMapping("/dashboard")
  public Map<String, Object> dashboard() {
    // KPI — project count
    int totalProjects = getCount("SELECT COUNT(*) FROM project");
    int totalScans = getCount("SELECT COUNT(*) FROM scan_task");
    int totalAssets = getCount("SELECT COUNT(*) FROM asset");
    int totalFindings = getCount("SELECT COUNT(*) FROM finding");

    // Average score from scan_result
    Double avgScore = jdbcTemplate.queryForObject(
        "SELECT COALESCE(AVG(overall_score), 0) FROM scan_result WHERE overall_score IS NOT NULL",
        Double.class);

    // Severity distribution
    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        "SELECT COALESCE(severity, 'unknown') AS name, COUNT(*) AS value FROM finding GROUP BY severity ORDER BY value DESC");

    // Trend — last 7 days scan/finding counts
    List<Map<String, Object>> trend = jdbcTemplate.queryForList("""
        SELECT DATE(created_at) AS date,
               COUNT(*) AS scans,
               0 AS findings
        FROM scan_task
        WHERE created_at >= DATE_SUB(CURRENT_DATE, INTERVAL 7 DAY)
        GROUP BY DATE(created_at)
        ORDER BY date ASC
        """);

    // Top risk projects
    List<Map<String, Object>> topRiskProjects = jdbcTemplate.queryForList("""
        SELECT p.id, p.name,
               COUNT(f.id) AS finding_count,
               SUM(CASE WHEN f.severity IN ('critical','CRITICAL') THEN 1 ELSE 0 END) AS critical_count
        FROM project p
        LEFT JOIN finding f ON f.project_id = p.id
        GROUP BY p.id, p.name
        ORDER BY critical_count DESC, finding_count DESC
        LIMIT 10
        """);

    // Compliance rate — approximate: findings with status=FIXED or CONFIRMED as "compliant"
    int totalResolved = getCount("SELECT COUNT(*) FROM finding WHERE status IN ('FIXED','CONFIRMED','FALSE_POSITIVE','WONT_FIX')");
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
    StringBuilder csv = new StringBuilder("name,value\n");
    int totalProjects = getCount("SELECT COUNT(*) FROM project");
    int totalScans = getCount("SELECT COUNT(*) FROM scan_task");
    int totalFindings = getCount("SELECT COUNT(*) FROM finding");
    csv.append("total_projects,").append(totalProjects).append("\n");
    csv.append("total_scans,").append(totalScans).append("\n");
    csv.append("total_findings,").append(totalFindings).append("\n");

    List<Map<String, Object>> severityRows = jdbcTemplate.queryForList(
        "SELECT severity, COUNT(*) AS cnt FROM finding GROUP BY severity ORDER BY cnt DESC");
    for (Map<String, Object> row : severityRows) {
      csv.append("severity_").append(row.get("severity")).append(",").append(row.get("cnt")).append("\n");
    }

    return Map.of("csv", csv.toString(), "filename", "opensca-enterprise-dashboard.csv");
  }

  private int getCount(String sql) {
    Integer count = jdbcTemplate.queryForObject(sql, Integer.class);
    return count != null ? count : 0;
  }
}
