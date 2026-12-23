package com.opensca.api.evidence;

import com.opensca.api.config.JsonSupport;
import com.opensca.api.report.ReportService;
import com.opensca.api.sbom.SbomService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 证据中心（按项目打包导出）。
 *
 * <p>为什么"证据包"= 报告 + SBOM：这两类是平台自己产出、且已落在对象存储里的可复现证据；
 * 扫描原始结果在扫描服务侧、另有其生命周期，这里不重复搬运，避免出现两份真相。
 *
 * <p>归属：所有查询都按当前用户的租户过滤（{@link TenantScope}），导出前再次校验项目归属，
 * 防止用别人的项目 id 拉走证据。
 */
@Service
public class EvidenceService {

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final ReportService reportService;
  private final SbomService sbomService;
  private final JsonSupport json;

  public EvidenceService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      ReportService reportService,
      SbomService sbomService,
      JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.reportService = reportService;
    this.sbomService = sbomService;
    this.json = json;
  }

  /**
   * 证据清单：按项目汇总当前租户下已产出的证据。
   *
   * @return 仅包含"至少有一件证据"的项目，避免证据中心被空项目淹没
   */
  public List<Map<String, Object>> summary() {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();

    Map<Long, Map<String, Object>> byProject = new LinkedHashMap<>();
    jdbcTemplate.query(
        "SELECT id, name FROM project WHERE tenant_id = ?"
            + (sessionCustomerId == null ? "" : " AND customer_id = ?")
            + " ORDER BY id ASC",
        (rs) -> {
          Map<String, Object> item = new LinkedHashMap<>();
          item.put("projectId", rs.getLong("id"));
          item.put("projectName", rs.getString("name"));
          item.put("reports", new ArrayList<Map<String, Object>>());
          item.put("sboms", new ArrayList<Map<String, Object>>());
          byProject.put(rs.getLong("id"), item);
        }, sessionCustomerId == null ? new Object[] {tenantId} : new Object[] {tenantId, sessionCustomerId});

    jdbcTemplate.query("""
        SELECT r.id, r.name, r.format, r.created_at,
               COALESCE(st.project_id, ca.project_id) AS project_id
        FROM report r
        LEFT JOIN scan_task st ON st.id = r.scan_task_id
        LEFT JOIN checklist_assessment ca ON ca.id = r.assessment_id
        JOIN project p ON p.id = COALESCE(st.project_id, ca.project_id)
        WHERE p.tenant_id = ?
        """ + (sessionCustomerId == null ? "" : " AND p.customer_id = ?")
        + "\n        ORDER BY r.id DESC\n        ", (rs) -> {
      Map<String, Object> project = byProject.get(rs.getLong("project_id"));
      if (project == null) {
        return;
      }
      @SuppressWarnings("unchecked")
      List<Map<String, Object>> reports = (List<Map<String, Object>>) project.get("reports");
      Map<String, Object> report = new LinkedHashMap<>();
      report.put("id", rs.getLong("id"));
      report.put("name", rs.getString("name"));
      report.put("format", rs.getString("format"));
      report.put("createdAt", instant(rs.getTimestamp("created_at")));
      reports.add(report);
    }, sessionCustomerId == null ? new Object[] {tenantId} : new Object[] {tenantId, sessionCustomerId});

    jdbcTemplate.query("""
        SELECT s.id, s.format, s.object_key, s.created_at, s.project_id AS project_id
        FROM sbom_record s
        JOIN project p ON p.id = s.project_id
        WHERE p.tenant_id = ?
        """ + (sessionCustomerId == null ? "" : " AND p.customer_id = ?")
        + "\n        ORDER BY s.id DESC\n        ", (rs) -> {
      Map<String, Object> project = byProject.get(rs.getLong("project_id"));
      if (project == null) {
        return;
      }
      @SuppressWarnings("unchecked")
      List<Map<String, Object>> sboms = (List<Map<String, Object>>) project.get("sboms");
      Map<String, Object> sbom = new LinkedHashMap<>();
      sbom.put("id", rs.getLong("id"));
      sbom.put("format", rs.getString("format"));
      sbom.put("objectKey", rs.getString("object_key"));
      sbom.put("createdAt", instant(rs.getTimestamp("created_at")));
      sboms.add(sbom);
    }, sessionCustomerId == null ? new Object[] {tenantId} : new Object[] {tenantId, sessionCustomerId});

    List<Map<String, Object>> result = new ArrayList<>();
    for (Map<String, Object> project : byProject.values()) {
      @SuppressWarnings("unchecked")
      List<Map<String, Object>> reports = (List<Map<String, Object>>) project.get("reports");
      @SuppressWarnings("unchecked")
      List<Map<String, Object>> sboms = (List<Map<String, Object>>) project.get("sboms");
      if (reports.isEmpty() && sboms.isEmpty()) {
        continue;
      }
      project.put("reportCount", reports.size());
      project.put("sbomCount", sboms.size());
      project.put("latestAt", latestAt(reports, sboms));
      result.add(project);
    }
    // 最新证据在前，方便先看刚跑完的项目
    result.sort((a, b) -> String.valueOf(b.get("latestAt")).compareTo(String.valueOf(a.get("latestAt"))));
    return result;
  }

  /**
   * 把某个项目的证据打成 ZIP 直接写进响应流。
   *
   * <p>为什么用流式而不是先落临时文件：报告可能很大，落盘再读会占用一倍磁盘且要处理清理；
   * 直接流式写响应最省资源。代价是流中途出错无法改成 JSON 错误响应，因此这里只记录日志。
   *
   * @param projectId 项目 ID（必须属于该租户）
   * @param tenantId  当前租户（由请求线程取好传入，见 EvidenceController 的说明）
   * @param out       响应输出流
   * @param actor     触发导出的用户名（写进清单便于溯源）
   */
  public void writeZip(long projectId, Long tenantId, OutputStream out, String actor) {
    Map<String, Object> project = requireProject(projectId, tenantId);
    List<Map<String, Object>> reports = reportsOf(projectId, tenantId);
    List<Map<String, Object>> sboms = sbomsOf(projectId, tenantId);

    try (ZipOutputStream zip = new ZipOutputStream(new NonClosingOutputStream(out), StandardCharsets.UTF_8)) {
      Map<String, Object> manifest = new LinkedHashMap<>();
      manifest.put("projectId", projectId);
      manifest.put("projectName", project.get("name"));
      manifest.put("tenantId", tenantId);
      manifest.put("exportedAt", Instant.now().toString());
      manifest.put("exportedBy", actor);
      manifest.put("reports", reports);
      manifest.put("sboms", sboms);
      addEntry(zip, "manifest.json", json.write(manifest).getBytes(StandardCharsets.UTF_8));

      Set<String> usedNames = new LinkedHashSet<>();
      for (Map<String, Object> report : reports) {
        try (InputStream stream = reportService.openDownload(((Number) report.get("id")).longValue())
            .resource().getInputStream()) {
          addEntry(zip, uniqueEntryName(usedNames, "reports/", fileName(report, "report")), stream);
        }
      }
      for (Map<String, Object> sbom : sboms) {
        long sbomId = ((Number) sbom.get("id")).longValue();
        try (InputStream stream = sbomService.openDownload(sbomId).resource().getInputStream()) {
          addEntry(zip, uniqueEntryName(usedNames, "sboms/", "sbom-" + sbomId + ".json"), stream);
        }
      }
    } catch (IOException ex) {
      throw new UncheckedIOException("打包证据失败: " + ex.getMessage(), ex);
    }
  }

  /** 导出文件名与前端一致：opensca-evidence-<projectId>-<yyyyMMdd>.zip。 */
  public String fileNameFor(long projectId) {
    String date = java.time.LocalDate.now().toString().replace("-", "");
    return "opensca-evidence-" + projectId + "-" + date + ".zip";
  }

  private Map<String, Object> requireProject(long projectId, Long tenantId) {
    Long sessionCustomerId = TenantContext.customerId();
    List<Map<String, Object>> found = jdbcTemplate.query(
        "SELECT id, name FROM project WHERE id = ? AND tenant_id = ?"
            + (sessionCustomerId == null ? "" : " AND customer_id = ?"),
        (rs, rowNum) -> {
          Map<String, Object> item = new LinkedHashMap<>();
          item.put("id", rs.getLong("id"));
          item.put("name", rs.getString("name"));
          return item;
        }, sessionCustomerId == null
            ? new Object[] {projectId, tenantId}
            : new Object[] {projectId, tenantId, sessionCustomerId});
    if (found.isEmpty()) {
      // 越权与不存在都返回同一句话，避免通过错误信息探测他人项目 id
      throw new com.opensca.api.common.NotFoundException("项目不存在或不属于当前租户: " + projectId);
    }
    return found.get(0);
  }

  private List<Map<String, Object>> reportsOf(long projectId, Long tenantId) {
    return jdbcTemplate.query("""
        SELECT r.id, r.name, r.format
        FROM report r
        LEFT JOIN scan_task st ON st.id = r.scan_task_id
        LEFT JOIN checklist_assessment ca ON ca.id = r.assessment_id
        JOIN project p ON p.id = COALESCE(st.project_id, ca.project_id)
        WHERE p.tenant_id = ? AND COALESCE(st.project_id, ca.project_id) = ?
        ORDER BY r.id ASC
        """, (rs, rowNum) -> {
      Map<String, Object> report = new LinkedHashMap<>();
      report.put("id", rs.getLong("id"));
      report.put("name", rs.getString("name"));
      report.put("format", rs.getString("format"));
      return report;
    }, tenantId, projectId);
  }

  private List<Map<String, Object>> sbomsOf(long projectId, Long tenantId) {
    return jdbcTemplate.query("""
        SELECT s.id, s.format
        FROM sbom_record s
        JOIN project p ON p.id = s.project_id
        WHERE p.tenant_id = ? AND s.project_id = ?
        ORDER BY s.id ASC
        """, (rs, rowNum) -> {
      Map<String, Object> sbom = new LinkedHashMap<>();
      sbom.put("id", rs.getLong("id"));
      sbom.put("format", rs.getString("format"));
      return sbom;
    }, tenantId, projectId);
  }

  private String latestAt(List<Map<String, Object>> reports, List<Map<String, Object>> sboms) {
    String latest = "";
    for (Map<String, Object> item : reports) {
      latest = max(latest, item.get("createdAt"));
    }
    for (Map<String, Object> item : sboms) {
      latest = max(latest, item.get("createdAt"));
    }
    return latest;
  }

  private String max(String current, Object candidate) {
    String value = candidate == null ? "" : String.valueOf(candidate);
    return value.compareTo(current) > 0 ? value : current;
  }

  private String fileName(Map<String, Object> report, String fallback) {
    String name = report.get("name") == null ? "" : String.valueOf(report.get("name"));
    return name.isBlank() ? fallback + "-" + report.get("id") : name;
  }

  /** 同名文件加序号，避免 ZIP 里互相覆盖。 */
  private String uniqueEntryName(Set<String> used, String prefix, String name) {
    String candidate = prefix + name;
    int index = 2;
    while (!used.add(candidate)) {
      candidate = prefix + index++ + "-" + name;
    }
    return candidate;
  }

  private void addEntry(ZipOutputStream zip, String entryName, byte[] content) throws IOException {
    zip.putNextEntry(new ZipEntry(entryName));
    zip.write(content);
    zip.closeEntry();
  }

  /** 流式写入 ZIP 条目，避免 readAllBytes 把大报告/SBOM 整体读入堆。 */
  private void addEntry(ZipOutputStream zip, String entryName, InputStream content) throws IOException {
    zip.putNextEntry(new ZipEntry(entryName));
    content.transferTo(zip);
    zip.closeEntry();
  }

  private String instant(java.sql.Timestamp value) {
    return value == null ? null : Instant.ofEpochMilli(value.getTime()).toString();
  }

  /** 只屏蔽 close()，其余转发：让 ZIP 正常收尾但不关掉 servlet 响应流。 */
  private static final class NonClosingOutputStream extends OutputStream {
    private final OutputStream delegate;

    private NonClosingOutputStream(OutputStream delegate) {
      this.delegate = delegate;
    }

    @Override
    public void write(int b) throws IOException {
      delegate.write(b);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      delegate.write(b, off, len);
    }

    @Override
    public void flush() throws IOException {
      delegate.flush();
    }

    @Override
    public void close() throws IOException {
      delegate.flush();
    }
  }
}