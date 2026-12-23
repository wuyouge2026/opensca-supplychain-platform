package com.opensca.api.report;

import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistEngineClient;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.GetObjectArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * 标准报告生成作业：按项目最近一次已完成扫描的 {@code report.json} 渲染 html/json/pdf。
 *
 * <p>职责边界：渲染口径全部在扫描服务（{@code core/report/*Renderer}，CON-1），本类只做
 * 「租户/项目校验 → 选最近一次已完成扫描 → 取 report.json → 调扫描服务 → 落对象存储 → 登记
 * report 行 → 审计」。不重写任何报告模板或渲染逻辑。
 *
 * <p>失败语义：
 * <ul>
 *   <li>项目不属于当前租户 → {@link NotFoundException}（404，不暴露是否存在）；</li>
 *   <li>无已完成扫描 / 缺 {@code report.json} / report.json 读不到或解析失败 →
 *       {@link IllegalArgumentException}（400，可读文案）；</li>
 *   <li>部分格式失败（如 PDF 缺 Playwright）：成功的照常落库登记，失败项进返回的
 *       {@code failures}，不整次回滚；</li>
 *   <li>全部格式失败：抛 502，文案聚合各格式失败原因（不返回空成功）。</li>
 * </ul>
 */
@Service
public class ReportGenerationService {

  private static final Logger log = LoggerFactory.getLogger(ReportGenerationService.class);

  /** 标准报告对象键前缀（按租户/项目分层，与扫描结果 results/、综合报告 composite-reports/ 区分）。 */
  static final String OBJECT_KEY_PREFIX = "reports/standard/";

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final ChecklistEngineClient engineClient;
  private final JsonSupport json;
  private final MinioClient minioClient;
  private final AppProperties properties;

  public ReportGenerationService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      ChecklistEngineClient engineClient,
      JsonSupport json,
      MinioClient minioClient,
      AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.engineClient = engineClient;
    this.json = json;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  /** 最近一次已完成扫描的定位信息（id + 该扫描的 business_task_id，登记报告行沿用）。 */
  record ScanRef(long id, String businessTaskId) {}

  /**
   * 按项目生成标准报告。
   *
   * @param projectId 项目 ID（URL 语义，必须属于当前租户）
   * @param formats 请求格式（html/json/pdf），原样透传给扫描服务
   * @return {@code {projectId, scanTaskId, reports: [{id, name, format}], failures: [{format, reason}]}}
   * @throws NotFoundException 项目不存在或不属于当前租户
   * @throws IllegalArgumentException formats 为空、无已完成扫描、report.json 缺失/不可读/非法
   * @throws ResponseStatusException 调用扫描服务失败或所有请求格式均失败（502，可读原因）
   */
  @Transactional
  public Map<String, Object> generate(long projectId, List<String> formats) {
    Long tenantId = tenantScope.requireTenantId();
    List<String> requestedFormats = formats == null ? List.of() : new ArrayList<>(formats);
    if (requestedFormats.isEmpty()) {
      throw new IllegalArgumentException("formats 不能为空，至少选择一种报告格式");
    }

    String projectName = requireProject(tenantId, projectId);

    ScanRef scan = latestCompletedScan(tenantId, projectId);
    if (scan == null) {
      throw new IllegalArgumentException("该项目还没有已完成的扫描，无法生成报告");
    }

    String reportObjectKey = reportJsonObjectKey(scan.id());
    if (reportObjectKey == null) {
      throw new IllegalArgumentException("最近一次已完成扫描缺少 report.json，无法生成报告");
    }
    Map<String, Object> reportPayload = readReportJson(reportObjectKey);

    Map<String, Object> renderResponse;
    try {
      renderResponse = engineClient.renderStandardReport(reportPayload, requestedFormats);
    } catch (IllegalArgumentException ex) {
      // 扫描服务 4xx（如未知格式）：原样转 400，不重试
      throw ex;
    } catch (RuntimeException ex) {
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
          "扫描服务不可用，无法生成报告：" + ex.getMessage(), ex);
    }

    List<Map<String, Object>> failures = new ArrayList<>();
    Set<String> handledFormats = new LinkedHashSet<>();
    List<Map<String, Object>> scannerFailures = listOfMaps(
        renderResponse == null ? null : renderResponse.get("failures"));
    for (Map<String, Object> failure : scannerFailures) {
      String format = lowerOrUnknown(stringValue(failure.get("format")));
      String reason = stringValue(failure.get("reason"));
      if (reason.isBlank()) {
        reason = "扫描服务未提供失败原因";
      }
      failures.add(failureEntry(format, reason));
      handledFormats.add(format);
    }

    List<Map<String, Object>> scannerFiles = listOfMaps(
        renderResponse == null ? null : renderResponse.get("files"));
    List<Map<String, Object>> reports = new ArrayList<>();
    long timestamp = System.currentTimeMillis();
    long totalBytes = 0;
    Map<String, Integer> extensionCounts = new HashMap<>();

    for (Map<String, Object> file : scannerFiles) {
      String rawFormat = stringValue(file.get("format"));
      String format = rawFormat.toLowerCase(Locale.ROOT);
      if (format.isBlank()) {
        failures.add(failureEntry("unknown", "扫描服务返回了缺少 format 的文件"));
        continue;
      }
      handledFormats.add(format);

      String filename = stringValue(file.get("filename"));
      String extension = extensionFor(format, filename);
      String name = filename.isBlank() ? "report." + extension : filename;
      String objectKey = nextObjectKey(
          tenantId, projectId, timestamp, extension, extensionCounts);

      byte[] content;
      try {
        content = Base64.getDecoder().decode(stringValue(file.get("contentBase64")));
        if (content.length == 0) {
          throw new IllegalArgumentException("内容为空");
        }
      } catch (Exception ex) {
        failures.add(failureEntry(format,
            "扫描服务返回的渲染结果不是有效的 base64 内容：" + ex.getMessage()));
        continue;
      }

      try {
        putObject(objectKey, content, contentType(format, extension));
        long reportId = insertReport(tenantId, scan.id(), scan.businessTaskId(), name, format, objectKey);
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", reportId);
        item.put("name", name);
        item.put("format", format);
        reports.add(item);
        totalBytes += content.length;
      } catch (Exception ex) {
        log.warn("标准报告格式 {} 登记失败（project={}）：{}", format, projectId, ex.getMessage());
        failures.add(failureEntry(format, "报告登记失败：" + ex.getMessage()));
      }
    }

    // 请求了但扫描服务既没给文件也没给失败项的格式：不能静默当成成功
    for (String requested : requestedFormats) {
      String normalized = requested == null ? "" : requested.trim().toLowerCase(Locale.ROOT);
      if (!normalized.isEmpty() && !handledFormats.contains(normalized)) {
        failures.add(failureEntry(normalized, "扫描服务未返回该格式的渲染结果"));
      }
    }

    if (reports.isEmpty()) {
      String detail = failures.isEmpty()
          ? "扫描服务未返回任何可用的报告文件"
          : failureSummary(failures);
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
          "所有报告格式均生成失败：" + detail);
    }

    List<Long> reportIds = new ArrayList<>();
    List<String> renderedFormats = new ArrayList<>();
    for (Map<String, Object> report : reports) {
      reportIds.add((Long) report.get("id"));
      renderedFormats.add(String.valueOf(report.get("format")));
    }
    Map<String, Object> auditDetail = new LinkedHashMap<>();
    auditDetail.put("projectId", projectId);
    auditDetail.put("scanTaskId", scan.id());
    auditDetail.put("reportIds", reportIds);
    auditDetail.put("formats", renderedFormats);
    auditDetail.put("failures", failures);
    auditDetail.put("totalBytes", totalBytes);
    auditService.record(null, AuditService.ACTION_STANDARD_REPORT_EXPORT,
        "project", String.valueOf(projectId), auditDetail);

    log.info("标准报告已生成：project={} scan={} reports={} failures={} projectName={}",
        projectId, scan.id(), reports.size(), failures.size(), projectName);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("projectId", projectId);
    body.put("scanTaskId", scan.id());
    body.put("reports", reports);
    body.put("failures", failures);
    return body;
  }

  /** 项目归属校验（租户作用域）；不存在与越权返回同一 404，不给探测留口子。 */
  private String requireProject(Long tenantId, long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    List<String> names = sessionCustomerId == null
        ? jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId)
        : jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId, sessionCustomerId);
    if (names.isEmpty()) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
    return names.get(0);
  }

  /** 最近一次已完成扫描：按 id 倒序取第一条（租户 + 项目双约束）。 */
  private ScanRef latestCompletedScan(Long tenantId, long projectId) {
    List<ScanRef> scans = jdbcTemplate.query(
        """
        SELECT id, business_task_id FROM scan_task
        WHERE project_id = ? AND tenant_id = ? AND UPPER(status) = 'COMPLETED'
        ORDER BY id DESC LIMIT 1
        """,
        (rs, rowNum) -> new ScanRef(rs.getLong(1), rs.getString(2)),
        projectId, tenantId);
    return scans.isEmpty() ? null : scans.get(0);
  }

  /** 取该扫描在 report 表中登记的 report.json 对象键。 */
  private String reportJsonObjectKey(long scanTaskId) {
    List<String> keys = jdbcTemplate.query(
        """
        SELECT object_key FROM report
        WHERE scan_task_id = ? AND name = 'report.json'
        ORDER BY id DESC LIMIT 1
        """,
        (rs, rowNum) -> rs.getString(1),
        scanTaskId);
    if (keys.isEmpty() || keys.get(0) == null || keys.get(0).isBlank()) {
      return null;
    }
    return keys.get(0);
  }

  /** 从 MinIO 读取 report.json 并解析为 JSON 对象；失败一律转可读 400。 */
  private Map<String, Object> readReportJson(String objectKey) {
    try (InputStream stream = minioClient.getObject(GetObjectArgs.builder()
        .bucket(properties.getMinio().getBucket())
        .object(objectKey)
        .build())) {
      Map<String, Object> parsed = json.readStream(stream);
      if (parsed == null || parsed.isEmpty()) {
        throw new IllegalArgumentException(
            "扫描的 report.json 无法解析为 JSON 对象：" + objectKey);
      }
      return parsed;
    } catch (IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException(
          "读取扫描的 report.json 失败：" + ex.getMessage(), ex);
    }
  }

  /** 单份报告落对象存储（桶不存在时创建；键按租户/项目分层）。 */
  private void putObject(String objectKey, byte[] content, String contentType) {
    try {
      String bucket = properties.getMinio().getBucket();
      if (!minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build())) {
        minioClient.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
      }
      minioClient.putObject(PutObjectArgs.builder()
          .bucket(bucket)
          .object(objectKey)
          .stream(new ByteArrayInputStream(content), content.length, -1)
          .contentType(contentType)
          .build());
    } catch (Exception ex) {
      throw new IllegalStateException("报告写入对象存储失败：" + ex.getMessage(), ex);
    }
  }

  /**
   * 登记 report 行：沿用扫描任务的 business_task_id；assessment_id 留空（NULL），
   * 使标准报告经 {@code scan_task_id → scan_task → project} 归属到项目/租户。
   *
   * <p>P2-c：tenant_id 落库即带客户隔离标识（生成入口的 tenantId 已验过项目归属，
   * 直接传值；缺省时经 scan_task 链补一次；推导不出如实 NULL——与 V41 回填同口径）。
   */
  private long insertReport(Long tenantId, long scanTaskId, String businessTaskId, String name,
                            String format, String objectKey) {
    Long effectiveTenantId = tenantId != null ? tenantId : scanTaskTenantId(scanTaskId);
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO report (scan_task_id, business_task_id, name, format, object_key, tenant_id)
          VALUES (?, ?, ?, ?, ?, ?)
          """, new String[] {"id"});
      ps.setLong(1, scanTaskId);
      ps.setString(2, businessTaskId);
      ps.setString(3, name);
      ps.setString(4, format);
      ps.setString(5, objectKey);
      if (effectiveTenantId == null) {
        ps.setNull(6, java.sql.Types.BIGINT);
      } else {
        ps.setLong(6, effectiveTenantId);
      }
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("报告登记未返回主键");
    }
    return key.longValue();
  }

  /**
   * 扫描任务的租户 ID（P2-c：report 直查标识的兜底链，与 V41 回填同源）。
   * 任务行缺失或 tenant_id 为 NULL 时如实返回 null；失败只 WARN 不阻断登记。
   */
  private Long scanTaskTenantId(long scanTaskId) {
    try {
      List<Long> tenantIds = jdbcTemplate.query(
          "SELECT tenant_id FROM scan_task WHERE id = ?",
          (rs, rowNum) -> rs.getObject(1) == null ? null : rs.getLong(1), scanTaskId);
      return tenantIds.isEmpty() ? null : tenantIds.get(0);
    } catch (RuntimeException ex) {
      log.warn("扫描任务租户 ID 读取失败（report.tenant_id 留 NULL）: scanTaskId={}",
          scanTaskId, ex);
      return null;
    }
  }

  /** 对象键：{@code reports/standard/<tenantId>/<projectId>/<timestamp>.<ext>}（同扩展名重复时加序号）。 */
  private String nextObjectKey(Long tenantId, long projectId, long timestamp,
                               String extension, Map<String, Integer> extensionCounts) {
    int seen = extensionCounts.merge(extension, 1, Integer::sum);
    String suffix = seen == 1 ? "" : "-" + seen;
    return OBJECT_KEY_PREFIX + tenantId + "/" + projectId + "/" + timestamp + suffix + "." + extension;
  }

  /** 从扫描服务返回的 filename 推断扩展名；优先按 format 的已知映射。 */
  private String extensionFor(String format, String filename) {
    if ("html".equals(format) || "json".equals(format) || "pdf".equals(format)) {
      return format;
    }
    int dot = filename.lastIndexOf('.');
    if (dot >= 0 && dot < filename.length() - 1) {
      String ext = filename.substring(dot + 1).toLowerCase(Locale.ROOT);
      if (ext.matches("[a-z0-9]{1,10}")) {
        return ext;
      }
    }
    return "bin";
  }

  private String contentType(String format, String extension) {
    String key = format.isBlank() ? extension : format;
    return switch (key) {
      case "html" -> "text/html";
      case "json" -> "application/json";
      case "pdf" -> "application/pdf";
      default -> "application/octet-stream";
    };
  }

  /** 扫描服务响应里的 JSON 数组 → Map 列表（形状不对时按空列表处理）。 */
  private List<Map<String, Object>> listOfMaps(Object value) {
    if (!(value instanceof List<?> list)) {
      return List.of();
    }
    List<Map<String, Object>> out = new ArrayList<>();
    for (Object item : list) {
      if (item instanceof Map<?, ?> map) {
        Map<String, Object> normalized = new LinkedHashMap<>();
        map.forEach((key, val) -> normalized.put(String.valueOf(key), val));
        out.add(normalized);
      }
    }
    return out;
  }

  private String stringValue(Object value) {
    return value == null ? "" : String.valueOf(value);
  }

  private String lowerOrUnknown(String value) {
    String normalized = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    return normalized.isEmpty() ? "unknown" : normalized;
  }

  private Map<String, Object> failureEntry(String format, String reason) {
    Map<String, Object> entry = new LinkedHashMap<>();
    entry.put("format", format);
    entry.put("reason", reason);
    return entry;
  }

  private String failureSummary(List<Map<String, Object>> failures) {
    List<String> parts = new ArrayList<>();
    for (Map<String, Object> failure : failures) {
      parts.add(failure.get("format") + "：" + failure.get("reason"));
    }
    return String.join("；", parts);
  }
}
