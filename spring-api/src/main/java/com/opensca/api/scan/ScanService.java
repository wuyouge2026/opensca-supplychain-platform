package com.opensca.api.scan;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.InputStream;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

@Service
public class ScanService {
  private static final Logger log = LoggerFactory.getLogger(ScanService.class);
  private final JdbcTemplate jdbcTemplate;
  private final JsonSupport json;
  private final ScannerClient scannerClient;
  private final MinioClient minioClient;
  private final AppProperties properties;
  private final FindingService findingService;
  private final AuditService auditService;
  private final TenantScope tenantScope;
  private final AiConfigService aiConfigService;
  private final AssetService assetService;

  public ScanService(
      JdbcTemplate jdbcTemplate,
      JsonSupport json,
      ScannerClient scannerClient,
      MinioClient minioClient,
      AppProperties properties,
      FindingService findingService,
      AuditService auditService,
      TenantScope tenantScope,
      AiConfigService aiConfigService,
      AssetService assetService) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
    this.scannerClient = scannerClient;
    this.minioClient = minioClient;
    this.properties = properties;
    this.findingService = findingService;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.aiConfigService = aiConfigService;
    this.assetService = assetService;
  }

  public List<ScanTaskDto> listTasks() {
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query(
        """
        SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
               output_prefix, source_object_name, formats_json, status, progress, summary_json,
               result_object_key, report_object_keys_json, error_message, created_at, updated_at
        FROM scan_task
        WHERE tenant_id = ?
        ORDER BY id DESC
        """,
        mapper(),
        tenantId);
  }

  public ScanTaskDto getTask(long id) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
                 output_prefix, source_object_name, formats_json, status, progress, summary_json,
                 result_object_key, report_object_keys_json, error_message, created_at, updated_at
          FROM scan_task
          WHERE id = ? AND tenant_id = ?
          """,
          mapper(),
          id,
          tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + id);
    }
  }

  @Transactional
  public ScanTaskDto createTask(ScanController.CreateScanRequest request) {
    MultipartFile file = request.file();
    if (file == null || file.isEmpty()) {
      throw new IllegalArgumentException("上传文件不能为空");
    }
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String sourceName = sanitizeFileName(file.getOriginalFilename());
    String inputObjectKey = "uploads/" + businessTaskId + "/" + sourceName;
    uploadToMinio(file, inputObjectKey);
    return createAndDispatch(
        businessTaskId,
        request.projectId(),
        request.projectName(),
        inputObjectKey,
        sourceName,
        request.formats(),
        request.reportTemplate(),
        request.enableAi(),
        request.flags());
  }

  @Transactional
  public ScanTaskDto createObjectTask(ScanController.CreateObjectScanRequest request) {
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    return createAndDispatch(
        businessTaskId,
        request.projectId(),
        request.projectName(),
        request.inputObjectKey(),
        request.sourceObjectName(),
        request.formats(),
        request.reportTemplate(),
        request.enableAi(),
        request.flags());
  }

  @Transactional
  public ScanTaskDto cancelTask(long id) {
    ScanTaskDto task = getTask(id);
    if (!"CREATED".equals(task.status()) && !"QUEUED".equals(task.status()) && !"RUNNING".equals(task.status())) {
      throw new IllegalStateException("任务状态不允许取消: " + task.status());
    }
    String scannerTaskId = task.scannerTaskId();
    if (scannerTaskId != null && !scannerTaskId.isBlank()) {
      try {
        scannerClient.cancelTask(scannerTaskId);
      } catch (Exception ex) {
        log.warn("scanner-api 取消失败，本地取消已执行: {}", ex.getMessage());
      }
    }
    jdbcTemplate.update(
        "UPDATE scan_task SET status = 'CANCELLED', progress = 100 WHERE id = ?", id);
    auditService.record("system", "CANCEL_SCAN", "scan_task", String.valueOf(id), Map.of());
    return getTask(id);
  }

  @Transactional
  public void applyCallback(ScannerCallbackController.ScannerCallbackRequest request) {
    ScanTaskDto task = getByBusinessTaskId(request.businessTaskId());
    String status = normalizeScannerStatus(request.status());
    jdbcTemplate.update(
        """
        UPDATE scan_task
        SET status = ?, progress = ?, summary_json = ?, result_object_key = ?,
            report_object_keys_json = ?, error_message = ?, scanner_task_id = IF(? = '', scanner_task_id, ?)
        WHERE business_task_id = ?
        """,
        status,
        progressFor(status),
        json.write(request.summary() == null ? Map.of() : request.summary()),
        blankToEmpty(request.resultObjectKey()),
        json.write(request.reportObjectKeys() == null ? List.of() : request.reportObjectKeys()),
        blankToEmpty(request.error()),
        blankToEmpty(request.scannerTaskId()),
        blankToEmpty(request.scannerTaskId()),
        request.businessTaskId());

    upsertResult(task.id(), request.businessTaskId(), request.summary());
    insertReports(task.id(), request.businessTaskId(), request.reportObjectKeys());

    // Parse findings from scanner result JSON
    List<String> callbackReportObjectKeys = request.reportObjectKeys() == null ? List.of() : request.reportObjectKeys();
    if ("COMPLETED".equals(status)) {
      try {
        // 明细（findings/components）在 report.json，result.json 只有汇总字段。
        // 历史实现只读 result.json，导致扫描出的风险永远入不了库；这里优先取明细，取不到再退回汇总。
        String detailKey = callbackReportObjectKeys.stream()
            .filter(key -> key != null && (key.endsWith("/report.json") || "report.json".equals(key)))
            .findFirst()
            .orElse(null);
        Map<String, Object> resultJson = detailKey == null ? null : fetchResultJson(detailKey);
        if (resultJson == null && request.resultObjectKey() != null && !request.resultObjectKey().isBlank()) {
          resultJson = fetchResultJson(request.resultObjectKey());
        }
        if (resultJson != null) {
          findingService.ingestFindings(task.id(), task.projectId(), resultJson);
          // 组件 → 资产清单：资产中心/许可证分析的数据来源（按项目+名称+版本去重）
          int synced = assetService.syncComponentsFromScan(task.projectId(), componentList(resultJson));
          if (synced > 0) {
            log.info("扫描组件已同步到资产清单: {} 条 (projectId={})", synced, task.projectId());
          }
          // Record SBOM if present
          @SuppressWarnings("unchecked")
          List<Map<String, Object>> sbomRecords = (List<Map<String, Object>>) resultJson.get("sbom_records");
          if (sbomRecords != null) {
            for (Map<String, Object> sbom : sbomRecords) {
              String sbomFormat = stringOr(sbom.get("format"), sbom.get("type"), "cyclonedx");
              String sbomKey = stringOr(sbom.get("object_key"), sbom.get("objectKey"), "");
              if (!sbomKey.isBlank()) {
                jdbcTemplate.update(
                    """
                    INSERT INTO sbom_record (scan_task_id, project_id, format, object_key)
                    VALUES (?, ?, ?, ?)
                    """,
                    task.id(), task.projectId(), sbomFormat, sbomKey);
              }
            }
          }
          // Also check report object keys for SBOM files
          for (String objectKey : callbackReportObjectKeys) {
            if (objectKey.contains("sbom") || objectKey.contains("cyclonedx") || objectKey.contains("spdx")) {
              String sbomFormat = objectKey.contains("spdx") ? "spdx" : objectKey.contains("cdx") || objectKey.contains("cyclonedx") ? "cyclonedx" : "json";
              jdbcTemplate.update(
                  """
                  INSERT IGNORE INTO sbom_record (scan_task_id, project_id, format, object_key)
                  VALUES (?, ?, ?, ?)
                  """,
                  task.id(), task.projectId(), sbomFormat, objectKey);
            }
          }
        }
      } catch (Exception ex) {
        log.error("finding/SBOM 解析入库失败: {}", ex.getMessage(), ex);
      }
    }

    auditService.record("system", "SCAN_CALLBACK", "scan_task", String.valueOf(task.id()),
        Map.of("status", status, "businessTaskId", request.businessTaskId()));
  }

  /** 读取扫描明细里的组件数组（缺失或格式不对时返回空表）。 */
  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> componentList(Map<String, Object> detailJson) {
    Object value = detailJson.get("components");
    return value instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
  }

  // Fetch result JSON from MinIO
  @SuppressWarnings("unchecked")
  private Map<String, Object> fetchResultJson(String objectKey) {
    try {
      try (InputStream stream = minioClient.getObject(
          io.minio.GetObjectArgs.builder()
              .bucket(properties.getMinio().getBucket())
              .object(objectKey)
              .build())) {
        return json.readStream(stream);
      }
    } catch (Exception ex) {
      log.warn("读取 MinIO 结果 JSON 失败 ({}): {}", objectKey, ex.getMessage());
      return null;
    }
  }

  private String stringOr(Object first, Object second, String fallback) {
    if (first != null && !String.valueOf(first).isBlank()) return String.valueOf(first);
    if (second != null && !String.valueOf(second).isBlank()) return String.valueOf(second);
    return fallback;
  }

  public ScanTaskDto pollScannerStatus(long id) {
    ScanTaskDto task = getTask(id);
    if (task.scannerTaskId() == null || task.scannerTaskId().isBlank()) {
      return task;
    }
    ScannerClient.ScannerStatusResponse status = scannerClient.getTask(task.scannerTaskId());
    if (status == null) {
      return task;
    }
    applyCallback(new ScannerCallbackController.ScannerCallbackRequest(
        status.business_task_id(),
        status.scanner_task_id(),
        status.status(),
        status.summary(),
        status.result_object_key(),
        status.report_object_keys(),
        status.error()));
    return getTask(id);
  }

  private ScanTaskDto createAndDispatch(
      String businessTaskId,
      Long projectId,
      String projectName,
      String inputObjectKey,
      String sourceObjectName,
      String formatsText,
      String reportTemplate,
      boolean enableAi,
      ScanController.ScanFlags flags) {
    List<String> formats = parseFormats(formatsText);
    String resolvedProjectName = resolveProjectName(projectId, projectName);
    String outputPrefix = "results/" + businessTaskId;
    Long id = insertCreatedTask(
        businessTaskId,
        projectId,
        resolvedProjectName,
        inputObjectKey,
        outputPrefix,
        blankToEmpty(sourceObjectName),
        formats);

    try {
      // 全局 AI 配置作为默认值来源（管理员在「AI 大模型配置」中维护）；
      // 单次扫描未显式提供的参数由此回填，使全局配置真正生效。
      Map<String, Object> aiConfig = aiConfigService.effectiveConfig();
      boolean aiEnabled = enableAi || asBoolean(aiConfig.get("ai_enabled"));
      String aiModelPath = aiEnabled
          ? asText(aiConfig.get("ai_model_path"), "/models/fine-tuned")
          : "";
      boolean llmEnabled = asBoolean(aiConfig.get("llm_enabled"));
      String llmKey = asText(aiConfig.get("llm_api_key"), "");
      String llmEndpoint = asText(aiConfig.get("llm_endpoint"), "");
      ScannerClient.ScannerTaskResponse scannerResponse = scannerClient.createTask(
          new ScannerClient.ScannerTaskRequest(
              businessTaskId,
              projectId == null ? "" : String.valueOf(projectId),
              resolvedProjectName,
              inputObjectKey,
              outputPrefix,
              blankToDefault(reportTemplate, "default"),
              formats,
              blankToEmpty(sourceObjectName),
              "http://spring-api:8080/api/internal/scanner/callback",
              aiModelPath,
              asDouble(aiConfig.get("ai_threshold"), 0.8),
              aiEnabled,
              llmEnabled && !llmKey.isEmpty(),
              llmKey,
              llmEndpoint,
              // 规则/引擎开关从请求透传：以前这里写死 true，前端开关静默失效（详见 ScanController.ScanFlags）
              flags.cnVuln(),
              flags.malicious(),
              flags.sourceRisk(),
              flags.versionPolicy(),
              flags.licenseCheck(),
              blankToEmpty(properties.getScanner().getTrivyPath()),
              "fs",
              blankToEmpty(properties.getScanner().getSemgrepPath()),
              "auto",
              blankToEmpty(properties.getScanner().getOsvscannerPath()),
              flags.cicdCheck(),
              flags.secretScan(),
              flags.provenanceCheck(),
              flags.codeClone(),
              flags.containerCheck(),
              flags.lifecycleCheck(),
              flags.activityCheck()));
      jdbcTemplate.update(
          "UPDATE scan_task SET scanner_task_id = ?, status = 'QUEUED', progress = 5 WHERE id = ?",
          scannerResponse == null ? "" : scannerResponse.scanner_task_id(),
          id);
    } catch (Exception ex) {
      log.error("scanner-api 任务创建失败: {}", ex.getMessage(), ex);
      jdbcTemplate.update(
          "UPDATE scan_task SET status = 'FAILED', progress = 100, error_message = ? WHERE id = ?",
          ex.getMessage(),
          id);
    }
    return getTask(id);
  }

  private Long insertCreatedTask(
      String businessTaskId,
      Long projectId,
      String projectName,
      String inputObjectKey,
      String outputPrefix,
      String sourceObjectName,
      List<String> formats) {
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO scan_task (
            business_task_id, project_id, project_name, input_object_key, output_prefix,
            source_object_name, formats_json, status, progress, tenant_id
          )
          VALUES (?, ?, ?, ?, ?, ?, CAST(? AS JSON), 'CREATED', 0, ?)
          """,
          new String[] {"id"});
      ps.setString(1, businessTaskId);
      ps.setObject(2, projectId);
      ps.setString(3, projectName);
      ps.setString(4, inputObjectKey);
      ps.setString(5, outputPrefix);
      ps.setString(6, sourceObjectName);
      ps.setString(7, json.write(formats));
      // 任务直接归属当前租户：无项目的扫描（project_id 为空）也必须对自己可见（审计 F-3）
      ps.setObject(8, tenantScope.requireTenantId());
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  private void uploadToMinio(MultipartFile file, String objectKey) {
    try {
      ensureBucket();
      try (InputStream stream = file.getInputStream()) {
        minioClient.putObject(PutObjectArgs.builder()
            .bucket(properties.getMinio().getBucket())
            .object(objectKey)
            .stream(stream, file.getSize(), -1)
            .contentType(file.getContentType() == null ? "application/octet-stream" : file.getContentType())
            .build());
      }
    } catch (Exception e) {
      throw new IllegalArgumentException("上传 MinIO 失败: " + e.getMessage(), e);
    }
  }

  private void ensureBucket() throws Exception {
    String bucket = properties.getMinio().getBucket();
    boolean exists = minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build());
    if (!exists) {
      minioClient.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
    }
  }

  private ScanTaskDto getByBusinessTaskId(String businessTaskId) {
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
                 output_prefix, source_object_name, formats_json, status, progress, summary_json,
                 result_object_key, report_object_keys_json, error_message, created_at, updated_at
          FROM scan_task
          WHERE business_task_id = ?
          """,
          mapper(),
          businessTaskId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + businessTaskId);
    }
  }

  private void upsertResult(long taskId, String businessTaskId, Map<String, Object> summary) {
    Map<String, Object> value = summary == null ? Map.of() : summary;
    Object score = firstPresent(value, "overall_score", "overallScore");
    Object level = firstPresent(value, "overall_level", "overallLevel");
    Object components = firstPresent(value, "total_components", "totalComponents");
    Object findings = firstPresent(value, "total_findings", "totalFindings");
    jdbcTemplate.update(
        """
        INSERT INTO scan_result (
          business_task_id, scan_task_id, overall_score, overall_level,
          total_components, total_findings, summary_json
        )
        VALUES (?, ?, ?, ?, ?, ?, CAST(? AS JSON))
        ON DUPLICATE KEY UPDATE
          scan_task_id = VALUES(scan_task_id),
          overall_score = VALUES(overall_score),
          overall_level = VALUES(overall_level),
          total_components = VALUES(total_components),
          total_findings = VALUES(total_findings),
          summary_json = VALUES(summary_json)
        """,
        businessTaskId,
        taskId,
        toDouble(score),
        level == null ? "" : String.valueOf(level),
        toInt(components),
        toInt(findings),
        json.write(value));
  }

  private void insertReports(long taskId, String businessTaskId, List<String> objectKeys) {
    if (objectKeys == null) {
      return;
    }
    for (String objectKey : objectKeys) {
      if (objectKey == null || objectKey.isBlank()) {
        continue;
      }
      String format = objectKey.contains(".") ? objectKey.substring(objectKey.lastIndexOf('.') + 1) : "";
      jdbcTemplate.update(
          """
          INSERT IGNORE INTO report (scan_task_id, business_task_id, name, format, object_key)
          VALUES (?, ?, ?, ?, ?)
          """,
          taskId,
          businessTaskId,
          objectKey.substring(objectKey.lastIndexOf('/') + 1),
          format,
          objectKey);
    }
  }

  private Object firstPresent(Map<String, Object> map, String first, String second) {
    return map.containsKey(first) ? map.get(first) : map.get(second);
  }

  private Double toDouble(Object value) {
    if (value instanceof Number number) {
      return number.doubleValue();
    }
    if (value == null || String.valueOf(value).isBlank()) {
      return null;
    }
    return Double.parseDouble(String.valueOf(value));
  }

  private int toInt(Object value) {
    if (value instanceof Number number) {
      return number.intValue();
    }
    if (value == null || String.valueOf(value).isBlank()) {
      return 0;
    }
    return Integer.parseInt(String.valueOf(value));
  }

  private String resolveProjectName(Long projectId, String projectName) {
    if (projectId == null) {
      return blankToDefault(projectName, "");
    }
    try {
      return jdbcTemplate.queryForObject("SELECT name FROM project WHERE id = ?", String.class, projectId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
  }

  private String normalizeScannerStatus(String status) {
    if (status == null || status.isBlank()) {
      return "RUNNING";
    }
    return switch (status.toLowerCase(Locale.ROOT)) {
      case "queued" -> "QUEUED";
      case "running" -> "RUNNING";
      case "completed" -> "COMPLETED";
      case "failed" -> "FAILED";
      case "cancelled", "canceled" -> "CANCELLED";
      default -> status.toUpperCase(Locale.ROOT);
    };
  }

  private int progressFor(String status) {
    return switch (status) {
      case "COMPLETED", "FAILED", "CANCELLED" -> 100;
      case "QUEUED" -> 5;
      default -> 50;
    };
  }

  private List<String> parseFormats(String formats) {
    String raw = blankToDefault(formats, "json");
    return Arrays.stream(raw.split(","))
        .map(String::trim)
        .filter(value -> !value.isBlank())
        .map(value -> value.toLowerCase(Locale.ROOT))
        .distinct()
        .toList();
  }

  private String sanitizeFileName(String name) {
    String value = blankToDefault(name, "source.zip");
    return value.replace("\\", "_").replace("/", "_");
  }

  private String blankToDefault(String value, String defaultValue) {
    return value == null || value.isBlank() ? defaultValue : value;
  }

  /** 读取 AI 配置项（内部使用；缺失或类型不符时回退默认值）。 */
  private boolean asBoolean(Object value) {
    if (value instanceof Boolean bool) {
      return bool;
    }
    return value != null && "true".equalsIgnoreCase(String.valueOf(value));
  }

  /** 读取字符串配置项。 */
  private String asText(Object value, String fallback) {
    if (value == null) {
      return fallback;
    }
    String text = String.valueOf(value).trim();
    return text.isEmpty() ? fallback : text;
  }

  /** 读取数值配置项。 */
  private double asDouble(Object value, double fallback) {
    if (value instanceof Number number) {
      return number.doubleValue();
    }
    try {
      return value == null ? fallback : Double.parseDouble(String.valueOf(value));
    } catch (NumberFormatException ex) {
      return fallback;
    }
  }

  private String blankToEmpty(String value) {
    return value == null ? "" : value;
  }

  private RowMapper<ScanTaskDto> mapper() {
    return (rs, rowNum) -> new ScanTaskDto(
        rs.getLong("id"),
        rs.getString("business_task_id"),
        nullableLong(rs, "project_id"),
        rs.getString("project_name"),
        rs.getString("scanner_task_id"),
        rs.getString("input_object_key"),
        rs.getString("output_prefix"),
        rs.getString("source_object_name"),
        json.readStringList(rs.getString("formats_json")),
        rs.getString("status"),
        rs.getInt("progress"),
        json.readMap(rs.getString("summary_json")),
        rs.getString("result_object_key"),
        json.readStringList(rs.getString("report_object_keys_json")),
        rs.getString("error_message"),
        instant(rs, "created_at"),
        instant(rs, "updated_at"));
  }

  private Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}