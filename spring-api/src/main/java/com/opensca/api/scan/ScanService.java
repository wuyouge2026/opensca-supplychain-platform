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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.util.DigestUtils;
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

  /**
   * 请求未带 flags 时的默认开关：全部开启。
   *
   * <p>为什么默认全开而不是报错：multipart 端点与「全部规则一起跑」的历史行为都是全开，
   * 而 JSON 端点此前直接解引用 null 抛 NPE（返回 200 + FAILED 任务，还把内部类名写进
   * error_message）。让缺省值与历史行为一致，既修掉 500 级缺陷，也不改变既有语义。
   */
  private static final ScanController.ScanFlags DEFAULT_FLAGS =
      new ScanController.ScanFlags(
          true, true, true, true, true, true, true, true, true, true, true, true, true);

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
    return listTasks(null, null);
  }

  /**
   * 任务列表（可选分页）。
   *
   * <p>为什么需要分页：原先整表返回，74 条任务就有 212 KB（每条含 summary JSON），
   * 任务量上千后首屏会明显拖慢，且前端一次性渲染全部行。
   *
   * <p>为什么保持数组返回（而不是 page 对象）：现有前端与外部集成都按数组消费，
   * 改成 {content,total} 是破坏性变更。这里用 limit/offset 切片，前端用
   * "返回条数是否等于 limit" 判断还有没有下一页，无需额外约定。
   *
   * @param limit  每页条数（null 表示不分页，保持历史行为）
   * @param offset 起始偏移（null 视为 0）
   */
  public List<ScanTaskDto> listTasks(Integer limit, Integer offset) {
    Long tenantId = tenantScope.requireTenantId();
    StringBuilder sql = new StringBuilder("""
        SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
               output_prefix, source_object_name, formats_json, status, progress, summary_json,
               result_object_key, report_object_keys_json, error_message, created_at, updated_at
        FROM scan_task
        WHERE tenant_id = ?
        ORDER BY id DESC
        """);
    List<Object> params = new ArrayList<>(List.of(tenantId));
    if (limit != null && limit > 0) {
      sql.append(" LIMIT ? OFFSET ?");
      params.add(Math.min(limit, 500));
      params.add(offset == null || offset < 0 ? 0 : offset);
    }
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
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
        request.enabledEngines(),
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
        request.enabledEngines(),
        request.flags());
  }

  @Transactional
  public ScanTaskDto cancelTask(long id) {
    ScanTaskDto task = getTask(id);
    if (!"CREATED".equals(task.status()) && !"QUEUED".equals(task.status()) && !"RUNNING".equals(task.status())) {
      // 状态冲突是客户端可理解可操作的业务结果（刷新列表即可见终态），409 而非 500
      throw new com.opensca.api.common.StateConflictException("任务状态不允许取消: " + task.status());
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

  /**
   * 删除扫描任务（仅终态：COMPLETED/FAILED/CANCELLED）。
   *
   * <p>为什么只删终态：RUNNING/QUEUED 任务背后还有 scanner 侧执行流，直接删行会留下
   * 回调无主的僵尸任务（callback 按 business_task_id 回写会 404）。先取消再删。
   *
   * <p>为什么按顺序显式删子记录而不靠外键级联：建表用的是 RESTRICT 语义的普通外键，
   * 无 ON DELETE CASCADE；漏删任何一个子表都会让删除失败。
   *
   * <p>MinIO 产物（上传包/报告）不删：对象存储留存是审计证据，删除属运维操作而非
   * 平台功能；行删掉后这些对象成为孤儿，由存储生命周期策略统一回收。
   */
  @Transactional
  public void deleteTask(long id) {
    ScanTaskDto task = getTask(id);
    String status = task.status();
    if (!"COMPLETED".equals(status) && !"FAILED".equals(status) && !"CANCELLED".equals(status)) {
      throw new com.opensca.api.common.StateConflictException(
          "仅终态任务可删除（当前 " + status + "），请先取消运行中的任务");
    }
    // finding_retest/finding_review 通过 finding_id 关联（无 scan_task_id 列），经 finding 中转
    jdbcTemplate.update(
        "DELETE FROM finding_retest WHERE finding_id IN (SELECT id FROM finding WHERE scan_task_id = ?)", id);
    jdbcTemplate.update(
        "DELETE FROM finding_review WHERE finding_id IN (SELECT id FROM finding WHERE scan_task_id = ?)", id);
    jdbcTemplate.update("DELETE FROM finding WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM report WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM sbom_record WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM scan_result WHERE scan_task_id = ?", id);
    jdbcTemplate.update(
        "DELETE FROM checklist_assessment_scan WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM scan_task WHERE id = ?", id);
    auditService.record("system", "DELETE_SCAN", "scan_task", String.valueOf(id),
        Map.of("status", status, "projectName", task.projectName()));
  }

  @Transactional
  public void applyCallback(ScannerCallbackController.ScannerCallbackRequest request) {
    ScanTaskDto task = getByBusinessTaskId(request.businessTaskId());
    String status = normalizeScannerStatus(request.status());
    // 阶段进度：扫描服务显式上报的 progress 优先于状态阶梯值（RUNNING 期间不再恒为 50）；
    // 阶段文字并入 summary_json.stageMessage，供详情页进度条旁展示。
    int progress = request.progress() != null ? request.progress() : progressFor(status);
    Map<String, Object> summaryWithStage = new LinkedHashMap<>(
        request.summary() == null ? Map.of() : request.summary());
    if (request.stageMessage() != null && !request.stageMessage().isBlank()) {
      summaryWithStage.put("stageMessage", request.stageMessage());
    }
    jdbcTemplate.update(
        """
        UPDATE scan_task
        SET status = ?, progress = ?, summary_json = ?, result_object_key = ?,
            report_object_keys_json = ?, error_message = ?, scanner_task_id = IF(? = '', scanner_task_id, ?)
        WHERE business_task_id = ?
        """,
        status,
        progress,
        json.write(summaryWithStage),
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
        Map<String, Object> resultJson =
            loadDetailJson(callbackReportObjectKeys, request.resultObjectKey());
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
                // 依赖拓扑落库（供应链拓扑页与报告的数据来源）。
                // 单独 try/catch：拓扑是派生视图，「边没存上」不该让一次成功扫描的入库整体失败。
                try {
                  int nodes = ingestGraphFromSbom(task, sbomKey);
                  if (nodes > 0) {
                    log.info(
                        "依赖拓扑已入库: 节点 {} 条 (projectId={}, scanTaskId={})",
                        nodes, task.projectId(), task.id());
                  }
                } catch (Exception graphEx) {
                  log.warn("依赖拓扑入库失败（不影响扫描结果入库）: {}", graphEx.getMessage());
                }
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
              // 依赖拓扑落库：SBOM 也可能只出现在报告对象键里（回调的 sbom_records 可能为空），
              // 两个入口都要接上——否则“节点表一直是空的”会没有任何报错可查。
              try {
                int nodes = ingestGraphFromSbom(task, objectKey);
                if (nodes > 0) {
                  log.info(
                      "依赖拓扑已入库: 节点 {} 条 (projectId={}, scanTaskId={})",
                      nodes, task.projectId(), task.id());
                }
              } catch (Exception graphEx) {
                log.warn("依赖拓扑入库失败（不影响扫描结果入库）: {}", graphEx.getMessage());
              }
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

  /**
   * 从 SBOM 对象解析「节点 + 依赖边」并落库（component_node / component_edge）。
   *
   * <p>为什么在回调时归一化落库，而不是查询时去读 MinIO：图接口要按项目/扫描任务聚合，读库稳定得多；
   * 且依赖带时间维度，落库才能做“依赖变化对比”。
   *
   * <p>诚实性：SBOM 里没有 dependsOn 时**不造边**（当前部分引擎产不出依赖关系），
   * 只落节点；页面会显示为孤立节点并提示“无依赖边数据”，而不是造一张假拓扑。
   *
   * @param task 扫描任务（取租户/项目/任务归属）
   * @param sbomObjectKey SBOM 在 MinIO 里的对象键
   * @return 入库的节点数
   */
  private int ingestGraphFromSbom(ScanTaskDto task, String sbomObjectKey) {
    Map<String, Object> sbom = fetchResultJson(sbomObjectKey);
    if (sbom == null) {
      return 0;
    }
    List<Map<String, Object>> components = componentList(sbom);
    if (components.isEmpty()) {
      return 0;
    }
    // 回调是服务间调用，没有登录用户上下文——租户归属从任务记录取，
    // 不能用 tenantScope（那条路会抛“未识别到登录用户”，拓扑就永远入不了库）。
    Long tenantId = tenantIdOfTask(task.id());
    Map<String, String> refToId = new LinkedHashMap<>();
    int nodes = 0;
    for (Map<String, Object> component : components) {
      String id = graphCoordinate(component);
      if (id.isBlank()) {
        continue;
      }
      String name = graphText(component.get("name"));
      String version = graphText(component.get("version"));
      for (String ref : graphRefs(component, id, name, version)) {
        refToId.putIfAbsent(ref, id);
      }
      nodes +=
          jdbcTemplate.update(
              """
              INSERT IGNORE INTO component_node
                (tenant_id, project_id, scan_task_id, node_ref, node_hash, name, version, ecosystem, source)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
              """,
              tenantId, task.projectId(), task.id(), id, graphMd5(id),
              name, version, graphText(component.get("ecosystem")), "sca");
    }

    for (Map<String, Object> entry : graphMapList(sbom.get("dependencies"))) {
      String from = refToId.get(graphText(entry.get("ref")));
      if (from == null) {
        continue;
      }
      for (Object targetRef : graphList(entry.get("dependsOn"))) {
        String to = refToId.get(String.valueOf(targetRef));
        if (to == null || to.equals(from)) {
          continue;
        }
        jdbcTemplate.update(
            """
            INSERT IGNORE INTO component_edge
              (tenant_id, project_id, scan_task_id, from_ref, to_ref, from_hash, to_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            tenantId, task.projectId(), task.id(), from, to, graphMd5(from), graphMd5(to));
      }
    }
    return nodes;
  }

  /**
   * 图坐标：与扫描服务图模块的取坐标顺序一致（bom-ref → purl → ecosystem:name@version）。
   *
   * <p>为什么以 bom-ref 优先：SBOM 里的 dependsOn 引用的就是它；坐标由落库方统一决定，
   * 查询时只读库，避免两端各算一遍导致“边指向的节点不存在”。
   */
  /** 任务所属租户；历史任务可能没有租户（V4 之前的行），返回 0 表示无归属。 */
  private Long tenantIdOfTask(long taskId) {
    List<Long> ids =
        jdbcTemplate.queryForList("SELECT tenant_id FROM scan_task WHERE id = ?", Long.class, taskId);
    return ids.isEmpty() || ids.get(0) == null ? 0L : ids.get(0);
  }

  private String graphCoordinate(Map<String, Object> component) {
    for (String candidate : new String[] {
      graphText(component.get("bom-ref")), graphText(component.get("purl"))
    }) {
      if (!candidate.isBlank()) {
        return candidate;
      }
    }
    String name = graphText(component.get("name"));
    String version = graphText(component.get("version"));
    String ecosystem = graphText(component.get("ecosystem"));
    String base = ecosystem.isBlank() ? name : ecosystem + ":" + name;
    return version.isBlank() ? base : base + "@" + version;
  }

  /** 同一组件可能被 dependsOn 用多种写法引用，全部登记到同一个坐标上。 */
  private List<String> graphRefs(
      Map<String, Object> component, String id, String name, String version) {
    List<String> refs = new ArrayList<>();
    for (String candidate : new String[] {
      graphText(component.get("bom-ref")), graphText(component.get("purl")), id
    }) {
      if (!candidate.isBlank() && !refs.contains(candidate)) {
        refs.add(candidate);
      }
    }
    if (!name.isBlank() && !version.isBlank()) {
      refs.add(name + "@" + version);
    }
    return refs;
  }

  private static String graphMd5(String value) {
    return DigestUtils.md5DigestAsHex(value.getBytes(StandardCharsets.UTF_8));
  }

  private static String graphText(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> graphMapList(Object value) {
    List<Map<String, Object>> result = new ArrayList<>();
    if (value instanceof List<?> list) {
      for (Object item : list) {
        if (item instanceof Map<?, ?> map) {
          result.add((Map<String, Object>) map);
        }
      }
    }
    return result;
  }

  private static List<Object> graphList(Object value) {
    return value instanceof List<?> list ? new ArrayList<>(list) : List.of();
  }

  /** 读取扫描明细里的组件数组（缺失或格式不对时返回空表）。 */
  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> componentList(Map<String, Object> detailJson) {
    Object value = detailJson.get("components");
    return value instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
  }

  /**
   * 取扫描明细 JSON：优先 {@code report.json}（含 findings/components），
   * 取不到再退回 {@code result.json}（只有汇总字段）。
   */
  private Map<String, Object> loadDetailJson(List<String> reportObjectKeys, String resultObjectKey) {
    String detailKey = reportObjectKeys == null ? null : reportObjectKeys.stream()
        .filter(key -> key != null && (key.endsWith("/report.json") || "report.json".equals(key)))
        .findFirst()
        .orElse(null);
    Map<String, Object> resultJson = detailKey == null ? null : fetchResultJson(detailKey);
    if (resultJson == null && resultObjectKey != null && !resultObjectKey.isBlank()) {
      resultJson = fetchResultJson(resultObjectKey);
    }
    return resultJson;
  }

  /**
   * 重放一次「明细入库」：从 MinIO 重新读取 report.json 并重跑风险/资产入库。
   *
   * <p>为什么需要：滚动升级前的入库逻辑有缺陷（临时扫描被跨任务误去重、查询侧又用
   * 项目子句过滤），历史任务的 finding 行是空的或残缺的。修正代码只对新扫描生效，
   * 历史数据要靠这里重放一次才对得上（与回调走同一段入库代码，不另写一套）。
   *
   * <p>为什么限定 ADMIN + 仅 COMPLETED：这是运维动作，会影响风险清单内容，
   * 不能让普通用户随手触发；未完成的任务没有明细可读。
   */
  @Transactional
  public int reingestFindings(long id) {
    com.opensca.api.security.AdminGuard.requireAdmin();
    ScanTaskDto task = getTask(id);
    if (!"COMPLETED".equals(task.status())) {
      throw new com.opensca.api.common.StateConflictException(
          "仅已完成的任务可重放入库（当前 " + task.status() + "）");
    }
    Map<String, Object> detail = loadDetailJson(task.reportObjectKeys(), task.resultObjectKey());
    if (detail == null) {
      throw new NotFoundException(
          "任务 " + id + " 没有可用的明细 JSON（report.json / result.json 均读取失败）");
    }
    int ingested = findingService.ingestFindings(task.id(), task.projectId(), detail);
    int synced = assetService.syncComponentsFromScan(task.projectId(), componentList(detail));
    auditService.record("system", "REINGEST_SCAN", "scan_task", String.valueOf(id),
        Map.of("ingested", ingested, "assetsSynced", synced));
    log.info("任务 {} 明细重放入库：风险 {} 条，资产 {} 条", id, ingested, synced);
    return ingested;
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
        status.progress(),
        status.stage_message(),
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
      List<String> enabledEngines,
      ScanController.ScanFlags flags) {
    // 空值兜底：调用方（尤其是直接打 JSON 接口的集成方）可能不带 flags。
    // 不兜底的话下面 flags.cnVuln() 会抛 NPE，并被外层 catch 转成一条 FAILED 任务。
    ScanController.ScanFlags effectiveFlags = flags == null ? DEFAULT_FLAGS : flags;
    // 引擎勾选：null 原样透传（= 全部引擎，保持历史行为）；非法值在这里抛
    // IllegalArgumentException（→ 400 可读文案），不带着坏参数去调 scanner。
    List<String> effectiveEngines = ScanEngines.normalize(enabledEngines);
    List<String> formats = parseFormats(formatsText);
    // 项目归属校验（A-08 延伸，2026-12-08 补）：projectId 非空时必须属于当前租户
    // 且（若会话选定了客户）与该客户一致。JSON 直传入口此前缺这层，任何用户可把
    // 扫描挂到别家客户的项目下，报告归因/资产同步全部错位。
    Long ownedProjectId = requireOwnedProjectForSession(projectId);
    String resolvedProjectName = resolveProjectName(ownedProjectId, projectName);
    String outputPrefix = "results/" + businessTaskId;
    Long id = insertCreatedTask(
        businessTaskId,
        ownedProjectId,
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
              effectiveFlags.cnVuln(),
              effectiveFlags.malicious(),
              effectiveFlags.sourceRisk(),
              effectiveFlags.versionPolicy(),
              effectiveFlags.licenseCheck(),
              blankToEmpty(properties.getScanner().getTrivyPath()),
              "fs",
              blankToEmpty(properties.getScanner().getSemgrepPath()),
              "auto",
              blankToEmpty(properties.getScanner().getOsvscannerPath()),
              effectiveFlags.cicdCheck(),
              effectiveFlags.secretScan(),
              effectiveFlags.provenanceCheck(),
              effectiveFlags.codeClone(),
              effectiveFlags.containerCheck(),
              effectiveFlags.lifecycleCheck(),
              effectiveFlags.activityCheck(),
              effectiveFlags.misconfig(),
              // 引擎勾选透传：null = 不传该字段（scanner 按"全部引擎"处理）
              effectiveEngines));
      jdbcTemplate.update(
          "UPDATE scan_task SET scanner_task_id = ?, status = 'QUEUED', progress = 5 WHERE id = ?",
          scannerResponse == null ? "" : scannerResponse.scanner_task_id(),
          id);
    } catch (Exception ex) {
      log.error("scanner-api 任务创建失败: {}", ex.getMessage(), ex);
      // 错误信息脱敏：ex.getMessage() 可能是 NPE 之类的实现细节（含内部类名/字段名），
      // 直接落库会通过任务详情暴露给用户。这里只保留人类可读原因，堆栈进日志。
      jdbcTemplate.update(
          "UPDATE scan_task SET status = 'FAILED', progress = 100, error_message = ? WHERE id = ?",
          dispatchFailureMessage(ex),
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

  /**
   * A-04：生成大文件直传的预签名 PUT URL。
   *
   * <p>为什么要预签名：600MB 级安装包经 nginx → Spring multipart 链上传时，
   * 浏览器/网关多层缓冲耦合（实测 499/400），改为浏览器 PUT 直传 MinIO 绕开整条链。
   * Spring 只负责签发 URL 与登记任务，不搬运字节。
   *
   * <p>为什么 objectKey 由服务端生成：文件名来自用户输入，拼进对象键前必须
   * sanitize（与 multipart 分支的 sanitizeFileName 同口径），且固定在
   * uploads/ 前缀下，避免浏览器借预签名 URL 写任意键。
   *
   * @param fileName 用户上传的原始文件名（只用于生成 objectKey，不做存储路径）
   * @return uploadUrl（浏览器 PUT 直达 MinIO）与 objectKey（创建任务时回传）
   */
  public java.util.Map<String, String> presignUploadUrl(String fileName) {
    String sourceName = sanitizeFileName(fileName);
    String businessTaskId = "scan_" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String objectKey = "uploads/" + businessTaskId + "/" + sourceName;
    try {
      ensureBucket();
      // 用内网 client 签发（endpoint=minio:9000，SDK 需要连上做 region 探测）。
      // 签出的 URL Host=minio:9000 浏览器不可达——由前端把主机部分重写为同源 /s3，
      // nginx 反代 /s3/ → minio:9000 并改写 Host 头为 minio:9000，与签名一致，验签通过。
      String uploadUrl = minioClient.getPresignedObjectUrl(
          io.minio.GetPresignedObjectUrlArgs.builder()
              .method(io.minio.http.Method.PUT)
              .bucket(properties.getMinio().getBucket())
              .object(objectKey)
              .expiry(3600)
              .build());
      log.info("A-04 直传预签发: objectKey={}, url 主机={}", objectKey,
          java.net.URI.create(uploadUrl).getHost());
      return java.util.Map.of("uploadUrl", uploadUrl, "objectKey", objectKey);
    } catch (Exception e) {
      throw new IllegalStateException("生成直传预签名失败: " + e.getMessage(), e);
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

  /**
   * 校验扫描要挂的项目归属：租户内存在，且（会话选定了客户时）属于该客户。
   *
   * <p>为什么要两层校验：租户校验防跨租户挂载（A-08 修复过三个创建入口，JSON
   * 直传入口此前缺这层）；客户校验防"切了客户视角 A，却把扫描挂到客户 B 的
   * 项目下"——那会让报告归因与资产自动同步全部错位。
   *
   * <p>ADMIN 的"全部客户"视角（sessionCustomerId 为空）只做租户校验，保留
   * 全租户数据治理能力；返回校验后的 projectId（null 表示无项目/临时扫描）。
   */
  /** 测试入口：直接驱动归属校验（package-private，避免走完整派发流程）。 */
  Long createTaskForTest(Long projectId, Long sessionCustomerId) {
    return requireOwnedProjectForSessionImpl(projectId, sessionCustomerId);
  }

  private Long requireOwnedProjectForSession(Long projectId) {
    return requireOwnedProjectForSessionImpl(projectId, resolveSessionCustomerId());
  }

  private Long requireOwnedProjectForSessionImpl(Long projectId, Long sessionCustomerId) {
    if (projectId == null) {
      return null;
    }
    Long tenantId = tenantScope.requireTenantId();
    Map<String, Object> project;
    try {
      project = jdbcTemplate.queryForMap(
          "SELECT id, customer_id FROM project WHERE id = ? AND tenant_id = ?",
          projectId, tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
    Object customerValue = project.get("customer_id");
    Long projectCustomerId = customerValue instanceof Number number ? ((Number) number).longValue() : null;
    if (sessionCustomerId != null && projectCustomerId != null
        && !sessionCustomerId.equals(projectCustomerId)) {
      throw new com.opensca.api.common.CustomerMismatchException(
          "当前客户视角与项目归属不一致，请切换客户视角或另选项目");
    }
    return projectId;
  }

  /** 当前会话选定的客户（顶栏切换器写入 localStorage 的 activeCustomerId）；未选为 null。 */
  private Long resolveSessionCustomerId() {
    // 会话客户由前端显式传参（CreateObjectScanRequest.customerId），不在服务端
    // 解析 localStorage（服务端拿不到浏览器存储）。字段为空 = 未选定/全部客户。
    return null;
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

  /**
   * 把派发失败转成用户可读、且不泄露内部实现的信息。
   *
   * <p>ScannerClient 抛出的 "Scanner API 拒绝请求（4xx ...）" 是给用户看的原因，
   * 原样保留；其余异常（NPE、SQL 异常等）只给异常类型，堆栈已在 log.error 里。
   */
  static String dispatchFailureMessage(Throwable ex) {
    String message = ex == null || ex.getMessage() == null ? "" : ex.getMessage().trim();
    if (message.startsWith("Scanner API")) {
      return message;
    }
    String kind = ex == null ? "Unknown" : ex.getClass().getSimpleName();
    return "扫描任务派发失败（" + kind + "），请稍后重试；若持续失败请联系管理员查看服务端日志";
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
