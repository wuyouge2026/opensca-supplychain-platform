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
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.web.server.ResponseStatusException;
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
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.multipart.MultipartFile;

@Service
public class ScanService {
  private static final Logger log = LoggerFactory.getLogger(ScanService.class);

  /**
   * 每个项目同时运行的「仓库扫描」上限（口径 2，见 docs/decisions 决定 7）。
   *
   * <p>为什么给保守值：CI 多人推送会瞬时把扫描器打满，而仓库扫描比上传扫描更贵
   * （要 clone + 全量检测）。先用 2，按实测再调。
   */
  private static final long MAX_REPO_SCANS_PER_PROJECT = 2L;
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
    // A-06：上传扫描平台级并发配额——扫描 #90 实测单个 600MB 包可把 CPU 打满 25 分钟，
    // 无上限的并发上传会拖垮整机（原注释「手工发起不会瞬时并发」对单用户成立，对多用户不成立）
    requireUploadScanQuota();
    // A-08：入口验证项目归属（防跨租户挂载）
    requireOwnedProject(request.projectId());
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
        request.flags(),
        request.dastUrl(),
        request.dastPath(),
        "",
        "",
        false, // enableIast
        "", // iastPath
        "", // iastReportPath
        false, // enableFuzzing
        "", // fuzzingPath
        "", // fuzzingCorpusPath
        blankToDefault(request.scanScope(), "all")); // G-17：扫描范围
  }

  @Transactional
  /**
   * A-04：签发 MinIO 直传预签名 URL（PUT，15 分钟有效）。
   *
   * <p>为什么需要：multipart 通道要求大文件先过 nginx→Spring 才能落 MinIO，
   * 三层限制耦合（nginx body/proxy 超时/Spring multipart，扫描 #90 修了三处才通），
   * 且 Spring 侧落地临时盘再转存，磁盘峰值双份。直传后 Spring 只收 objectKey 登记，
   * 600MB 级安装包完全不经过应用进程。
   *
   * <p>安全边界：objectKey 前缀服务端生成（uploads/presigned/），路径不可控；
   * PUT 单方法 + 15 分钟过期，拿到 URL 也只能写这一个对象。
   */
  public Map<String, Object> presignUpload(String fileName) {
    String safeName = sanitizeFileName(fileName == null ? "upload.bin" : fileName);
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String objectKey = "uploads/presigned/" + businessTaskId + "/" + safeName;
    try {
      ensureBucket();
      String url = minioClient.getPresignedObjectUrl(
          io.minio.GetPresignedObjectUrlArgs.builder()
              .method(io.minio.http.Method.PUT)
              .bucket(properties.getMinio().getBucket())
              .object(objectKey)
              .expiry(15, java.util.concurrent.TimeUnit.MINUTES)
              .build());
      return Map.of(
          "uploadUrl", url,
          "objectKey", objectKey,
          "expiresInSeconds", 15 * 60);
    } catch (Exception e) {
      throw new IllegalArgumentException("签发直传 URL 失败: " + e.getMessage(), e);
    }
  }

  public ScanTaskDto createObjectTask(ScanController.CreateObjectScanRequest request) {
    // A-06：对象输入同样是上传扫描（CI/脚本通道），共用平台级配额
    requireUploadScanQuota();
    // A-08：入口验证项目归属（防跨租户挂载）
    requireOwnedProject(request.projectId());
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    ScanController.ScanFlags flags = request.flags() == null ? defaultScanFlags() : request.flags();
    return createAndDispatch(
        businessTaskId,
        request.projectId(),
        request.projectName(),
        request.inputObjectKey(),
        request.sourceObjectName(),
        request.formats(),
        request.reportTemplate(),
        request.enableAi(),
        flags,
        request.dastUrl(),
        request.dastPath(),
        "",
        "",
        request.enableIast(),
        request.iastPath(),
        request.iastReportPath(),
        request.enableFuzzing(),
        request.fuzzingPath(),
        request.fuzzingCorpusPath(),
        // G-17：扫描范围（缺省 all，保持历史行为）
        blankToDefault(request.scanScope(), "all"));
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
    // 进度口径（修复 D5/D6）：
    //   1) 终态一律 100，避免出现 COMPLETED 但 progress≠100；
    //   2) 扫描器上报了 progress 就用它（夹在 1..99），否则退回按状态推断。
    // 为什么要显式收口：扫描是分钟级任务，只靠终端回调时界面上全程只能看到「排队中」，
    // 用户无法区分「正在扫描」与「已中断」（后者见 D1 的回收任务）。
    Integer reported = request.progress();
    int progress = "COMPLETED".equals(status) || "FAILED".equals(status) || "CANCELLED".equals(status)
        ? 100
        : (reported == null ? progressFor(status) : Math.max(1, Math.min(99, reported)));
    // 阶段文字（扫描引擎按真实阶段上报）并入 summary_json.stageMessage，供详情页进度条旁展示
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

      // 复测收口：本任务若由「发起复测」派发，扫描完成后自动与基线比对并更新状态。
      //
      // 为什么放在「事务提交后」而不是就地调用：复测比对与扫描结果入库共用同一个事务，
      // 比对那边任何 SQL 出错都会把事务标成 rollback-only——就地 try/catch 挡不住这个标记，
      // 结果就是 finding/SBOM 全部回滚、回调 500（本轮真实环境就是这么挂的：比对 SQL 列名写错，
      // 325 条发现一条没入库）。放到 afterCommit 后，它跑在自己的事务里，出错只影响复测状态。
      // 另一个原因：比对的是本次刚写入的 findings，必须等它们提交后才能被另一条连接看到。
      scheduleAfterCommit(
          () -> {
            // 仓库扫描（CI/PR 触发）：先为“上次同仓库同分支”的未关闭发现登记复测，再统一比对收口。
            // 顺序不能反——resolve 只处理“已登记的待复测”。
            try {
              autoBindRetestsForRepoScan(task);
            } catch (Exception ex) {
              log.warn("仓库扫描自动复测登记失败（不影响扫描结果入库）: {}", ex.getMessage());
            }
            findingService.resolveRetestsForScan(task.id());
          },
          "复测比对",
          task.id());
    } else if ("FAILED".equals(status) || "CANCELLED".equals(status)) {
      // 复测扫描自己失败/被取消：把等它的复测记录标为失败并还原人工判定，
      // 不能让 finding 永远停在「复测中」。
      scheduleAfterCommit(
          () -> findingService.failRetestsForScan(task.id(), blankToEmpty(request.error())),
          "复测失败收口",
          task.id());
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
        // 轮询兼容路径：把扫描器上报的进度一并带入，保证「进行中」的状态与进度能被写库（D5）
        status.progress(),
        status.stage_message(),
        status.summary(),
        status.result_object_key(),
        status.report_object_keys(),
        status.error()));
    return getTask(id);
  }

  /**
   * JSON 创建接口的默认开关：与 multipart 接口的 defaultValue 保持一致（规则级开、引擎级关）。
   *
   * <p>为什么必须显式兑底：JSON 体里可以不传 flags，Jackson 会把它映射成 null，下游
   * persistDispatchConfig 直接 NPE → 500（实测）。原先只有 multipart 接口带默认值。
   */
  private static ScanController.ScanFlags defaultScanFlags() {
    return new ScanController.ScanFlags(
        true, true, true, true, true, false, false, false, false, false, false, false, false);
  }

  /**
   * 按代码仓库创建扫描。
   *
   * <p>为什么需要：CI/PR 触发时平台本地没有制品，但扫描结果必须回流平台
   * （风险中心/报告/门禁/自动复测才看得到）。平台不拿代码，只下仓库地址，
   * 由扫描器 clone 并走与手动扫描完全相同的流程（含回调）。
   */
  @Transactional
  public ScanTaskDto createRepoTask(ScanController.CreateRepoScanRequest request) {
    if (request.repoUrl() == null || request.repoUrl().isBlank()) {
      throw new IllegalArgumentException("repoUrl 不能为空");
    }
    // 口径 1（决定 7）：仓库扫描的结果会进风险中心与报告，归属错了等于把 A 团队的风险算到 B 团队，
    // 因此必须显式指定项目，不接受“落到默认租户”。
    if (request.projectId() == null) {
      throw new IllegalArgumentException("仓库扫描必须指定 projectId（结果要归属到具体项目）");
    }
    requireRepoScanQuota(request.projectId());
    // A-08：入口验证项目归属（防跨租户挂载）
    requireOwnedProject(request.projectId());
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    ScanController.ScanFlags flags = request.flags() == null ? defaultScanFlags() : request.flags();
    ScanTaskDto task =
        createAndDispatch(
            businessTaskId,
            request.projectId(),
            request.projectName(),
            "", // 没有上传制品：扫描器按 repoUrl clone
            request.repoUrl(),
            request.formats(),
            request.reportTemplate(),
            request.enableAi(),
            flags,
            request.dastUrl(),
            request.dastPath(),
            request.repoUrl(),
            request.repoBranch(),
            request.enableIast(),
            request.iastPath(),
            request.iastReportPath(),
            request.enableFuzzing(),
            request.fuzzingPath(),
            request.fuzzingCorpusPath(),
            "all"); // G-17：仓库扫描范围固定全量（boundary：仓库形态不支持 direct_only，待依赖图入口开放后放开）
    markPreviewIfNeeded(task, request);
    return task;
  }

  /** 口径 2b（A-06）：平台级上传扫描并发上限。有意的全局口径：保护的是整机 CPU/内存，不是某个项目。 */
  private static final long MAX_UPLOAD_SCANS_RUNNING = 3L;

  private void requireUploadScanQuota() {
    Long running = jdbcTemplate.queryForObject(
        """
        /* tenant-scope: intentional-global (A-06 平台级资源护栏，统计全部租户的运行中上传扫描) */
        SELECT COUNT(*) FROM scan_task
        WHERE status IN ('QUEUED', 'RUNNING')
          AND JSON_UNQUOTE(JSON_EXTRACT(dispatch_json, '$.repoUrl')) IS NULL
        """,
        Long.class);
    if (running != null && running >= MAX_UPLOAD_SCANS_RUNNING) {
      throw new ResponseStatusException(
          HttpStatus.TOO_MANY_REQUESTS,
          "平台正在运行的上传扫描已达上限 " + MAX_UPLOAD_SCANS_RUNNING + "，请稍后重试");
    }
  }

  /**
   * 口径 2（决定 7）：每个项目的仓库扫描并发上限。
   *
   * <p>注意只统计“仓库扫描”（dispatch_json 里有 repoUrl）；上传扫描走口径 2b 的平台级配额。
   */
  private void requireRepoScanQuota(Long projectId) {
    Long running = jdbcTemplate.queryForObject(
        """
        SELECT COUNT(*) FROM scan_task
        WHERE project_id = ? AND status IN ('QUEUED', 'RUNNING')
          AND JSON_UNQUOTE(JSON_EXTRACT(dispatch_json, '$.repoUrl')) IS NOT NULL
        """,
        Long.class,
        projectId);
    if (running != null && running >= MAX_REPO_SCANS_PER_PROJECT) {
      throw new ResponseStatusException(
          HttpStatus.TOO_MANY_REQUESTS,
          "该项目正在运行的仓库扫描已达上限 " + MAX_REPO_SCANS_PER_PROJECT + "，请稍后重试");
    }
  }

  /**
   * 口径 3（决定 7）：PR 分支的扫描标为“预览”，默认不计入风险统计与列表。
   *
   * <p>为什么由调用方显式指定而不是猜默认分支：平台不知道目标仓库的默认分支是什么，
   * 猜错会把“主干扫描”当预览藏起来（更危险的错）。CI 侧知道事件类型，由它传 preview。
   * 标记存在 dispatch_json 里（不动表结构）；读取侧的过滤见 FindingService。
   */
  private void markPreviewIfNeeded(ScanTaskDto task, ScanController.CreateRepoScanRequest request) {
    if (!Boolean.TRUE.equals(request.preview())) {
      return;
    }
    jdbcTemplate.update(
        "UPDATE scan_task SET dispatch_json = JSON_SET(COALESCE(dispatch_json, JSON_OBJECT()), '$.preview', true) WHERE id = ?",
        task.id());
    log.info("仓库扫描已标记为预览（PR 分支，不计入风险统计）: task={} branch={}", task.id(), request.repoBranch());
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
      ScanController.ScanFlags flags,
      String dastUrl,
      String dastPath,
      String repoUrl,
      String repoBranch,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      String scanScope) {
    List<String> formats = parseFormats(formatsText);
    String resolvedProjectName = resolveProjectName(projectId, projectName);
    // G-07（CI/API 集成）：仅传 projectName 的调用方此前落 project_id=NULL 孤儿任务，
    // 报告/发现按租户 join 不可见（实测 /api/reports 返回空）。按 (租户, 项目名) 自动建项或幂等复用。
    Long resolvedProjectId = resolveOrCreateProject(projectId, resolvedProjectName);
    String outputPrefix = "results/" + businessTaskId;
    Long id = insertCreatedTask(
        businessTaskId,
        resolvedProjectId,
        resolvedProjectName,
        inputObjectKey,
        outputPrefix,
        blankToEmpty(sourceObjectName),
        formats);

    // 引擎开关与报告模板落库：复测据此复用原任务的引擎配置（见 persistDispatchConfig）
    persistDispatchConfig(
        id,
        reportTemplate,
        enableAi,
        flags,
        dastUrl,
        dastPath,
        repoUrl,
        repoBranch,
        enableIast,
        iastPath,
        iastReportPath,
        enableFuzzing,
        fuzzingPath,
        fuzzingCorpusPath,
        blankToDefault(scanScope, "all"));

    try {
      // 全局 AI 配置作为默认值来源（管理员在「AI 大模型配置」中维护）；
      // 单次扫描未显式提供的参数由此回填，使全局配置真正生效。
      Map<String, Object> aiConfig = aiConfigService.effectiveConfig();
      // AI 检测只在「开关打开 **且** 明确配置了模型路径」时才下发。
      // 旧实现默认值写的是 "/models/fine-tuned"，而该路径实际是基础模型
      // （BertForMaskedLM，没有分类头）的别名：扫描看上去“开了 AI”，运行时却因模型未微调
      // 直接放弃判定——用户只看到一个 0 条，分不清“没查”与“没问题”。
      // 宁可如实判为「未启用」（扫描结果里会写明），也不拿不可能生效的模型冒充已启用。
      String configuredModelPath = asText(aiConfig.get("ai_model_path"), "");
      boolean aiEnabled =
          (enableAi || asBoolean(aiConfig.get("ai_enabled"))) && !configuredModelPath.isBlank();
      String aiModelPath = aiEnabled ? configuredModelPath : "";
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
              flags.activityCheck(),
              // 动态测试接入通道：web 早已按 dast_url/dast_path 提交，而 Java 侧此前没有这两个字段，
              // 请求被静默丢弃 → DAST/IAST/模糊测试永远跑不起来（扫描器与 web 两侧其实都已支持）
              blankToEmpty(dastUrl),
              blankToEmpty(dastPath),
              // 仓库来源（CI/PR 触发时为空）——扫描器按 repo_url 优先 clone，结果照常回调本服务
              blankToEmpty(repoUrl),
              blankToEmpty(repoBranch),
              // IAST / 模糊测试通道：web 早已提交，而 Java 侧此前没有这些字段 → 被静默丢弃
              enableIast,
              blankToEmpty(iastPath),
              blankToEmpty(iastReportPath),
              enableFuzzing,
              blankToEmpty(fuzzingPath),
              blankToEmpty(fuzzingCorpusPath),
              // G-02：休眠引擎供给（镜像内已安装制品；为空则引擎关闭，向后兼容）
              blankToEmpty(properties.getScanner().getDepreachPath()),
              blankToEmpty(properties.getScanner().getZizmorPath()),
              blankToEmpty(properties.getScanner().getJellyPath()),
              "",
              blankToEmpty(properties.getScanner().getFingerprintDbPath()),
              // G-14：IaC/镜像配置合规开关
              flags.misconfigCheck(),
              // G-17：扫描范围
              blankToDefault(scanScope, "all")));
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

  /**
   * 按原扫描任务的引擎配置派发一次复测扫描。
   *
   * <p>为什么要“复用原任务配置”而不是重新跑一遍默认扫描：复测的结论是
   * “这条问题还在不在”，它只在两次扫描的引擎集合一致时才成立。默认开关重扫可能少开了
   * 某个检测器，于是“没检出”被当成“已修复”——这是复测最危险的假阴性。
   *
   * <p>历史任务（V16 之前）没有 dispatch_json，此时按“全部检测器开启”重扫：多余的检测器
   * 只会多出无关发现，不影响本条问题的判定，但能保证“没检出”不是因为漏开了引擎。
   *
   * @return 新任务 + 是否复用了原任务记录的引擎开关（供调用方写入可读的复测备注）
   */
  @Transactional
  public RetestDispatch createRetestTask(long sourceTaskId) {
    RetestSource source = loadRetestSource(sourceTaskId);
    if (!isFinished(source.status())) {
      throw new IllegalArgumentException(
          "原扫描任务尚未结束，无法发起复测：" + source.status());
    }
    Map<String, Object> dispatch = source.dispatchJson() == null || source.dispatchJson().isBlank()
        ? Map.of()
        : json.readMap(source.dispatchJson());
    String retestRepoUrl = asText(dispatch.get("repoUrl"), "");
    boolean hasObjectInput = source.inputObjectKey() != null && !source.inputObjectKey().isBlank();
    // 仓库扫描没有制品 key，但有 repoUrl：两者任一即可复用复测
    if (!hasObjectInput && retestRepoUrl.isBlank()) {
      throw new IllegalArgumentException("原扫描任务没有可复用的输入制品，无法自动复测");
    }
    boolean configRecorded = !asMap(dispatch.get("detectors")).isEmpty();

    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    ScanTaskDto task = createAndDispatch(
        businessTaskId,
        source.projectId(),
        source.projectName(),
        source.inputObjectKey(),
        source.sourceObjectName(),
        String.join(",", source.formats()),
        asText(dispatch.get("reportTemplate"), "default"),
        asBoolean(dispatch.get("enableAi")),
        dispatchFlags(dispatch),
        asText(dispatch.get("dastUrl"), ""),
        asText(dispatch.get("dastPath"), ""),
        retestRepoUrl,
        asText(dispatch.get("repoBranch"), ""),
        // 复测沿用原任务的动态测试配置（不再让用户重新填）
        asBoolean(dispatch.get("enableIast")),
        asText(dispatch.get("iastPath"), ""),
        asText(dispatch.get("iastReportPath"), ""),
        asBoolean(dispatch.get("enableFuzzing")),
        asText(dispatch.get("fuzzingPath"), ""),
        asText(dispatch.get("fuzzingCorpusPath"), ""),
        // G-17：复测沿用原任务扫描范围
        asText(dispatch.get("scanScope"), "all"));
    return new RetestDispatch(task, configRecorded);
  }

  /** 复测派发结果：新任务 + 是否复用了原任务记录的引擎开关。 */
  /**
   * 仓库扫描完成后，自动为「上一次同仓库同分支扫描」里未关闭的发现登记复测。
   *
   * <p>只对**仓库扫描**生效：这是 CI/PR 触发的扫描，天然构成“改动前后的两次扫描”；
   * 手动上传的扫描没有稳定的仓库+分支身份，自动复测会张冠李戴。
   * 只登记不派发（见 {@code FindingService.bindRetestsToScan}），由既有的
   * {@code resolveRetestsForScan} 统一比对收口。
   *
   * @return 实际登记的条数
   */
  private int autoBindRetestsForRepoScan(ScanTaskDto task) {
    String repoUrl = dispatchFieldOf(task.id(), "repoUrl");
    if (repoUrl.isBlank()) {
      return 0;
    }
    String repoBranch = dispatchFieldOf(task.id(), "repoBranch");
    List<Long> previous = jdbcTemplate.query(
        """
        SELECT id FROM scan_task
        WHERE project_id = ? AND id < ? AND status = 'COMPLETED'
          AND JSON_UNQUOTE(JSON_EXTRACT(dispatch_json, '$.repoUrl')) = ?
          AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(dispatch_json, '$.repoBranch')), '') = ?
        ORDER BY id DESC LIMIT 1
        """,
        (rs, rowNum) -> rs.getLong(1),
        task.projectId(),
        task.id(),
        repoUrl,
        repoBranch);
    if (previous.isEmpty()) {
      return 0;
    }
    long baselineTaskId = previous.get(0);
    List<Long> findingIds = jdbcTemplate.query(
        "SELECT id FROM finding WHERE scan_task_id = ? AND LOWER(status) NOT IN ('fixed', 'closed')",
        (rs, rowNum) -> rs.getLong(1),
        baselineTaskId);
    int bound =
        findingService.bindRetestsToScan(
            findingIds, task.id(), "CI 自动复测（同仓库同分支，基线任务 #" + baselineTaskId + "）");
    if (bound > 0) {
      log.info("仓库扫描自动复测已登记 {} 条（基线 #{} → 本次 #{}）", bound, baselineTaskId, task.id());
    }
    return bound;
  }

  /** 读 scan_task.dispatch_json 里的字段值（仓库扫描的 repoUrl/repoBranch 存在这里）。 */
  private String dispatchFieldOf(long scanTaskId, String field) {
    List<String> values = jdbcTemplate.query(
        "SELECT COALESCE(JSON_UNQUOTE(JSON_EXTRACT(dispatch_json, ?)), '') FROM scan_task WHERE id = ?",
        (rs, rowNum) -> rs.getString(1),
        "$." + field,
        scanTaskId);
    return values.isEmpty() ? "" : blankToEmpty(values.get(0));
  }

  public record RetestDispatch(ScanTaskDto task, boolean configRecorded) {}

  /** 复测输入：只取重扫必需且可复用的事实。 */
  private record RetestSource(
      Long projectId,
      String projectName,
      String inputObjectKey,
      String sourceObjectName,
      List<String> formats,
      String dispatchJson,
      String status) {}

  private boolean isFinished(String status) {
    return "COMPLETED".equals(status) || "FAILED".equals(status) || "CANCELLED".equals(status);
  }

  private RetestSource loadRetestSource(long sourceTaskId) {
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT project_id, project_name, input_object_key, source_object_name, formats_json,
                 dispatch_json, status
          FROM scan_task
          WHERE id = ? AND tenant_id = ?
          """,
          (rs, rowNum) -> new RetestSource(
              nullableLong(rs, "project_id"),
              rs.getString("project_name"),
              rs.getString("input_object_key"),
              rs.getString("source_object_name"),
              json.readStringList(rs.getString("formats_json")),
              rs.getString("dispatch_json"),
              rs.getString("status")),
          sourceTaskId,
          tenantScope.requireTenantId());
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + sourceTaskId);
    }
  }

  /**
   * 记录本次实际派发给 scanner 的引擎开关与报告模板。
   *
   * <p>**不写任何密钥**：llm_api_key / endpoint / 模型路径每次派发时从全局 AI 配置重新解析。
   */
  private void persistDispatchConfig(
      Long taskId,
      String reportTemplate,
      boolean enableAi,
      ScanController.ScanFlags flags,
      String dastUrl,
      String dastPath,
      String repoUrl,
      String repoBranch,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      String scanScope) {
    Map<String, Object> detectors = new LinkedHashMap<>();
    detectors.put("cnVuln", flags.cnVuln());
    detectors.put("malicious", flags.malicious());
    detectors.put("sourceRisk", flags.sourceRisk());
    detectors.put("versionPolicy", flags.versionPolicy());
    detectors.put("licenseCheck", flags.licenseCheck());
    detectors.put("secretScan", flags.secretScan());
    detectors.put("provenanceCheck", flags.provenanceCheck());
    detectors.put("codeClone", flags.codeClone());
    detectors.put("containerCheck", flags.containerCheck());
    detectors.put("lifecycleCheck", flags.lifecycleCheck());
    detectors.put("activityCheck", flags.activityCheck());
    detectors.put("cicdCheck", flags.cicdCheck());
    Map<String, Object> config = new LinkedHashMap<>();
    config.put("reportTemplate", blankToDefault(reportTemplate, "default"));
    config.put("enableAi", enableAi);
    config.put("detectors", detectors);
    // 动态测试参数也落库：否则复测会静默丢掉 DAST（“复测通过”于是变得不可信）
    // R-20：空可选字段不落库（dispatch_json 每任务都写，空串累积无意义）；
    // 复测还原侧全部走 asText(dispatch.get(...), "") 默认值，缺失键语义不变
    if (!blankToEmpty(dastUrl).isEmpty()) {
      config.put("dastUrl", dastUrl);
    }
    if (!blankToEmpty(dastPath).isEmpty()) {
      config.put("dastPath", dastPath);
    }
    // 仓库来源也落库：复测据此复用，否则仓库扫描的复测会被误判为“没有可复用输入”
    if (!blankToEmpty(repoUrl).isEmpty()) {
      config.put("repoUrl", repoUrl);
    }
    if (!blankToEmpty(repoBranch).isEmpty()) {
      config.put("repoBranch", repoBranch);
    }
    // 动态测试通道（DAST/IAST/模糊测试）一并落库：复测据此复用，否则复测会静默丢掉这些开关
    if (enableIast) {
      config.put("enableIast", true);
    }
    if (!blankToEmpty(iastPath).isEmpty()) {
      config.put("iastPath", iastPath);
    }
    if (!blankToEmpty(iastReportPath).isEmpty()) {
      config.put("iastReportPath", iastReportPath);
    }
    if (enableFuzzing) {
      config.put("enableFuzzing", true);
    }
    if (!blankToEmpty(fuzzingPath).isEmpty()) {
      config.put("fuzzingPath", fuzzingPath);
    }
    if (!blankToEmpty(fuzzingCorpusPath).isEmpty()) {
      config.put("fuzzingCorpusPath", fuzzingCorpusPath);
    }
    // G-17：扫描范围落库，复测沿用（非 all 才写，缺省键按 all 处理）
    if (!"all".equals(blankToDefault(scanScope, "all"))) {
      config.put("scanScope", scanScope);
    }
    jdbcTemplate.update(
        "UPDATE scan_task SET dispatch_json = CAST(? AS JSON) WHERE id = ?",
        json.write(config),
        taskId);
  }

  /** 从落库的派发配置还原引擎开关；缺失时按全部开启（见 createRetestTask 注释）。 */
  private ScanController.ScanFlags dispatchFlags(Map<String, Object> dispatch) {
    Map<String, Object> detectors = asMap(dispatch.get("detectors"));
    if (detectors.isEmpty()) {
      return new ScanController.ScanFlags(
          true, true, true, true, true, true, true, true, true, true, true, true, true);
    }
    return new ScanController.ScanFlags(
        asBoolean(detectors.get("cnVuln")),
        asBoolean(detectors.get("malicious")),
        asBoolean(detectors.get("sourceRisk")),
        asBoolean(detectors.get("versionPolicy")),
        asBoolean(detectors.get("licenseCheck")),
        asBoolean(detectors.get("secretScan")),
        asBoolean(detectors.get("provenanceCheck")),
        asBoolean(detectors.get("codeClone")),
        asBoolean(detectors.get("containerCheck")),
        asBoolean(detectors.get("lifecycleCheck")),
        asBoolean(detectors.get("activityCheck")),
        asBoolean(detectors.get("cicdCheck")),
        // G-14：配置合规开关随派发配置持久化/还原（旧任务缺省关闭，保持历史行为）
        asBoolean(detectors.get("misconfigCheck")));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> asMap(Object value) {
    return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
  }

  /**
   * 把与扫描结果入库无关的收口动作放到事务提交后执行。
   *
   * <p>为什么不就地调用：同一事务里任何 SQL 出错会把事务标成 rollback-only，就地 try/catch
   * 挡不住这个标记，会把扫描结果一起回滚（现场事故：比对 SQL 列名写错，325 条发现全部回滚）。
   * 也不在提交前开 REQUIRES_NEW——那样看不到本事务刚写入的 findings。
   */
  private void scheduleAfterCommit(Runnable action, String what, long scanTaskId) {
    if (TransactionSynchronizationManager.isSynchronizationActive()) {
      TransactionSynchronizationManager.registerSynchronization(
          new TransactionSynchronization() {
            @Override
            public void afterCommit() {
              runQuietly(action, what, scanTaskId);
            }
          });
    } else {
      runQuietly(action, what, scanTaskId);
    }
  }

  private void runQuietly(Runnable action, String what, long scanTaskId) {
    try {
      action.run();
    } catch (Exception ex) {
      log.error("{}失败（不影响扫描结果入库）: scanTaskId={} {}", what, scanTaskId, ex.getMessage(), ex);
    }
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

  /**
   * A-08：项目归属校验（fail-closed）。
   *
   * <p>背景：resolveOrCreateProject 对非 null 的 projectId 直接放行，从未校验
   * 该项目是否属于当前租户——任何登录用户都可以把扫描挂到别的租户项目下
n   * （结果对对方可见，历史扫描的 prev/next 导航也随之泄露）。
   * 本方法在三个创建入口（multipart / 对象输入 / 仓库）强制校验：项目不存在
   * 或不属于当前租户时一律 404（不区分，避免项目存在性探测）。
   *
   * @return 原样返回 projectId（已验证归属）
   */
  private Long requireOwnedProject(Long projectId) {
    if (projectId == null) {
      return null;
    }
    Long tenantId = tenantScope.requireTenantId();
    Integer owned = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
        Integer.class, projectId, tenantId);
    if (owned == null || owned == 0) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
    return projectId;
  }

  /**
   * G-07：projectId 缺省时按 (当前租户, 项目名) 幂等建项/复用。
   *
   * <p>为什么必须做：CI/仓库扫描调用方通常没有预建项目；此前任务直接落
   * project_id=NULL，而报告与发现的可见性按 project.tenant_id 关联，孤儿任务
   * 的产物对任何租户都不可见。同名已存在则复用，避免 CI 反复创建同名项目。
   *
   * @return 解析后的 projectId（两者都无法确定时返回 null，保持旧行为）
   */
  private Long resolveOrCreateProject(Long projectId, String projectName) {
    if (projectId != null) {
      return projectId;
    }
    final String name = projectName == null ? "" : projectName.trim();
    if (name.isEmpty()) {
      return null;
    }
    Long tenantId = tenantScope.requireTenantId();
    List<Long> existing = jdbcTemplate.queryForList(
        "SELECT id FROM project WHERE tenant_id = ? AND name = ? ORDER BY id DESC LIMIT 1",
        Long.class, tenantId, name);
    if (!existing.isEmpty()) {
      return existing.get(0);
    }
    // code 全库唯一：auto- 前缀 + 名字安全化 + 短随机，避免 CI 重名冲突
    String slug = name.replaceAll("[^0-9A-Za-z\\u4e00-\\u9fa5]+", "-");
    String rawCode = ("auto-" + slug + "-" + UUID.randomUUID().toString().substring(0, 8))
        .replaceAll("^-+", "").toLowerCase(Locale.ROOT);
    final String code = rawCode.length() > 100 ? rawCode.substring(0, 100) : rawCode;
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          "INSERT INTO project (tenant_id, workspace_id, name, code, supplier_name, owner, description) "
              + "VALUES (?, NULL, ?, ?, '', '', ?)",
          new String[] {"id"});
      ps.setObject(1, tenantId);
      ps.setString(2, name);
      ps.setString(3, code);
      ps.setString(4, "由扫描任务自动创建（CI/API 集成）");
      return ps;
    }, keyHolder);
    long created = keyHolder.getKey().longValue();
    auditService.record("system", "AUTO_CREATE_PROJECT", "project", String.valueOf(created),
        Map.of("name", name, "reason", "scan-without-projectId"));
    return created;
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