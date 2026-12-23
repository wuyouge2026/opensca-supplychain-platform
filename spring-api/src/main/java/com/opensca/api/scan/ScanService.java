package com.opensca.api.scan;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantContext;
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
import org.springframework.http.HttpStatus;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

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

  /**
   * 每个项目同时运行的「仓库扫描」上限（口径 2，见 docs/decisions 决定 7）。
   *
   * <p>为什么给保守值：CI 多人推送会瞬时把扫描器打满，而仓库扫描比上传扫描更贵
   * （要 clone + 全量检测）。先用 2，按实测再调。
   */
  private static final long MAX_REPO_SCANS_PER_PROJECT = 2L;

  /** 口径 2b（A-06）：平台级上传扫描并发上限。保护的是整机 CPU/内存，不是某个项目。 */
  private static final long MAX_UPLOAD_SCANS_RUNNING = 3L;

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
  /** 回调明细入库段 REQUIRES_NEW 隔离用（评审 C1）；直调入口经显式构造时由重载缺省补齐。 */
  private final PlatformTransactionManager transactionManager;

  /** 兼容既有调用方/单测：缺省事务管理器——无事务基建环境下入库段退化为无事务直跑。 */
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
    this(jdbcTemplate, json, scannerClient, minioClient, properties, findingService,
        auditService, tenantScope, aiConfigService, assetService, null);
  }

  /**
   * Spring 生产上下文的唯一注入入口（评审回归修复）：多公共构造器时组件扫描要求显式
   * {@code @Autowired} 才能解析（否则回退 getDefaultConstructor 失败，应用启动即
   * BeanCreationException）。10 参兼容构造器供纯单测直调（无事务基建退化直跑），
   * 委托本构造器传 null——与 FindingService/AuditService 的兼容形态同款。
   */
  @org.springframework.beans.factory.annotation.Autowired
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
      AssetService assetService,
      PlatformTransactionManager transactionManager) {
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
    this.transactionManager = transactionManager;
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
    Long sessionCustomerId = TenantContext.customerId();
    StringBuilder sql = new StringBuilder("""
        SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
               output_prefix, source_object_name, formats_json, status, progress, summary_json,
               result_object_key, report_object_keys_json, error_message, created_at, updated_at
        FROM scan_task
        WHERE tenant_id = ?
        """);
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    if (sessionCustomerId != null) {
      sql.append(" AND customer_id = ?");
      params.add(sessionCustomerId);
    }
    sql.append(" ORDER BY id DESC");
    if (limit != null && limit > 0) {
      sql.append(" LIMIT ? OFFSET ?");
      params.add(Math.min(limit, 500));
      params.add(offset == null || offset < 0 ? 0 : offset);
    }
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  public ScanTaskDto getTask(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String sql = """
        SELECT id, business_task_id, project_id, project_name, scanner_task_id, input_object_key,
               output_prefix, source_object_name, formats_json, status, progress, summary_json,
               result_object_key, report_object_keys_json, error_message, created_at, updated_at
        FROM scan_task
        WHERE id = ? AND tenant_id = ?
        """ + (sessionCustomerId == null ? "" : " AND customer_id = ?");
    List<Object> params = new ArrayList<>(List.of(id, tenantId));
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject(sql, mapper(), params.toArray());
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
    // A-06：上传扫描平台级并发配额——单个 600MB 包可把 CPU 打满 25 分钟，
    // 无上限的并发上传会拖垮整机。
    requireUploadScanQuota();
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String sourceName = sanitizeFileName(file.getOriginalFilename());
    String inputObjectKey = "uploads/" + businessTaskId + "/" + sourceName;
    String artifactSha256 = uploadToMinio(file, inputObjectKey);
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
        request.flags(),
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
        blankToDefault(request.scanScope(), "all"),
        // 断链修复（2026-12-17）：multipart 入口的自定义规则目录透传（空值兜底为空串）
        blankToEmpty(request.customRulesPath()),
        "upload",
        artifactSha256);
  }

  @Transactional
  public ScanTaskDto createObjectTask(ScanController.CreateObjectScanRequest request) {
    // A-06：对象输入同样是上传扫描（CI/脚本通道），共用平台级配额
    requireUploadScanQuota();
    // 「选择已上传制品」（方案 A）：前端拿到的是最近上传列表里的 objectKey，对象可能已被
    // 存储生命周期策略回收。扫描器侧拿到不存在的对象只会落一条 FAILED 任务（用户要在
    // 详情页翻错误信息才知道原因），这里提前 stat 一次 MinIO（单次请求，非列表逐行校验），
    // 缺失直接 400 可读文案——前端据此清除选中并回退到重新上传。
    requireUploadObjectExists(request.inputObjectKey());
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    // 直传登记：平台本地没有字节，读一次桶把 SHA-256 留档（V38）。对象读取失败
    // 不阻断登记——哈希留 null，阶段 7 门禁可惰性补算（ensureArtifactSha256）。
    String artifactSha256 = sha256OfObject(
        properties.getMinio().getBucket(), request.inputObjectKey());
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
        request.flags(),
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
        blankToDefault(request.scanScope(), "all"),
        // 断链修复（2026-12-17）：JSON 入口的自定义规则目录透传（空值兜底为空串）
        blankToEmpty(request.customRulesPath()),
        "artifact",
        artifactSha256);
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
    requireOwnedProjectForSession(request.projectId());
    String businessTaskId = "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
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
            request.enabledEngines(),
            request.flags(),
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
            // G-17：仓库扫描范围默认全量（boundary：仓库形态不支持 direct_only）
            blankToDefault(request.scanScope(), "all"),
            "", // 按仓库扫描暂不带自定义规则目录（v1：Copilot scan.create.upload/repo 通道不接入）
            "repo",
            null); // 仓库扫描没有平台经手的制品，无哈希可留档（V38 口径）
    markPreviewIfNeeded(task, request);
    return task;
  }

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
    // finding_retest 有两个关联：finding_id（本任务发现）与 scan_task_id（复测任务持有，V1 外键
    // RESTRICT）。只按 finding_id 删会漏掉“复测任务自己名下”的记录，删除时触发 1451 外键错误。
    jdbcTemplate.update(
        "DELETE FROM finding_retest WHERE finding_id IN (SELECT id FROM finding WHERE scan_task_id = ?) OR scan_task_id = ?",
        id, id);
    jdbcTemplate.update(
        "DELETE FROM finding_review WHERE finding_id IN (SELECT id FROM finding WHERE scan_task_id = ?)", id);
    jdbcTemplate.update("DELETE FROM finding WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM report WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM sbom_record WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM scan_result WHERE scan_task_id = ?", id);
    jdbcTemplate.update(
        "DELETE FROM checklist_assessment_scan WHERE scan_task_id = ?", id);
    // 拓扑表无外键但按 scan_task_id 归属；不删会残留旧拓扑（GraphService 取 MAX(scan_task_id)）。
    jdbcTemplate.update("DELETE FROM component_edge WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM component_node WHERE scan_task_id = ?", id);
    jdbcTemplate.update("DELETE FROM scan_task WHERE id = ?", id);
    auditService.record("system", "DELETE_SCAN", "scan_task", String.valueOf(id),
        Map.of("status", status, "projectName", task.projectName()));
  }

  @Transactional
  public void applyCallback(ScannerCallbackController.ScannerCallbackRequest request) {
    ScanTaskDto task = getByBusinessTaskId(request.businessTaskId());
    String status = normalizeScannerStatus(request.status());
    // 终态保护：已完成/失败/已取消的任务不再接受不同状态的迟到/乱序回调。
    // 背景：进度回调在扫描器侧按事件异步 POST，可能晚于 COMPLETED 到达；无保护时会把
    // COMPLETED 改回 RUNNING 并清空 result/report 键（或把 CANCELLED 复活并入库）。
    String existingStatus = task.status() == null ? "" : task.status().trim().toUpperCase(Locale.ROOT);
    // 幂等保护：任务已处于终态时忽略所有迟到/重复回调（含同状态重复 COMPLETED），
    // 避免重复触加入库/复测比对；失败后的人工重放走 POST /api/scans/{id}/reingest。
    if (isTerminalStatus(existingStatus)) {
      if (!existingStatus.equals(status)) {
        log.info("忽略终态任务的乱序回调: task={} existing={} incoming={}",
            task.id(), existingStatus, status);
      } else {
        log.info("忽略终态任务的重复回调: task={} status={}", task.id(), status);
      }
      return;
    }
    // 阶段进度：扫描服务显式上报的 progress 优先于状态阶梯值（RUNNING 期间不再恒为 50）；
    // 阶段文字并入 summary_json.stageMessage，供详情页进度条旁展示。
    int progress = request.progress() != null ? request.progress() : progressFor(status);
    // 进度单调：RUNNING 期间不允许被迟到的小进度值回退
    if ("RUNNING".equals(status) && progress < task.progress()) {
      progress = task.progress();
    }
    Map<String, Object> summaryWithStage = new LinkedHashMap<>(
        request.summary() == null ? Map.of() : request.summary());
    if (request.stageMessage() != null && !request.stageMessage().isBlank()) {
      summaryWithStage.put("stageMessage", request.stageMessage());
    }
    int callbackUpdated = jdbcTemplate.update(
        """
        UPDATE scan_task
        SET status = ?, progress = ?, summary_json = ?, result_object_key = ?,
            report_object_keys_json = ?, error_message = ?, scanner_task_id = IF(? = '', scanner_task_id, ?)
        WHERE business_task_id = ?
          AND status NOT IN ('COMPLETED', 'FAILED', 'CANCELLED')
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
    if (callbackUpdated == 0) {
      log.info("忽略并发到达的终态/重复回调: task={} incoming={}", task.id(), status);
      return;
    }

    upsertResult(task.id(), request.businessTaskId(), request.summary());
    insertReports(task.id(), request.businessTaskId(), request.reportObjectKeys());

    // Parse findings from scanner result JSON
    List<String> callbackReportObjectKeys = request.reportObjectKeys() == null ? List.of() : request.reportObjectKeys();
    if ("COMPLETED".equals(status)) {
      // 为什么入库段放到 afterCommit 执行（2026-12-21 Go 切流实测）：
      // applyCallback 外层 @Transactional 已 UPDATE scan_task（持该行 X 锁）；
      // 入库段 ingestResultInNewTransaction 是 REQUIRES_NEW 子事务，INSERT finding 的
      // FK（fk_finding_task → scan_task.id）检查需要同一行 S 锁 → 等待自身外层事务 →
      // Lock wait timeout exceeded（finding 全部丢失）。afterCommit 时外层事务已提交并释放行锁，
      // 子事务可正常插入；失败仍按原口径回写 error_message（不抛给扫描器）。
      scheduleAfterCommit(
          () -> ingestCompletedResult(task, callbackReportObjectKeys, request.resultObjectKey()),
          "扫描结果入库",
          task.id());

      // 复测收口：本任务若由「发起复测」派发，扫描完成后自动与基线比对并更新状态。
      //
      // 为什么放在「事务提交后」而不是就地调用：复测比对与扫描结果入库共用同一个事务，
      // 比对那边任何 SQL 出错都会把事务标成 rollback-only——就地 try/catch 挡不住这个标记，
      // 结果就是 finding/SBOM 全部回滚、回调 500。放到 afterCommit 后，它跑在自己的事务里，
      // 出错只影响复测状态。另一个原因：比对的是本次刚写入的 findings，必须等它们提交后
      // 才能被另一条连接看到。
      scheduleAfterCommit(
          () -> {
            // 仓库扫描（CI/PR 触发）：先为“上次同仓库同分支”的未关闭发现登记复测，再统一比对收口。
            // 顺序不能反——resolve 只处理“已登记的待复测”。
            try {
              autoBindRetestsForRepoScan(task);
            } catch (Exception ex) {
              log.warn("仓库扫描自动复测登记失败（不影响扫描结果入库）: {}", ex.getMessage());
            }
            try {
              findingService.resolveRetestsForScan(task.id());
            } catch (Exception ex) {
              log.error("复测比对失败（不影响扫描结果入库）: scanTaskId={} {}", task.id(), ex.getMessage(), ex);
            }
          },
          "复测比对",
          task.id());
    } else if ("FAILED".equals(status) || "CANCELLED".equals(status)) {
      // 复测扫描自己失败/被取消：把等它的复测记录标为失败并还原人工判定，
      // 不能让 finding 永远停在「复测中」。
      scheduleAfterCommit(
          () -> {
            try {
              findingService.failRetestsForScan(task.id(), blankToEmpty(request.error()));
            } catch (Exception ex) {
              log.error("复测失败收口失败（不影响扫描结果入库）: scanTaskId={} {}", task.id(), ex.getMessage(), ex);
            }
          },
          "复测失败收口",
          task.id());
    }

    auditService.record("system", "SCAN_CALLBACK", "scan_task", String.valueOf(task.id()),
        Map.of("status", status, "businessTaskId", request.businessTaskId()));
  }

  /**
   * COMPLETED 回调的结果入库（在 afterCommit 执行：外层事务已提交、scan_task 行锁已释放，
   * 避免 REQUIRES_NEW 子事务 INSERT finding 的 FK 检查等待外层 X 锁 → Lock wait timeout）。
   *
   * <p>失败只回写 error_message（不重抛）：结果 JSON 已落对象存储，可用
   * POST /api/scans/{id}/reingest 重放发现入库（SBOM/拓扑需重跑扫描）。
   */
  private void ingestCompletedResult(
      ScanTaskDto task, List<String> callbackReportObjectKeys, String resultObjectKey) {
    try {
      Map<String, Object> resultJson = loadDetailJson(callbackReportObjectKeys, resultObjectKey);
      if (resultJson == null) {
        // M1：对象存储丢 report.json/result.json 时抛信号异常走统一 catch（error_message 同样回写）。
        throw new IngestFailureSignal("No available detail JSON (report.json / result.json 均读取失败)");
      }
      ingestResultInNewTransaction(task, resultJson, callbackReportObjectKeys);
    } catch (Exception ex) {
      log.error("finding/SBOM 解析入库失败: {}", ex.getMessage(), ex);
      String message = ex.getMessage() == null ? "" : ex.getMessage();
      String hint = "结果解析入库失败："
          + message.substring(0, Math.min(message.length(), 300))
          + "；部分结果（发现清单）可用 POST /api/scans/" + task.id()
          + "/reingest 重放（管理员操作），SBOM/拓扑需重跑扫描";
      jdbcTemplate.update(
          """
          UPDATE scan_task
          SET error_message = ?
          WHERE business_task_id = ?
          """,
          hint,
          task.businessTaskId());
    }
  }

  /**
   * COMPLETED 回调的明细入库段（finding → 资产 → SBOM → 拓扑），在 REQUIRES_NEW 独立事务执行
   * （评审 C1，2026-12-20）。
   *
   * <p>为什么必须独立事务：{@code FindingService.ingestFindings} / {@code AssetService.syncComponentsFromScan}
   * 自带 {@code @Transactional}(REQUIRED)，若让它们加入回调事务，入库段抛异常会把共享事务标成
   * rollback-only——applyCallback 的 catch 里回写 error_message、以及更早的状态 UPDATE 全部会随
   * 外层提交抛 {@code UnexpectedRollbackException} 整体回滚（scanner 收 500 且它不重试，
   * 任务停回 RUNNING，比不修还糟；既有事故见 {@code FindingService#TITLE_MAX} 注释）。
   * 隔离后：入库段失败自己回滚（不留半截行），外层事务保持健康，error_message 正常提交。
   *
   * <p>为什么用 {@link TransactionTemplate} 而不是 {@code @Transactional(propagation = REQUIRES_NEW)}
   * 自调用：注解走 AOP 代理，this. 直调会绕过代理使注解失效；TransactionTemplate.execute 不经
   * 代理、自带事务语义（无事务时新开，有事务时按传播行为挂起外层），正是想要的形态。
   *
   * <p>内部每步保留原有的降级口径：拓扑入库失败只 WARN（派生视图，不拖垮整段）；
   * SBOM 入口与成功日志原样搬移。
   *
   * @param callbackReportObjectKeys 回调入参里的报告对象键（与 applyCallback 顶部同源——
   *        不用 task.reportObjectKeys()，那是回调前的库值，可能过期）
   */
  private void ingestResultInNewTransaction(
      ScanTaskDto task, Map<String, Object> resultJson, List<String> callbackReportObjectKeys) {
    // 无事务基建（纯单测直调，transactionManager 为 null）时退化为无事务直跑：
    // mock 单测验证的是编排/回写行为，事务隔离语义由 ScanCallbackIngestIntegrationTest 在真库验证。
    if (transactionManager == null) {
      runIngestSegment(task, resultJson, callbackReportObjectKeys);
      return;
    }
    TransactionTemplate template = new TransactionTemplate(transactionManager);
    template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    template.executeWithoutResult(txStatus ->
        runIngestSegment(task, resultJson, callbackReportObjectKeys));
  }

  /** 入库段本体（独立事务内执行；语义与搬移前逐行一致）。 */
  private void runIngestSegment(
      ScanTaskDto task, Map<String, Object> resultJson, List<String> callbackReportObjectKeys) {
    findingService.ingestFindings(task.id(), task.projectId(), resultJson);
    // 组件 → 资产清单：资产中心/许可证分析的数据来源（按项目+名称+版本去重）
    int synced = assetService.syncComponentsFromScan(task.projectId(), componentList(resultJson));
    if (synced > 0) {
      log.info("扫描组件已同步到资产清单: {} 条 (projectId={})", synced, task.projectId());
    }
    // Record SBOM if present
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> sbomRecords =
        (List<Map<String, Object>>) resultJson.get("sbom_records");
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
        String sbomFormat = objectKey.contains("spdx") ? "spdx"
            : objectKey.contains("cdx") || objectKey.contains("cyclonedx") ? "cyclonedx" : "json";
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

  /**
   * 明细 JSON 缺失（loadDetailJson/fetchResultJson 吞读失败返 null）时的内部信号异常：
   * 携带可读原因上抛，走 applyCallback 的统一 catch 回写 error_message（评审 M1）。
   * 刻意不继承 Exception 链上的业务异常——它只在本服务内部作为控制流信号，不应被
   * 全局异常处理器单独映射。
   */
  private static class IngestFailureSignal extends RuntimeException {
    IngestFailureSignal(String message) {
      super(message);
    }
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
      String scanScope,
      // 自定义规则目录（2026-12-17 断链修复）：调用方兜底过空值，这里只做透传（不做任何默认值魔法）
      String customRulesPath,
      String source) {
    return createAndDispatch(
        businessTaskId, projectId, projectName, inputObjectKey, sourceObjectName,
        formatsText, reportTemplate, enableAi, enabledEngines, flags, dastUrl, dastPath,
        repoUrl, repoBranch, enableIast, iastPath, iastReportPath, enableFuzzing,
        fuzzingPath, fuzzingCorpusPath, scanScope, customRulesPath, source, null);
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
      String scanScope,
      // 自定义规则目录（2026-12-17 断链修复）：调用方兜底过空值，这里只做透传（不做任何默认值魔法）
      String customRulesPath,
      String source,
      // 制品 SHA-256（V38）：multipart 上传算好透传 / 直传登记预先算好；repo 扫描为 null
      String artifactSha256) {
    // 空值兜底：调用方（尤其是直接打 JSON 接口的集成方）可能不带 flags。
    // 不兜底的话下面 flags.cnVuln() 会抛 NPE，并被外层 catch 转成一条 FAILED 任务。
    ScanController.ScanFlags effectiveFlags = flags == null ? DEFAULT_FLAGS : flags;
    // 自定义规则目录（2026-12-17 断链修复）：空白（含 null/纯空格）归一为空串——
    // scanner 侧按字符串字段消费（fastapi_app.py req.custom_rules_path），null 语义未定义；
    // 空串 = 仅内置规则与 RuleHub 分发规则库。前后空白一并去掉（用户粘贴路径常见尾随空格）
    String normalizedRulesPath = customRulesPath == null ? "" : customRulesPath.strip();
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
    // 哈希来源：multipart 上传算好的（调用方透传）；直传登记由 createObjectTask 预先算好；
    // repo 扫描无制品 → null。上传路径算失败也落 null（门禁可惰性补算）。
    String artifactSha256Local = artifactSha256 != null && !artifactSha256.isBlank()
        && !inputObjectKey.isBlank() ? artifactSha256 : null;
    Long id = insertCreatedTask(
        businessTaskId,
        ownedProjectId,
        resolvedProjectName,
        inputObjectKey,
        outputPrefix,
        blankToEmpty(sourceObjectName),
        formats,
        artifactSha256Local,
        TenantContext.customerId());

    // 引擎开关与报告模板落库：复测据此复用原任务的引擎配置（见 persistDispatchConfig）
    persistDispatchConfig(
        id,
        reportTemplate,
        enableAi,
        effectiveFlags,
        effectiveEngines,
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
        blankToDefault(scanScope, "all"),
        normalizedRulesPath);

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
              // 断链修复（2026-12-17）：自定义规则目录原样透传（已在上方归一化：空白 → 空串）
              normalizedRulesPath,
              asDouble(aiConfig.get("ai_threshold"), 0.8),
              aiEnabled,
              llmEnabled && !llmKey.isEmpty(),
              llmKey,
              llmEndpoint,
              // 数据外发防护（2026-12-16）：路径匿名化开关从全局 AI 配置透传
              //（缺省 true——默认 endpoint 是外部 LLM，路径不得默认外发）。
              asBoolean(aiConfig.getOrDefault("llm_anonymize_paths", true)),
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
              // G-02 休眠引擎供给（2026-12-18）：depreach/jelly 路径从部署配置透传，
              // 空串 = 引擎关闭（镜像未预置时的旧行为）
              blankToEmpty(properties.getScanner().getDepreachPath()),
              blankToEmpty(properties.getScanner().getJellyPath()),
              effectiveFlags.cicdCheck(),
              effectiveFlags.secretScan(),
              effectiveFlags.provenanceCheck(),
              effectiveFlags.codeClone(),
              effectiveFlags.containerCheck(),
              effectiveFlags.lifecycleCheck(),
              effectiveFlags.activityCheck(),
              // 动态测试接入通道：web 早已按 dast_url/dast_path 提交
              blankToEmpty(dastUrl),
              blankToEmpty(dastPath),
              // 仓库来源（CI/PR 触发时为空）——扫描器按 repo_url 优先 clone，结果照常回调本服务
              blankToEmpty(repoUrl),
              blankToEmpty(repoBranch),
              // IAST / 模糊测试通道
              enableIast,
              blankToEmpty(iastPath),
              blankToEmpty(iastReportPath),
              enableFuzzing,
              blankToEmpty(fuzzingPath),
              blankToEmpty(fuzzingCorpusPath),
              // G-14：IaC/镜像配置合规开关
              effectiveFlags.misconfig(),
              // G-17：扫描范围
              blankToDefault(scanScope, "all"),
              // 引擎勾选透传：null = 不传该字段（scanner 按"全部引擎"处理）
              effectiveEngines,
              effectiveFlags.summary(),
              effectiveFlags.compliance()));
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
    // 审计创建事件：包含失败派发（任务行已落库，仍是“创建了一次扫描”）。
    // projectId 可能为空（无项目的临时扫描），用 LinkedHashMap 保留该字段。
    Map<String, Object> auditDetail = new LinkedHashMap<>();
    auditDetail.put("scanTaskId", id);
    auditDetail.put("projectId", ownedProjectId);
    auditDetail.put("source", source);
    auditDetail.put("formats", formats);
    auditService.record(
        null, AuditService.ACTION_SCAN_CREATED, "scan_task", String.valueOf(id), auditDetail);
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
  /**
   * 创建复测任务（独立事务：REQUIRES_NEW）。
   *
   * <p>为什么不用默认 REQUIRED：调用方 {@code FindingService.submitRetest} 在事务内 catch 异常后
   * 仍要继续写失败记录；若内层参与共享事务，异常会把外层标为 rollback-only，提交时报
   * UnexpectedRollbackException（500）并回滚整条登记。独立事务失败只回滚自己的派发，
   * 外层可以按“派发失败”如实落 FAILED 备注。
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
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
        dispatchEngines(dispatch),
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
        asText(dispatch.get("scanScope"), "all"),
        // 断链修复（2026-12-17）：复测沿用原任务的自定义规则目录（缺省键 = 空串）
        asText(dispatch.get("customRulesPath"), ""),
        "retest",
        // 哈希继承（V38）：复测输入 = 原任务的同一制品；基线行哈希已留档就直接沿用，
        // 没有留档（历史行）则复用惰性补算——不为复测重读对象，失败留 null 走门禁补算
        retestArtifactSha256(source));
    return new RetestDispatch(task, configRecorded);
  }

  /** 复测任务的制品哈希：沿用原任务（缺则惰性补算），无制品输入时 null。 */
  private String retestArtifactSha256(RetestSource source) {
    if (source.inputObjectKey() == null || source.inputObjectKey().isBlank()) {
      return null;
    }
    Long sourceTaskId = loadRetestSourceTaskId(source);
    // 原任务已不存在（历史数据/对象键不匹配）时无从补算——留 null，门禁给可读文案
    return sourceTaskId == null ? null : ensureArtifactSha256(sourceTaskId);
  }

  /** 按制品键反查原任务 ID（复测源记录不带 id；查不到按 null 走门禁补算口径）。 */
  private Long loadRetestSourceTaskId(RetestSource source) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM scan_task WHERE input_object_key = ? ORDER BY id DESC LIMIT 1",
        (rs, rowNum) -> rs.getLong(1), source.inputObjectKey());
    return ids.isEmpty() ? null : ids.get(0);
  }

  /** 复测派发结果：新任务 + 是否复用了原任务记录的引擎开关。 */
  public record RetestDispatch(ScanTaskDto task, boolean configRecorded) {}

  /** 复测输入：只取重扫必需且可复用的事实。 */
  record RetestSource(
      Long projectId,
      String projectName,
      String inputObjectKey,
      String sourceObjectName,
      List<String> formats,
      String dispatchJson,
      String status) {}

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

  private boolean isFinished(String status) {
    return "COMPLETED".equals(status) || "FAILED".equals(status) || "CANCELLED".equals(status);
  }

  private RetestSource loadRetestSource(long sourceTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String sql = """
        SELECT project_id, project_name, input_object_key, source_object_name, formats_json,
               dispatch_json, status
        FROM scan_task
        WHERE id = ? AND tenant_id = ?
        """ + (sessionCustomerId == null ? "" : " AND customer_id = ?");
    List<Object> params = new ArrayList<>(List.of(sourceTaskId, tenantId));
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject(sql,
          (rs, rowNum) -> new RetestSource(
              nullableLong(rs, "project_id"),
              rs.getString("project_name"),
              rs.getString("input_object_key"),
              rs.getString("source_object_name"),
              json.readStringList(rs.getString("formats_json")),
              rs.getString("dispatch_json"),
              rs.getString("status")),
          params.toArray());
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
      List<String> enabledEngines,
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
      String scanScope,
      String customRulesPath) {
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
    detectors.put("misconfig", flags.misconfig());
    detectors.put("summary", flags.summary());
    detectors.put("compliance", flags.compliance());
    Map<String, Object> config = new LinkedHashMap<>();
    config.put("reportTemplate", blankToDefault(reportTemplate, "default"));
    config.put("enableAi", enableAi);
    config.put("detectors", detectors);
    // 引擎勾选也落库：复测沿用 per-engine selection，否则会退化为“全部引擎”
    if (enabledEngines != null) {
      config.put("enabledEngines", enabledEngines);
    }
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
    // 断链修复（2026-12-17）：自定义规则目录落库，复测沿用同一目录——
    // 复测的结论只在两次扫描的规则口径一致时才成立；空目录不写（缺省键语义 = 未指定）。
    // 入参已在 createAndDispatch 归一化（空白 → 空串）
    if (!customRulesPath.isEmpty()) {
      config.put("customRulesPath", customRulesPath);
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
        asBoolean(detectors.get("misconfig")),
        asBoolean(detectors.get("summary")),
        asBoolean(detectors.get("compliance")));
  }

  /** 从落库配置还原引擎勾选；缺失时 null = 全部引擎。 */
  private List<String> dispatchEngines(Map<String, Object> dispatch) {
    Object value = dispatch.get("enabledEngines");
    if (!(value instanceof List<?> list)) {
      return null;
    }
    List<String> engines = new ArrayList<>();
    for (Object item : list) {
      if (item != null) {
        engines.add(String.valueOf(item));
      }
    }
    return engines.isEmpty() ? null : engines;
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
      List<String> formats,
      String artifactSha256,
      Long customerId) {
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO scan_task (
            business_task_id, project_id, project_name, input_object_key, output_prefix,
            source_object_name, formats_json, status, progress, tenant_id, artifact_sha256, customer_id
          )
          VALUES (?, ?, ?, ?, ?, ?, CAST(? AS JSON), 'CREATED', 0, ?, ?,
                  COALESCE(?, (SELECT customer_id FROM project WHERE id = ?)))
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
      // 制品 SHA-256 留档（V38）：上传/登记时点计算；repo 扫描与算失败的路径为 null
      ps.setString(9, artifactSha256);
      ps.setObject(10, customerId);
      ps.setObject(11, projectId);
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  /**
   * 落一件制品到扫描上传目录（对象存储），返回 {fileName, objectKey}。
   *
   * <p>唯一的键约定实现：{@code uploads/<businessId>/<sanitize后的文件名>}。multipart
   * 创建任务、预签名直传、Copilot 附件对话三条通道都从这里拿对象键——键约定各写一份
   * 迟早漂移，漂移意味着扫描器找不到对象。
   *
   * <p>对象键由服务端生成：文件名来自用户输入，拼进对象键前必须 sanitize
   * （路径分隔符换成下划线），与 multipart 分支的 {@code sanitizeFileName} 同口径。
   *
   * @param file 要存储的制品（调用方先做大小预检；本方法不做配额、不登记任务）
   * @return fileName（规范化后的文件名）与 objectKey（uploads/ 前缀下的完整对象键）
   */
  public java.util.Map<String, String> storeScanArtifact(MultipartFile file) {
    String businessTaskId =
        "scan_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String sourceName = sanitizeFileName(file.getOriginalFilename());
    String objectKey = "uploads/" + businessTaskId + "/" + sourceName;
    String sha256 = uploadToMinio(file, objectKey);
    return java.util.Map.of("fileName", sourceName, "objectKey", objectKey, "sha256", sha256);
  }

  /**
   * 落一件制品到对象存储并流式计算 SHA-256，返回十六进制哈希。
   *
   * <p>为什么在流上边传边算而不是事后重读：制品可达 600MB，重读一遍既费带宽又拖上传
   * 延迟；DigestInputStream 包一层，同一份字节同时写 MinIO 与摘要器。哈希留档
   * （{@code scan_task.artifact_sha256}，V38）是阶段 7「可信验证」门禁的数据源；
   * 算失败不阻断上传——哈希留 null（可由门禁惰性补算），上传本身继续。
   */
  private String uploadToMinio(MultipartFile file, String objectKey) {
    try {
      ensureBucket();
      java.security.MessageDigest digest =
          java.security.MessageDigest.getInstance("SHA-256");
      try (InputStream raw = file.getInputStream();
           java.security.DigestInputStream stream =
               new java.security.DigestInputStream(raw, digest)) {
        minioClient.putObject(PutObjectArgs.builder()
            .bucket(properties.getMinio().getBucket())
            .object(objectKey)
            .stream(stream, file.getSize(), -1)
            .contentType(file.getContentType() == null ? "application/octet-stream" : file.getContentType())
            .build());
      }
      return hexOf(digest.digest());
    } catch (Exception e) {
      log.warn("制品上传（SHA-256 留档降级为 null）: objectKey={} 原因: {}", objectKey, e.getMessage());
      throw new IllegalArgumentException("上传 MinIO 失败: " + e.getMessage(), e);
    }
  }

  /**
   * 对指定对象流式计算 SHA-256（读桶 → 摘要）；对象缺失/读取失败返回 null。
   *
   * <p>消费方：直传登记（预签名通道浏览器 PUT 直达 MinIO，平台本地没有字节，只能
   * 读一次算）与历史行惰性补算（阶段 7 门禁调用）。单对象点读，不做批量回填。
   */
  private String sha256OfObject(String bucket, String objectKey) {
    try {
      java.security.MessageDigest digest =
          java.security.MessageDigest.getInstance("SHA-256");
      try (InputStream stream = minioClient.getObject(
          io.minio.GetObjectArgs.builder().bucket(bucket).object(objectKey).build())) {
        byte[] buffer = new byte[8192];
        int read;
        while ((read = stream.read(buffer)) != -1) {
          digest.update(buffer, 0, read);
        }
      }
      return hexOf(digest.digest());
    } catch (Exception ex) {
      log.warn("制品对象 SHA-256 计算失败（留 null）: objectKey={} 原因: {}", objectKey, ex.getMessage());
      return null;
    }
  }

  private static String hexOf(byte[] digest) {
    StringBuilder hex = new StringBuilder(digest.length * 2);
    for (byte b : digest) {
      hex.append(Character.forDigit((b >> 4) & 0xF, 16));
      hex.append(Character.forDigit(b & 0xF, 16));
    }
    return hex.toString();
  }

  /**
   * 制品 SHA-256 惰性补算（阶段 7 门禁调用，P1）：任务已有哈希直接返回；历史行读
   * 对象存储流式算一次、落库、返回；对象已被生命周期策略回收或失败返回 null——
   * 门禁据此给可读文案「重新上传制品或等待补算」，绝不伪造哈希。
   *
   * @param scanTaskId 扫描任务 ID（不做租户过滤：调用方为门禁评估，任务已按项目圈定）
   * @return 64 位十六进制 SHA-256；补不出时 null
   */
  public String ensureArtifactSha256(long scanTaskId) {
    Map<String, Object> task;
    try {
      task = jdbcTemplate.queryForMap(
          "SELECT input_object_key, artifact_sha256 FROM scan_task WHERE id = ?", scanTaskId);
    } catch (EmptyResultDataAccessException missing) {
      return null;
    }
    Object existing = task.get("artifact_sha256");
    if (existing != null && !String.valueOf(existing).isBlank()) {
      return String.valueOf(existing);
    }
    String objectKey = task.get("input_object_key") == null
        ? "" : String.valueOf(task.get("input_object_key"));
    if (!objectKey.startsWith("uploads/")) {
      // repo 扫描没有平台经手的制品，无可算对象
      return null;
    }
    String sha = sha256OfObject(properties.getMinio().getBucket(), objectKey);
    if (sha == null || sha.isBlank()) {
      return null;
    }
    jdbcTemplate.update(
        "UPDATE scan_task SET artifact_sha256 = ? WHERE id = ?", sha, scanTaskId);
    log.info("制品 SHA-256 惰性补算完成: scanTaskId={}", scanTaskId);
    return sha;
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
    // 对象键与 multipart / Copilot 附件共用 storeScanArtifact 的同一条约定：只算键、不落文件
    // （字节由浏览器 PUT 直达 MinIO）。id 与 sanitize 逻辑逐字同源，分叉即漂移。
    String businessTaskId =
        "scan_" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    String sourceName = sanitizeFileName(fileName);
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

  /**
   * 「选择已上传制品」（方案 A）：按 input_object_key 重发扫描前，先确认对象仍在存储里。
   *
   * <p>为什么在这里而不是列表接口逐行校验：列表一页 20 条就要 20 次 statObject，MinIO
   * 延迟直接叠进首屏；而「列表展示过、提交时没了」的窗口只有存储回收会打开，在创建这一步
   * 挡一次就够了（单次请求，失败路径本来就是用户必须处理的）。
   *
   * <p>异常转义为 {@link IllegalArgumentException}（全局异常处理 → 400 可读文案）：MinIO SDK
   * 的错误串含内部细节（响应码/报文），原样透出会泄露存储实现；这里只保留对象键，用户
   * 能对上「哪一行选坏了」。对象存在性校验不校验租户——对象键由服务端生成（uploads/&lt;bizId&gt;/…）
   * 且列表来源已租户隔离，伪造他人键值会 404，不构成越权。
   */
  private void requireUploadObjectExists(String inputObjectKey) {
    try {
      minioClient.statObject(io.minio.StatObjectArgs.builder()
          .bucket(properties.getMinio().getBucket())
          .object(inputObjectKey)
          .build());
    } catch (Exception ex) {
      log.warn("制品对象不存在或读取失败 ({}): {}", inputObjectKey, ex.getMessage());
      throw new IllegalArgumentException(
          "所选制品已不存在于对象存储（可能已被清理），请重新上传: " + inputObjectKey);
    }
  }

  /**
   * 「选择已上传制品」（方案 A）：最近上传过的可用制品列表。
   *
   * <p>数据源是 {@code scan_task} 表本身而不是枚举 MinIO：表里已有 project / sourceObjectName /
   * inputObjectKey / status / createdAt，一条 SQL 完成租户过滤、项目过滤与排序；枚举 MinIO
   * 拿不到「上次扫描状态」，还要逐对象反查 scan_task 才有业务语义。列表不做对象存在性校验
   * （那是 N 次 statObject），缺失在创建任务时（{@link #requireUploadObjectExists}）拦截。
   *
   * <p>去重口径：同一对象被多次扫描（input_object_key 相同）只保留最新一条——用户视角
   * 「一个制品一行」，旧行只是同一次上传的历史扫描记录。tenant 过滤沿用本服务其余查询的
   * 惯例（s.tenant_id = 当前会话租户；经项目 join 的租户过滤在本仓库无先例）。
   *
   * @param projectId 项目过滤（null = 该租户全部项目的上传制品）
   * @param q         文件名包含过滤（大小写不敏感；null/空白 = 不过滤）
   * @return 最多 20 条，最新扫描在前
   */
  public List<RecentUploadDto> recentUploads(Long projectId, String q) {
    Long tenantId = tenantScope.requireTenantId();
    StringBuilder sql = new StringBuilder("""
        SELECT s.input_object_key, s.source_object_name, s.project_id, s.project_name,
               MAX(s.id) AS last_scan_task_id,
               SUBSTRING_INDEX(GROUP_CONCAT(s.status ORDER BY s.id DESC), ',', 1) AS last_scan_status,
               MAX(s.created_at) AS uploaded_at
        FROM scan_task s
        WHERE s.input_object_key LIKE 'uploads/%' AND s.tenant_id = ?
        """);
    List<Object> params = new ArrayList<>(List.of(tenantId));
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      sql.append(" AND s.customer_id = ?");
      params.add(sessionCustomerId);
    }
    if (projectId != null) {
      sql.append(" AND s.project_id = ?");
      params.add(projectId);
    }
    if (q != null && !q.isBlank()) {
      sql.append(" AND LOWER(s.source_object_name) LIKE ?");
      params.add("%" + q.toLowerCase(Locale.ROOT) + "%");
    }
    sql.append("""
        \nGROUP BY s.input_object_key, s.source_object_name, s.project_id, s.project_name
        ORDER BY last_scan_task_id DESC
        LIMIT ?
        """);
    params.add(20);
    return jdbcTemplate.query(sql.toString(), recentUploadMapper(), params.toArray());
  }

  private RowMapper<RecentUploadDto> recentUploadMapper() {
    return (rs, rowNum) -> new RecentUploadDto(
        rs.getString("input_object_key"),
        rs.getString("source_object_name"),
        nullableLong(rs, "project_id"),
        rs.getString("project_name"),
        rs.getLong("last_scan_task_id"),
        rs.getString("last_scan_status"),
        instant(rs, "uploaded_at"));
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
      // V41：tenant_id 从任务行取（insertReports 只拿到 taskId/businessTaskId），避免新报告 tenant_id 为 NULL
      // 而被 ReportService 的 WHERE r.tenant_id = ? 过滤掉。
      jdbcTemplate.update(
          """
          INSERT IGNORE INTO report (scan_task_id, business_task_id, name, format, object_key, tenant_id)
          SELECT ?, ?, ?, ?, ?, tenant_id FROM scan_task WHERE id = ?
          """,
          taskId,
          businessTaskId,
          objectKey.substring(objectKey.lastIndexOf('/') + 1),
          format,
          objectKey,
          taskId);
    }
  }

  /** 终态集合：不再接受状态变更的回调。 */
  private static boolean isTerminalStatus(String status) {
    return "COMPLETED".equals(status) || "FAILED".equals(status) || "CANCELLED".equals(status);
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
    if (sessionCustomerId != null && !sessionCustomerId.equals(projectCustomerId)) {
      throw new com.opensca.api.common.CustomerMismatchException(
          "当前客户视角与项目归属不一致，请切换客户视角或另选项目");
    }
    return projectId;
  }

  /** 当前会话选定的客户（由 AuthInterceptor 从 X-OpenSCA-Customer-Id 校验后写入）；未选为 null。 */
  private Long resolveSessionCustomerId() {
    return TenantContext.customerId();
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
    // 与 multipart 控制器默认一致：未显式指定格式时同时产出 JSON、HTML 与 CycloneDX SBOM，
    // 避免新扫描（尤其快速扫描）静默缺失 SBOM/依赖拓扑数据。
    String raw = blankToDefault(formats, "json,html,cyclonedx");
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
