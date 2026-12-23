package com.opensca.api.project;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.GetObjectArgs;
import io.minio.MakeBucketArgs;
import io.minio.PutObjectArgs;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.InputStreamResource;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

/**
 * 跨阶段证据实体（2026-12-19 P2-a，V39 {@code project_stage_evidence}）。
 *
 * <p>把 checklist_evidence 的「证据材料」模式推广为通用证据：挂 项目+阶段，扫描原始结果 /
 * 复核记录 / SBOM / 报告 / 复测记录 / 制品哈希 / 手工上传件都登记为该阶段的证据行。
 * 职责切分：
 * <ul>
 *   <li><b>手工登记</b>：{@link #addManual} multipart 文件与 JSON 链接二选一。multipart 走
 *       MinIO（{@code scan-artifacts} 同桶同实例）路径 {@code evidence/{tenant}/{project}/{stage}/}，
 *       上传时点流式计算 SHA-256 落库（与 V38 制品哈希同一模式）；链接型证据平台不持有内容，
 *       SHA-256 如实留 NULL，绝不伪造哈希。类型固定 {@code manual_upload}——七个类型口径里
 *       只有本类型允许人工写入，防伪造自动采集口径。</li>
 *   <li><b>读取</b>：{@link #list} 租户隔离（跨租户项目按不存在 404）。</li>
 *   <li><b>删除</b>：{@link #delete} 仅创建者或 ADMIN（审计
 *       {@code STAGE_EVIDENCE_DELETED}）；MinIO 对象删除 best-effort（库行已删，不回滚）。</li>
 *   <li><b>自动采集</b>：{@link #collectAutoEvidence} 在 ProjectStageService 的 COMPLETED
 *       转换里调用（best-effort：失败不阻断推进）。阶段 2 完成 → 最近已完成扫描的
 *       {@code result_object_key} 登记为 {@code scan_result} 证据；幂等（先查后插 +
 *       uk_stage_evidence 兜底）；不持有对象内容，SHA-256 留 NULL。</li>
 * </ul>
 *
 * <p>审计：{@code STAGE_EVIDENCE_ADDED} / {@code STAGE_EVIDENCE_DELETED}。
 */
@Service
public class ProjectStageEvidenceService {

  private static final Logger log = LoggerFactory.getLogger(ProjectStageEvidenceService.class);

  /** 审计动作：证据登记（手工与自动采集共用，detail 区分 source）。 */
  public static final String ACTION_STAGE_EVIDENCE_ADDED = "STAGE_EVIDENCE_ADDED";
  /** 审计动作：证据删除。 */
  public static final String ACTION_STAGE_EVIDENCE_DELETED = "STAGE_EVIDENCE_DELETED";
  /** 审计动作：证据对象下载回读（只记 metadata，不记内容）。 */
  public static final String ACTION_STAGE_EVIDENCE_DOWNLOADED = "STAGE_EVIDENCE_DOWNLOADED";

  /** 证据类型：扫描原始结果（自动采集）。 */
  public static final String TYPE_SCAN_RESULT = "scan_result";
  public static final String TYPE_FINDING_REVIEW = "finding_review";
  public static final String TYPE_SBOM_FILE = "sbom_file";
  public static final String TYPE_REPORT = "report";
  public static final String TYPE_RETEST_RECORD = "retest_record";
  public static final String TYPE_ARTIFACT_HASH = "artifact_hash";
  /** 手工上传（multipart / 链接二选一）。 */
  public static final String TYPE_MANUAL_UPLOAD = "manual_upload";

  /** 手工上传单文件上限：与 checklist_evidence 的 20MB 口径一致。 */
  static final long MAX_UPLOAD_BYTES = 20L * 1024 * 1024;

  /** MinIO 对象键前缀：同桶（scan-artifacts 同一 MinIO 实例的桶）evidence/ 分层。 */
  static final String OBJECT_KEY_PREFIX = "evidence/";

  /** 对话附件的源对象键前缀（本轮附件声明的 uploads/ 键，addFromUpload 唯一合法来源）。 */
  private static final String UPLOAD_KEY_PREFIX = "uploads/";

  /** 证据行投影（列表与删除共用同一 SELECT 形状）。 */
  public record EvidenceRow(long id, int stageNo, String evidenceType, String fileOrLink,
      String sha256, String description, String createdBy, Instant createdAt) {}

  /** 下载回读结果：对象流 + 附件文件名（对象键尾段）+ 固定 octet-stream。 */
  public record EvidenceDownload(EvidenceRow evidence, InputStreamResource resource,
      String fileName, MediaType mediaType) {}

  private static final String EVIDENCE_COLUMNS =
      "id, stage_no, evidence_type, file_or_link, sha256, description, created_by, created_at";

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final io.minio.MinioClient minioClient;
  private final AppProperties properties;

  /** Spring 装配构造（MinIO 客户端与桶配置来自平台既有装配）。 */
  public ProjectStageEvidenceService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService, io.minio.MinioClient minioClient, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  /**
   * 测试装配入口：MinIO 客户端 mock 直传（MinioClient 是 build 静态构造的 final 类，
   * 无法从外部替换；仓库既有口径 ScanServiceArtifactHashTest 同样直接 mock MinioClient）。
   */
  static ProjectStageEvidenceService createForTest(JdbcTemplate jdbcTemplate,
      TenantScope tenantScope, AuditService auditService, io.minio.MinioClient minioClient,
      AppProperties properties) {
    return new ProjectStageEvidenceService(
        jdbcTemplate, tenantScope, auditService, minioClient, properties);
  }

  // ── 列表 ─────────────────────────────────────────────────

  /**
   * 某阶段的证据列表（含项目名，供前端卡片头部展示）。
   *
   * @throws NotFoundException 项目不存在或不属于当前租户（跨租户 404）
   * @throws IllegalArgumentException 阶段号越界（400）
   */
  @Transactional
  public Map<String, Object> list(long projectId, int stageNo) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    String projectName = requireProjectName(tenantId, projectId);

    List<EvidenceRow> rows = jdbcTemplate.query(
        "SELECT " + EVIDENCE_COLUMNS + " FROM project_stage_evidence "
            + "WHERE project_id = ? AND stage_no = ? AND tenant_id = ? ORDER BY id DESC",
        evidenceRowMapper(), projectId, stageNo, tenantId);

    List<Map<String, Object>> items = new ArrayList<>(rows.size());
    for (EvidenceRow row : rows) {
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("id", row.id());
      item.put("stageNo", row.stageNo());
      item.put("evidenceType", row.evidenceType());
      item.put("fileOrLink", row.fileOrLink());
      item.put("sha256", row.sha256());
      item.put("description", row.description());
      item.put("createdBy", row.createdBy());
      item.put("createdAt", row.createdAt());
      items.add(item);
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("projectId", projectId);
    result.put("stageNo", stageNo);
    result.put("projectName", projectName);
    result.put("items", items);
    return result;
  }

  // ── 手工登记（multipart / 链接二选一） ───────────────────

  /**
   * 手工登记证据（multipart 文件或 JSON 链接二选一）。
   *
   * <p>multipart：落 MinIO {@code evidence/{tenant}/{project}/{stage}/{uuid}.{ext}}，
   * 流式计算 SHA-256 落库；链接：{@code file_or_link} 直接存 URL，SHA-256 NULL。
   * 审计 {@code STAGE_EVIDENCE_ADDED}（detail 带 source=manual）。
   *
   * @param projectId 项目 ID（必须属于当前租户，否则 404）
   * @param stageNo   阶段号 1..7
   * @param file      multipart 文件（与 link 二选一；同时给出或都缺 → 400）
   * @param link      外部链接或内部对象键（与 file 二选一）
   * @param description 证据说明（可空）
   * @return 登记后的证据元数据
   */
  @Transactional
  public Map<String, Object> addManual(long projectId, int stageNo,
      MultipartFile file, String link, String description) {
    return addManual(projectId, stageNo, file, link, description, "manual");
  }

  /**
   * 手工登记证据（带审计 source 口径）。
   *
   * <p>控制器两个调用点走 5 参重载（source=manual，行为不变）；copilot 执行器传 copilot，
   * 与 addFromUpload 的审计口径对齐（backlog 2026-12-20）。
   *
   * @param auditSource 审计 detail 的 source 值（manual / copilot）
   */
  @Transactional
  public Map<String, Object> addManual(long projectId, int stageNo,
      MultipartFile file, String link, String description, String auditSource) {
    return addManualInternal(projectId, stageNo, file, link, description,
        TYPE_MANUAL_UPLOAD, auditSource);
  }

  /**
   * 手工登记的内部实现（类型受控：只允许 manual_upload，防伪造自动采集口径；
   * 审计 source 按调用方口径记录）。
   */
  @Transactional
  Map<String, Object> addManualInternal(long projectId, int stageNo,
      MultipartFile file, String link, String description, String evidenceTypeRequested,
      String auditSource) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    if (!TYPE_MANUAL_UPLOAD.equals(evidenceTypeRequested)) {
      throw new IllegalArgumentException(
          "手工登记的证据类型只允许 manual_upload: " + evidenceTypeRequested);
    }
    requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();
    String normalizedDescription = normalizeDescription(description);

    boolean hasFile = file != null && !file.isEmpty();
    boolean hasLink = link != null && !link.isBlank();
    if (hasFile == hasLink) {
      throw new IllegalArgumentException(
          "multipart 文件与 JSON 链接必须二选一（同时给出或都缺失都不允许）");
    }

    String fileOrLink;
    String sha256;
    if (hasFile) {
      if (file.getSize() > MAX_UPLOAD_BYTES) {
        throw new IllegalArgumentException("证据文件过大：上限 20MB（" + MAX_UPLOAD_BYTES
            + " 字节），当前 " + file.getSize() + " 字节");
      }
      UploadResult upload = uploadToMinio(tenantId, projectId, stageNo, file);
      fileOrLink = upload.objectKey();
      sha256 = upload.sha256();
    } else {
      fileOrLink = link.trim();
      // 链接型证据只接受外部 http(s) 链接：不接受 evidence/ 内部对象键，否则任何用户都能
      // 把同桶内其他项目的证据对象键登记到自己项目下，并经下载/删除跨项目读写 MinIO 对象。
      String lower = fileOrLink.toLowerCase(Locale.ROOT);
      if (lower.startsWith("evidence/") || lower.startsWith("sbom/") || lower.startsWith("uploads/")) {
        throw new IllegalArgumentException("链接型证据不接受内部对象键（evidence/ 等前缀），请上传文件或填写 http(s) 链接");
      }
      if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
        throw new IllegalArgumentException("链接型证据只允许 http:// 或 https:// 链接");
      }
      if (fileOrLink.length() > 500) {
        throw new IllegalArgumentException("链接长度不能超过 500 字符");
      }
      sha256 = null; // 链接型证据平台不持有内容，如实留 NULL，绝不伪造哈希
    }

    long evidenceId = insertEvidence(tenantId, projectId, stageNo, TYPE_MANUAL_UPLOAD,
        fileOrLink, sha256, normalizedDescription, actor);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("evidenceId", evidenceId);
    detail.put("stageNo", stageNo);
    detail.put("evidenceType", TYPE_MANUAL_UPLOAD);
    detail.put("fileOrLink", fileOrLink);
    detail.put("sha256", sha256);
    detail.put("description", normalizedDescription);
    detail.put("source", auditSource == null || auditSource.isBlank() ? "manual" : auditSource);
    auditService.record(actor, ACTION_STAGE_EVIDENCE_ADDED,
        "project_stage_evidence", String.valueOf(evidenceId), detail);
    log.info("阶段证据已登记：project={} stage={} evidence={} fileOrLink={}",
        projectId, stageNo, evidenceId, fileOrLink);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("id", evidenceId);
    body.put("stageNo", stageNo);
    body.put("evidenceType", TYPE_MANUAL_UPLOAD);
    body.put("fileOrLink", fileOrLink);
    body.put("sha256", sha256);
    body.put("description", normalizedDescription);
    body.put("createdBy", actor);
    return body;
  }

  // ── 从对话附件落位（Copilot evidence.add file 形态专用） ──

  /**
   * 从对话附件落位证据（2026-12-19 阶段编排助手，spec「evidence.add file 形态」）：
   * 把 MinIO {@code uploads/} 前缀的对话附件复制落位到
   * {@code evidence/{tenant}/{project}/{stage}/}，SHA-256 在落位时点重算（流式，
   * 与 {@link #addManual} 的 DigestInputStream 同一模式），沿用 20MB 上限；审计
   * {@code STAGE_EVIDENCE_ADDED}，detail 带 {@code source=copilot}，同时记原键
   * {@code uploadedObjectKey} 与落位键 {@code fileOrLink}。
   *
   * <p>口径（spec 反目标）：禁止把 {@code uploads/} 键直接登记——回读只认
   * {@code evidence/} 前缀，直接登记的证据将永远不可下载。objectKey 必须逐字来自
   * 本轮附件声明，非 {@code uploads/} 前缀一律 400（防拼造）；执行时 statObject
   * 兜底（提案冻结时不触 MinIO），源对象缺失 404 可读（文案沿用 ScanService
   * 「可能已被清理」先例）。
   *
   * @param projectId 项目 ID（必须属于当前租户，否则 404）
   * @param stageNo   阶段号 1..7
   * @param objectKey 对话附件声明的 uploads/ 源对象键（逐字来自本轮附件声明）
   * @param description 证据说明（可空，≤300 字符）
   * @return 与 {@link #addManual} 同款证据行元数据
   * @throws IllegalArgumentException objectKey 非 uploads/ 前缀、对象超 20MB 或对象读取失败（400）
   * @throws NotFoundException 源对象不存在（404，可能已被清理）
   */
  @Transactional
  public Map<String, Object> addFromUpload(long projectId, int stageNo,
      String objectKey, String description) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    if (objectKey == null || !objectKey.startsWith(UPLOAD_KEY_PREFIX)) {
      throw new IllegalArgumentException(
          "objectKey 必须来自对话附件声明（uploads/ 前缀）: " + objectKey);
    }
    requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();
    String normalizedDescription = normalizeDescription(description);

    // 执行时兜底：提案冻结不 statObject，确认这一刻才确认对象还在（先例 ScanService.requireUploadObjectExists）
    String bucket = properties.getMinio().getBucket();
    long objectSize;
    try {
      io.minio.StatObjectResponse stat = minioClient.statObject(io.minio.StatObjectArgs.builder()
          .bucket(bucket)
          .object(objectKey)
          .build());
      objectSize = stat.size();
    } catch (Exception ex) {
      if (isObjectMissing(ex)) {
        throw new NotFoundException("所选附件已不存在于对象存储（可能已被清理），请重新上传: "
            + objectKey);
      }
      log.warn("对话附件 statObject 失败: objectKey={} 原因={}", objectKey, ex.getMessage());
      throw new IllegalArgumentException("读取附件元数据失败: " + ex.getMessage(), ex);
    }
    // 20MB 上限与 addManual 同文案同口径（spec：沿用手工上传上限）；超限在拉流之前挡
    if (objectSize > MAX_UPLOAD_BYTES) {
      throw new IllegalArgumentException("证据文件过大：上限 20MB（" + MAX_UPLOAD_BYTES
          + " 字节），当前 " + objectSize + " 字节");
    }

    // 源流拉到落位键：putObject 消费 DigestInputStream，SHA-256 与落库值同源（uploadToMinio 同一模式）
    String fileOrLink = OBJECT_KEY_PREFIX + tenantId + "/" + projectId + "/" + stageNo + "/"
        + UUID.randomUUID() + extensionSuffix(fileNameFromKey(objectKey));
    String sha256;
    try (InputStream source = minioClient.getObject(io.minio.GetObjectArgs.builder()
        .bucket(bucket)
        .object(objectKey)
        .build())) {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      try (DigestInputStream stream = new DigestInputStream(source, digest)) {
        minioClient.putObject(PutObjectArgs.builder()
            .bucket(bucket)
            .object(fileOrLink)
            .stream(stream, -1, 10485760)
            .build());
      }
      sha256 = hexOf(digest.digest());
    } catch (Exception ex) {
      log.warn("对话附件落位 MinIO 失败: objectKey={} fileOrLink={} 原因: {}",
          objectKey, fileOrLink, ex.getMessage());
      throw new IllegalArgumentException("落位附件到证据存储失败: " + ex.getMessage(), ex);
    }

    long evidenceId = insertEvidence(tenantId, projectId, stageNo, TYPE_MANUAL_UPLOAD,
        fileOrLink, sha256, normalizedDescription, actor);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("evidenceId", evidenceId);
    detail.put("stageNo", stageNo);
    detail.put("evidenceType", TYPE_MANUAL_UPLOAD);
    detail.put("fileOrLink", fileOrLink);
    detail.put("uploadedObjectKey", objectKey);
    detail.put("sha256", sha256);
    detail.put("description", normalizedDescription);
    detail.put("source", "copilot");
    auditService.record(actor, ACTION_STAGE_EVIDENCE_ADDED,
        "project_stage_evidence", String.valueOf(evidenceId), detail);
    log.info("对话附件已落位为阶段证据：project={} stage={} evidence={} uploadedObjectKey={}"
            + " fileOrLink={}", projectId, stageNo, evidenceId, objectKey, fileOrLink);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("id", evidenceId);
    body.put("stageNo", stageNo);
    body.put("evidenceType", TYPE_MANUAL_UPLOAD);
    body.put("fileOrLink", fileOrLink);
    body.put("sha256", sha256);
    body.put("description", normalizedDescription);
    body.put("createdBy", actor);
    return body;
  }

  // ── 删除 ─────────────────────────────────────────────────

  /**
   * 删除证据（仅创建者或 ADMIN；MinIO 对象删除 best-effort）。
   *
   * <p>审计 {@code STAGE_EVIDENCE_DELETED}；对象删除失败只 WARN 不回滚——库行已删，
   * 把请求变成 500 只会让用户反复重试一个已完成的删除。
   *
   * @throws ForbiddenException 非创建者且非 ADMIN（403）
   * @throws NotFoundException 证据不存在（含跨租户，404）
   */
  @Transactional
  public Map<String, Object> delete(long projectId, int stageNo, long evidenceId) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();

    List<EvidenceRow> found = jdbcTemplate.query(
        "SELECT " + EVIDENCE_COLUMNS + " FROM project_stage_evidence "
            + "WHERE id = ? AND project_id = ? AND stage_no = ? AND tenant_id = ?",
        evidenceRowMapper(), evidenceId, projectId, stageNo, tenantId);
    if (found.isEmpty()) {
      throw new NotFoundException("证据不存在: " + evidenceId);
    }
    EvidenceRow row = found.get(0);
    boolean isAdmin = tenantScope.isAdmin();
    if (!isAdmin && !actor.equals(row.createdBy())) {
      throw new ForbiddenException("证据删除需要创建者或管理员权限");
    }

    int deleted = jdbcTemplate.update(
        "DELETE FROM project_stage_evidence WHERE id = ? AND tenant_id = ?",
        evidenceId, tenantId);
    if (deleted == 0) {
      throw new NotFoundException("证据不存在: " + evidenceId);
    }

    if (belongsToScope(row.fileOrLink(), tenantId, projectId, stageNo)) {
      try {
        minioClient.removeObject(io.minio.RemoveObjectArgs.builder()
            .bucket(properties.getMinio().getBucket())
            .object(row.fileOrLink())
            .build());
      } catch (Exception ex) {
        log.warn("删除证据对象失败（数据库行已删除）：evidence={} objectKey={} err={}",
            evidenceId, row.fileOrLink(), ex.getMessage());
      }
    }

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("evidenceId", evidenceId);
    detail.put("stageNo", stageNo);
    detail.put("evidenceType", row.evidenceType());
    detail.put("fileOrLink", row.fileOrLink());
    detail.put("createdBy", row.createdBy());
    auditService.record(actor, ACTION_STAGE_EVIDENCE_DELETED,
        "project_stage_evidence", String.valueOf(evidenceId), detail);
    log.info("阶段证据已删除：project={} stage={} evidence={} by={}",
        projectId, stageNo, evidenceId, actor);
    return Map.of("evidenceId", evidenceId, "deleted", true);
  }

  /** 对象键是否属于指定租户/项目/阶段的分层前缀。 */
  private static boolean belongsToScope(String objectKey, Long tenantId, long projectId, int stageNo) {
    if (objectKey == null) {
      return false;
    }
    String prefix = OBJECT_KEY_PREFIX + tenantId + "/" + projectId + "/" + stageNo + "/";
    return objectKey.startsWith(prefix);
  }

  // ── 下载回读（上传型证据从 MinIO 流式读取） ────────────────

  /**
   * 打开上传型证据的对象流（P3，2026-12-19）。
   *
   * <p>口径：{@code file_or_link} 以 {@code evidence/} 开头的是本平台上传的 MinIO 对象，
   * 流式回读并设附件文件名（对象键尾段，原名不入库）；其余是链接型证据，平台不持有内容，
   * 返回 400 可读文案让用户直接访问链接。证据必须属于 projectId+stageNo+当前租户，
   * 跨租户/不存在/对象缺失均为 404（不暴露资源是否存在）。审计
   * {@code STAGE_EVIDENCE_DOWNLOADED}（best-effort，只记 evidenceId/objectKey 不记内容）。
   *
   * @throws NotFoundException 项目/证据/对象不存在或跨租户（404）
   * @throws IllegalArgumentException 链接型证据或无对象内容（400）
   */
  @Transactional
  public EvidenceDownload openDownload(long projectId, int stageNo, long evidenceId) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    requireProjectName(tenantId, projectId);

    List<EvidenceRow> found = jdbcTemplate.query(
        "SELECT " + EVIDENCE_COLUMNS + " FROM project_stage_evidence "
            + "WHERE id = ? AND project_id = ? AND stage_no = ? AND tenant_id = ?",
        evidenceRowMapper(), evidenceId, projectId, stageNo, tenantId);
    if (found.isEmpty()) {
      throw new NotFoundException("证据不存在: " + evidenceId);
    }
    EvidenceRow row = found.get(0);
    String objectKey = row.fileOrLink();
    if (objectKey == null || !objectKey.startsWith(OBJECT_KEY_PREFIX)) {
      throw new IllegalArgumentException("链接型证据无对象内容，请直接访问链接");
    }
    // 对象键归属：必须落在 evidence/{tenantId}/{projectId}/{stageNo}/ 下，
    // 防止历史/异常行的键指向同桶其他项目的证据对象（跨项目读取/删除）。
    if (!belongsToScope(objectKey, tenantId, projectId, stageNo)) {
      throw new NotFoundException("证据对象不属于当前项目/阶段: " + evidenceId);
    }

    InputStream stream;
    try {
      stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(properties.getMinio().getBucket())
          .object(objectKey)
          .build());
    } catch (Exception ex) {
      if (isObjectMissing(ex)) {
        // 对象缺失与不存在的证据同一口径：404 可读文案，不泄露其它租户/路径信息
        throw new NotFoundException("证据对象不存在或已被清理: " + objectKey);
      }
      log.warn("读取阶段证据对象失败: evidence={} objectKey={} 原因={}",
          evidenceId, objectKey, ex.getMessage());
      throw new IllegalArgumentException("读取证据文件失败: " + ex.getMessage(), ex);
    }

    recordDownloadedBestEffort(projectId, stageNo, row);
    return new EvidenceDownload(row, new InputStreamResource(stream),
        fileNameFromKey(objectKey), MediaType.APPLICATION_OCTET_STREAM);
  }

  /** 下载审计 best-effort：留痕失败不能把一次成功的下载变成 500。 */
  private void recordDownloadedBestEffort(long projectId, int stageNo, EvidenceRow row) {
    try {
      Map<String, Object> detail = new LinkedHashMap<>();
      detail.put("projectId", projectId);
      detail.put("stageNo", stageNo);
      detail.put("evidenceId", row.id());
      detail.put("evidenceType", row.evidenceType());
      detail.put("objectKey", row.fileOrLink());
      auditService.record(tenantScope.currentUsername(), ACTION_STAGE_EVIDENCE_DOWNLOADED,
          "project_stage_evidence", String.valueOf(row.id()), detail);
    } catch (RuntimeException ex) {
      log.warn("证据下载审计失败（best-effort，不影响下载）: evidence={}", row.id(), ex);
    }
  }

  /** MinIO 对象缺失判定：ErrorResponse code 或异常消息（NoSuchKey/NoSuchObject）。 */
  private static boolean isObjectMissing(Throwable ex) {
    Throwable current = ex;
    while (current != null) {
      if (current instanceof io.minio.errors.ErrorResponseException errorResponse) {
        try {
          if (errorResponse.errorResponse() != null) {
            String code = errorResponse.errorResponse().code();
            if ("NoSuchKey".equals(code) || "NoSuchObject".equals(code)) {
              return true;
            }
          }
        } catch (RuntimeException ignored) {
          // 取 code 失败时继续按消息兜底判定
        }
      }
      String message = current.getMessage();
      if (message != null) {
        String lower = message.toLowerCase(Locale.ROOT);
        if (lower.contains("nosuchkey") || lower.contains("nosuchobject")) {
          return true;
        }
      }
      current = current.getCause();
    }
    return false;
  }

  /** 附件文件名：对象键尾段（原名不入库），空时回落 evidence。 */
  private static String fileNameFromKey(String objectKey) {
    int slash = objectKey.lastIndexOf('/');
    String tail = slash >= 0 ? objectKey.substring(slash + 1) : objectKey;
    return tail.isBlank() ? "evidence" : tail;
  }

  // ── 自动采集（COMPLETED 转换的 best-effort） ─────────────

  /**
   * 阶段完成时的自动采证（best-effort：失败不阻断 COMPLETED 转换）。
   *
   * <p>口径：阶段 2（自动化检测）完成 → 最近已完成扫描的 {@code result_object_key}
   * 登记为 {@code scan_result} 证据。其它阶段暂无自动采集映射（随数据门禁能力逐步补充）。
   * 幂等：先查 uk_stage_evidence 键是否存在，撞唯一键也吞掉——采证是附加信息，
   * 任何失败（无扫描、取数异常、并发撞键）只记日志，绝不把阶段推进变成 500。
   *
   * @param projectId 项目 ID（调用方已保证租户归属）
   * @param stageNo   阶段号
   */
  public void collectAutoEvidence(long projectId, int stageNo) {
    try {
      collectAutoEvidenceInner(projectId, stageNo);
    } catch (DuplicateKeyException raced) {
      log.info("阶段证据自动采集撞唯一键（并发/重复推进）: project={} stage={}",
          projectId, stageNo);
    } catch (RuntimeException ex) {
      log.warn("阶段证据自动采集失败（best-effort，不阻断推进）: project={} stage={}",
          projectId, stageNo, ex);
    }
  }

  /**
   * 自动采证映射（P3，2026-12-19）：
   * <pre>
   * 阶段 2 auto_scan          → scan_result    → 最近已完成扫描的 result_object_key
   * 阶段 3 dep_governance     → finding_review → finding_review/{id}（最近一条）
   * 阶段 4 sbom_transparency  → sbom_file      → 最近 sbom_record.object_key
   * 阶段 5 risk_grading       → report         → 最近 report.object_key（缺省 report/{id}）
   * 阶段 6 closed_loop        → retest_record  → finding_retest/{id}（最近一条）
   * 阶段 7 trusted_verify     → artifact_hash  → sha256:{artifact_sha256}（最近上传制品）
   * </pre>
   * 每阶段按项目当前数据取「最新一条」；无数据/无标识静默跳过。
   */
  private void collectAutoEvidenceInner(long projectId, int stageNo) {
    AutoCandidate candidate = autoCandidate(projectId, stageNo);
    if (candidate == null || candidate.fileOrLink() == null || candidate.fileOrLink().isBlank()) {
      log.info("阶段证据自动采集跳过：无可用标识 project={} stage={}", projectId, stageNo);
      return;
    }
    String fileOrLink = candidate.fileOrLink();
    List<Long> existing = jdbcTemplate.queryForList(
        "SELECT id FROM project_stage_evidence WHERE project_id = ? AND stage_no = ? "
            + "AND file_or_link = ?",
        Long.class, projectId, stageNo, fileOrLink);
    if (!existing.isEmpty()) {
      log.info("阶段证据已登记（幂等跳过）: project={} stage={} fileOrLink={}",
          projectId, stageNo, fileOrLink);
      return;
    }
    insertAutoEvidence(tenantScope.requireTenantId(), projectId, stageNo, candidate.evidenceType(),
        fileOrLink, candidate.description());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("stageNo", stageNo);
    detail.put("evidenceType", candidate.evidenceType());
    detail.put("fileOrLink", fileOrLink);
    detail.put("source", "auto");
    auditService.record("system", ACTION_STAGE_EVIDENCE_ADDED,
        "project_stage_evidence", String.valueOf(projectId), detail);
    log.info("阶段证据自动采集完成：project={} stage={} evidenceType={} fileOrLink={}",
        projectId, stageNo, candidate.evidenceType(), fileOrLink);
  }

  /** 自动采证候选：类型 + 可定位标识 + 描述（null 表示无数据跳过）。 */
  private record AutoCandidate(String evidenceType, String fileOrLink, String description) {}

  private AutoCandidate autoCandidate(long projectId, int stageNo) {
    return switch (stageNo) {
      case 2 -> {
        String key = latestCompletedScanResultKey(projectId);
        yield key == null || key.isBlank() ? null
            : new AutoCandidate(TYPE_SCAN_RESULT, key, "自动采集：最近已完成扫描的结果对象");
      }
      case 3 -> latestFindingReviewCandidate(projectId);
      case 4 -> latestSbomCandidate(projectId);
      case 5 -> latestReportCandidate(projectId);
      case 6 -> latestRetestCandidate(projectId);
      case 7 -> latestArtifactHashCandidate(projectId);
      default -> null;
    };
  }

  /** 阶段 3：项目 finding 关联的最近一条 finding_review → {@code finding_review/{id}}。 */
  private AutoCandidate latestFindingReviewCandidate(long projectId) {
    Map<String, Object> row = latestRow(
        "SELECT fr.id FROM finding_review fr JOIN finding f ON f.id = fr.finding_id "
            + "WHERE f.project_id = ? ORDER BY fr.id DESC LIMIT 1",
        projectId);
    Object id = row == null ? null : row.get("id");
    if (id == null) {
      return null;
    }
    return new AutoCandidate(TYPE_FINDING_REVIEW, "finding_review/" + id,
        "自动采集：最近一条发现复核记录");
  }

  /** 阶段 4：最近 sbom_record.object_key（无对象键跳过）。 */
  private AutoCandidate latestSbomCandidate(long projectId) {
    Map<String, Object> row = latestRow(
        "SELECT id, object_key FROM sbom_record WHERE project_id = ? ORDER BY id DESC LIMIT 1",
        projectId);
    String key = row == null ? null : stringOf(row.get("object_key"));
    if (key == null || key.isBlank()) {
      return null;
    }
    return new AutoCandidate(TYPE_SBOM_FILE, key, "自动采集：最近一次 SBOM 文件对象");
  }

  /** 阶段 5：项目口径（经 scan_task）最近 report.object_key；缺省回落 report/{id}。 */
  private AutoCandidate latestReportCandidate(long projectId) {
    Map<String, Object> row = latestRow(
        "SELECT r.id, r.object_key FROM report r "
            + "WHERE r.scan_task_id IN (SELECT st.id FROM scan_task st WHERE st.project_id = ?) "
            + "ORDER BY r.id DESC LIMIT 1",
        projectId);
    if (row == null) {
      return null;
    }
    String key = stringOf(row.get("object_key"));
    Object id = row.get("id");
    String fileOrLink = key != null && !key.isBlank()
        ? key
        : (id == null ? null : "report/" + id);
    if (fileOrLink == null || fileOrLink.isBlank()) {
      return null;
    }
    return new AutoCandidate(TYPE_REPORT, fileOrLink, "自动采集：最近一份风险报告");
  }

  /** 阶段 6：项目 finding 关联的最近一条 finding_retest → {@code finding_retest/{id}}。 */
  private AutoCandidate latestRetestCandidate(long projectId) {
    Map<String, Object> row = latestRow(
        "SELECT fr.id FROM finding_retest fr JOIN finding f ON f.id = fr.finding_id "
            + "WHERE f.project_id = ? ORDER BY fr.id DESC LIMIT 1",
        projectId);
    Object id = row == null ? null : row.get("id");
    if (id == null) {
      return null;
    }
    return new AutoCandidate(TYPE_RETEST_RECORD, "finding_retest/" + id,
        "自动采集：最近一条复测记录");
  }

  /** 阶段 7：最近上传制品任务的 artifact_sha256 → {@code sha256:{hash}}（无哈希跳过）。 */
  private AutoCandidate latestArtifactHashCandidate(long projectId) {
    Map<String, Object> row = latestRow(
        "SELECT id, artifact_sha256 FROM scan_task "
            + "WHERE project_id = ? AND input_object_key LIKE 'uploads/%' ORDER BY id DESC LIMIT 1",
        projectId);
    String sha = row == null ? null : stringOf(row.get("artifact_sha256"));
    if (sha == null || sha.isBlank()) {
      return null;
    }
    return new AutoCandidate(TYPE_ARTIFACT_HASH, "sha256:" + sha,
        "自动采集：最近上传制品的 SHA-256");
  }

  /** 最近一行查询；无行返回 null（门禁/采证共用口径，空数据不抛异常）。 */
  private Map<String, Object> latestRow(String sql, long projectId) {
    try {
      return jdbcTemplate.queryForMap(sql, projectId);
    } catch (EmptyResultDataAccessException noRow) {
      return null;
    }
  }

  private static String stringOf(Object value) {
    return value == null ? null : String.valueOf(value);
  }

  /** 最近已完成扫描的结果对象键；无扫描/无结果返回 null。 */
  private String latestCompletedScanResultKey(long projectId) {
    try {
      Map<String, Object> scan = jdbcTemplate.queryForMap(
          "SELECT id, result_object_key FROM scan_task "
              + "WHERE project_id = ? AND UPPER(status) = 'COMPLETED' ORDER BY id DESC LIMIT 1",
          projectId);
      Object key = scan.get("result_object_key");
      return key == null ? null : String.valueOf(key);
    } catch (EmptyResultDataAccessException noScan) {
      return null;
    }
  }

  // ── 内部 ─────────────────────────────────────────────────

  /** 上传结果：对象键 + 同一次流式读出的 SHA-256（无共享可变状态，并发安全）。 */
  private record UploadResult(String objectKey, String sha256) {}

  /**
   * 落 MinIO（同桶 evidence/ 前缀分层）并流式计算 SHA-256；失败转可读 400，
   * 绝不落无对象的证据行（调用方在异常时不写库）。
   */
  private UploadResult uploadToMinio(long tenantId, long projectId, int stageNo, MultipartFile file) {
    String sourceName = sanitizeFileName(file.getOriginalFilename());
    String objectKey = OBJECT_KEY_PREFIX + tenantId + "/" + projectId + "/" + stageNo + "/"
        + UUID.randomUUID() + extensionSuffix(sourceName);
    String bucket = properties.getMinio().getBucket();
    try {
      if (!minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build())) {
        minioClient.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
      }
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      try (InputStream raw = file.getInputStream();
           DigestInputStream stream = new DigestInputStream(raw, digest)) {
        minioClient.putObject(PutObjectArgs.builder()
            .bucket(bucket)
            .object(objectKey)
            .stream(stream, file.getSize(), -1)
            .contentType(file.getContentType() == null
                ? "application/octet-stream" : file.getContentType())
            .build());
      }
      return new UploadResult(objectKey, hexOf(digest.digest()));
    } catch (Exception ex) {
      log.warn("阶段证据上传 MinIO 失败: objectKey={} 原因: {}", objectKey, ex.getMessage());
      throw new IllegalArgumentException("上传 MinIO 失败: " + ex.getMessage(), ex);
    }
  }

  private long insertEvidence(long tenantId, long projectId, int stageNo, String evidenceType,
      String fileOrLink, String sha256, String description, String createdBy) {
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO project_stage_evidence
            (tenant_id, project_id, stage_no, evidence_type, file_or_link, sha256, description, created_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          """, new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setLong(2, projectId);
      ps.setInt(3, stageNo);
      ps.setString(4, evidenceType);
      ps.setString(5, fileOrLink);
      if (sha256 == null) {
        ps.setNull(6, java.sql.Types.VARCHAR);
      } else {
        ps.setString(6, sha256);
      }
      if (description == null) {
        ps.setNull(7, java.sql.Types.VARCHAR);
      } else {
        ps.setString(7, description);
      }
      ps.setString(8, createdBy);
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("证据登记未返回主键");
    }
    return key.longValue();
  }

  /**
   * 自动采集的落库路径：不需要生成主键（审计 target_id 用项目 ID），走参数化
   * varargs INSERT——与手工路径同一列清单，少一层 KeyHolder 装配。
   */
  private void insertAutoEvidence(long tenantId, long projectId, int stageNo,
      String evidenceType, String fileOrLink, String description) {
    jdbcTemplate.update(
        """
        INSERT INTO project_stage_evidence
          (tenant_id, project_id, stage_no, evidence_type, file_or_link, sha256, description, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        tenantId, projectId, stageNo, evidenceType, fileOrLink, null,
        description, "system");
  }

  private RowMapper<EvidenceRow> evidenceRowMapper() {
    return (rs, rowNum) -> new EvidenceRow(
        rs.getLong("id"),
        rs.getInt("stage_no"),
        rs.getString("evidence_type"),
        rs.getString("file_or_link"),
        rs.getString("sha256"),
        rs.getString("description"),
        rs.getString("created_by"),
        instant(rs, "created_at"));
  }

  private static Instant instant(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
    java.sql.Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }

  /** 项目租户归属校验：跨租户按不存在 404（与 ProjectStageService 同口径）。 */
  private String requireProjectName(Long tenantId, long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    List<String> names = sessionCustomerId == null
        ? jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId)
        : jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId, sessionCustomerId);
    if (names.isEmpty()) {
      throw new NotFoundException("项目不存在或不属于当前租户/客户: " + projectId);
    }
    return names.get(0);
  }

  private static void requireStageNo(int stageNo) {
    if (stageNo < 1 || stageNo > ProjectStageService.STAGE_KEYS.length) {
      throw new IllegalArgumentException(
          "阶段号不合法: " + stageNo + "（允许 1.." + ProjectStageService.STAGE_KEYS.length + "）");
    }
  }

  private static String normalizeDescription(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String value = raw.trim();
    if (value.length() > 300) {
      throw new IllegalArgumentException("证据说明过长（上限 300 字符）");
    }
    return value;
  }

  private static String sanitizeFileName(String raw) {
    String name = raw == null || raw.isBlank() ? "evidence" : raw.trim();
    String sanitized = name.replaceAll("[\\\\/\\r\\n\\t]", "_");
    return sanitized.isBlank() ? "evidence" : sanitized;
  }

  private static String extensionSuffix(String fileName) {
    int dot = fileName.lastIndexOf('.');
    if (dot > 0 && dot < fileName.length() - 1) {
      String ext = fileName.substring(dot + 1).toLowerCase(java.util.Locale.ROOT);
      if (ext.matches("[a-z0-9]{1,10}")) {
        return "." + ext;
      }
    }
    return "";
  }

  private static String hexOf(byte[] digest) {
    StringBuilder hex = new StringBuilder(digest.length * 2);
    for (byte b : digest) {
      hex.append(Character.forDigit((b >> 4) & 0xF, 16));
      hex.append(Character.forDigit(b & 0xF, 16));
    }
    return hex.toString();
  }
}
