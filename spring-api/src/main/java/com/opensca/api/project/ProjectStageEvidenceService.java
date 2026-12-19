package com.opensca.api.project;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.PutObjectArgs;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.EmptyResultDataAccessException;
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

  /** 证据行投影（列表与删除共用同一 SELECT 形状）。 */
  public record EvidenceRow(long id, int stageNo, String evidenceType, String fileOrLink,
      String sha256, String description, String createdBy, Instant createdAt) {}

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
    return addManual(projectId, stageNo, file, link, description, TYPE_MANUAL_UPLOAD);
  }

  /**
   * 手工登记的内部实现（类型受控：只允许 manual_upload，防伪造自动采集口径）。
   */
  @Transactional
  Map<String, Object> addManual(long projectId, int stageNo,
      MultipartFile file, String link, String description, String requestedType) {
    Long tenantId = tenantScope.requireTenantId();
    requireStageNo(stageNo);
    if (!TYPE_MANUAL_UPLOAD.equals(requestedType)) {
      throw new IllegalArgumentException(
          "手工登记的证据类型只允许 manual_upload: " + requestedType);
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
      fileOrLink = uploadToMinio(tenantId, projectId, stageNo, file);
      sha256 = sha256Of(fileOrLink, file);
      // 流式上传路径已在 uploadToMinio 内算好哈希；这里从落库值取（uploadToMinio 返回
      // 对象键，哈希经 DigestInputStream 同源计算，见 sha256OfUpload 重载）
      sha256 = lastUploadSha256;
    } else {
      fileOrLink = link.trim();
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
    detail.put("source", "manual");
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

    if (row.fileOrLink() != null && row.fileOrLink().startsWith(OBJECT_KEY_PREFIX)) {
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

  private void collectAutoEvidenceInner(long projectId, int stageNo) {
    if (stageNo != 2) {
      return; // 其它阶段暂无自动采集映射
    }
    String objectKey = latestCompletedScanResultKey(projectId);
    if (objectKey == null || objectKey.isBlank()) {
      log.info("阶段证据自动采集跳过：最近已完成扫描无结果对象 project={} stage={}",
          projectId, stageNo);
      return;
    }
    List<Long> existing = jdbcTemplate.queryForList(
        "SELECT id FROM project_stage_evidence WHERE project_id = ? AND stage_no = ? "
            + "AND file_or_link = ?",
        Long.class, projectId, stageNo, objectKey);
    if (!existing.isEmpty()) {
      log.info("阶段证据已登记（幂等跳过）: project={} stage={} objectKey={}",
          projectId, stageNo, objectKey);
      return;
    }
    insertAutoEvidence(tenantScope.requireTenantId(), projectId, stageNo, objectKey);
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("stageNo", stageNo);
    detail.put("evidenceType", TYPE_SCAN_RESULT);
    detail.put("fileOrLink", objectKey);
    detail.put("source", "auto");
    auditService.record("system", ACTION_STAGE_EVIDENCE_ADDED,
        "project_stage_evidence", String.valueOf(projectId), detail);
    log.info("阶段证据自动采集完成：project={} stage={} objectKey={}",
        projectId, stageNo, objectKey);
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

  /** 流式上传后暂存的 SHA-256（同一次调用内使用；与 DigestInputStream 同源）。 */
  private String lastUploadSha256;

  /**
   * 落 MinIO（同桶 evidence/ 前缀分层）并流式计算 SHA-256；失败转可读 400，
   * 绝不落无对象的证据行（调用方在异常时不写库）。
   */
  private String uploadToMinio(long tenantId, long projectId, int stageNo, MultipartFile file) {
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
      lastUploadSha256 = hexOf(digest.digest());
      return objectKey;
    } catch (Exception ex) {
      log.warn("阶段证据上传 MinIO 失败: objectKey={} 原因: {}", objectKey, ex.getMessage());
      throw new IllegalArgumentException("上传 MinIO 失败: " + ex.getMessage(), ex);
    }
  }

  /** 兼容签名：multipart 路径的哈希已由 uploadToMinio 流式算出，这里只为显式对齐。 */
  private static String sha256Of(String objectKey, MultipartFile file) {
    return null; // 由 lastUploadSha256 提供，不再单独读取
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
  private void insertAutoEvidence(long tenantId, long projectId, int stageNo, String objectKey) {
    jdbcTemplate.update(
        """
        INSERT INTO project_stage_evidence
          (tenant_id, project_id, stage_no, evidence_type, file_or_link, sha256, description, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        tenantId, projectId, stageNo, TYPE_SCAN_RESULT, objectKey, null,
        "自动采集：最近已完成扫描的结果对象", "system");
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
    List<String> names = jdbcTemplate.query(
        "SELECT name FROM project WHERE id = ? AND tenant_id = ?",
        (rs, rowNum) -> rs.getString(1), projectId, tenantId);
    if (names.isEmpty()) {
      throw new NotFoundException("项目不存在或不属于当前租户: " + projectId);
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
