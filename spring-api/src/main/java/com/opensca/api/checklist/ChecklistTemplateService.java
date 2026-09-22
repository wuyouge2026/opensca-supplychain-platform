package com.opensca.api.checklist;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

/**
 * 检查表模板的预览与入库（设计文档 §4.2，第 ① 段范围）。
 *
 * <p>职责切分（§D.9）：<b>解析</b>在扫描服务（口径唯一实现），本类只做"存储 + 落库 + 判权 + 审计"。
 *
 * <p>两条硬约束：
 * <ul>
 *   <li><b>预览不落库</b>：{@code import/preview} 只把原件写到对象存储并返回解析结果，
 *       不产生任何模板/版本/条款行——否则每次点"预览"都会留下垃圾版本；</li>
 *   <li><b>绑定校验不过就拒绝入库</b>：扫描服务回传的 {@code bindingProblems} 非空时直接 400。
 *       宁可让人复核，也不要把自动回填绑定挂到错的条款上（静默挂错会算错分）。</li>
 * </ul>
 *
 * <p>判权就地做（{@code TenantScope.isAdmin()}）而不是改 {@code AuthInterceptor}：拦截器只有
 * "路径前缀 → ADMIN"的粗粒度表，表达不了"同一个 {@code /api/checklist/templates} 下
 * GET 对登录用户开放、POST 限管理员"。
 */
@Service
public class ChecklistTemplateService {

  private static final Logger log = LoggerFactory.getLogger(ChecklistTemplateService.class);

  /** 检查表文件大小上限；与扫描服务端点 {@code MAX_TEMPLATE_BYTES} 保持一致（20MB）。 */
  static final int MAX_TEMPLATE_BYTES = 20 * 1024 * 1024;

  /** 原件对象键前缀：{@code checklist-templates/{tenantId}/{checksum}.docx}。 */
  static final String OBJECT_KEY_PREFIX = "checklist-templates";

  /** docx 的 MIME 类型（对象存储里给它正常的 content-type，便于浏览器直接下载预览）。 */
  private static final String DOCX_CONTENT_TYPE =
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

  private final JdbcTemplate jdbcTemplate;
  private final MinioClient minioClient;
  private final AppProperties properties;
  private final TenantScope tenantScope;
  private final ChecklistEngineClient engineClient;
  private final AuditService auditService;

  public ChecklistTemplateService(
      JdbcTemplate jdbcTemplate,
      MinioClient minioClient,
      AppProperties properties,
      TenantScope tenantScope,
      ChecklistEngineClient engineClient,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.minioClient = minioClient;
    this.properties = properties;
    this.tenantScope = tenantScope;
    this.engineClient = engineClient;
    this.auditService = auditService;
  }

  /**
   * 解析检查表并暂存原件（**不落库**）。
   *
   * @param file 检查表 docx
   * @return 扫描服务的解析结果 + {@code objectKey}（供 commit 使用）
   * @throws ForbiddenException 非管理员
   * @throws IllegalArgumentException 文件为空/过大，或解析被拒（文件不合规、绑定校验未通过）
   */
  public Map<String, Object> preview(MultipartFile file) {
    requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    byte[] content = readTemplate(file);

    Map<String, Object> parsed = engineClient.parseTemplate(file.getOriginalFilename(), content);
    List<String> problems = stringList(parsed.get("bindingProblems"));
    if (!problems.isEmpty()) {
      throw new IllegalArgumentException(
          "检查表绑定校验未通过，拒绝入库（宁可让人复核，也不要把绑定挂到错的条款上）："
              + String.join("；", problems.subList(0, Math.min(3, problems.size()))));
    }

    String checksum = str(parsed.get("checksum"));
    if (checksum.isBlank()) {
      throw new IllegalStateException("解析结果缺少 checksum，无法作为版本标识");
    }
    String objectKey = OBJECT_KEY_PREFIX + "/" + tenantId + "/" + checksum + ".docx";
    putObject(objectKey, content, file.getContentType());

    Map<String, Object> result = new LinkedHashMap<>(parsed);
    result.put("objectKey", objectKey);
    result.putIfAbsent("sourceFormat", "docx");
    log.info("检查表预览完成：模板编码待定，条款 {} 条，checksum={}",
        parsed.get("itemCount"), checksum);
    return result;
  }

  /**
   * 模板入库：建模板（如需）→ 建版本（DRAFT）→ 落分组树 → 落条款（含 {@code auto_rule_code}）。
   *
   * <p>幂等：同 {@code template_id + source_checksum} 已存在时返回既有版本，不新建、不重复插条款。
   *
   * @param request 入库请求（载荷来自 {@link #preview}）
   * @return {@code {templateId, versionId, versionNo, itemCount, sectionCount, boundCount, idempotent}}
   * @throws ForbiddenException 非管理员
   * @throws IllegalArgumentException 分组路径缺失或条款指向不存在的分组
   */
  @Transactional
  public Map<String, Object> commit(ImportCommitRequest request) {
    requireAdmin();
    Long tenantId = tenantScope.requireTenantId();

    long templateId = ensureTemplate(
        tenantId, request.templateCode(), request.templateName(), request.domainLabel());

    Optional<Long> existing = findVersionByChecksum(templateId, request.checksum());
    if (existing.isPresent()) {
      long versionId = existing.get();
      int itemCount = countItems(versionId);
      log.info("检查表入库幂等命中：template={} version={}（checksum 已存在）", templateId, versionId);
      return result(templateId, versionId, versionNo(versionId), itemCount, 0, 0, true);
    }

    int versionNo = nextVersionNo(templateId);
    long versionId = insertVersion(templateId, versionNo, request);
    Map<String, Long> sectionIds = insertSections(versionId, request.sections());
    int boundCount = insertItems(versionId, request.items(), sectionIds);
    jdbcTemplate.update("UPDATE checklist_template_version SET item_count = ? WHERE id = ?",
        request.items().size(), versionId);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("templateId", templateId);
    detail.put("versionId", versionId);
    detail.put("versionNo", versionNo);
    detail.put("checksum", request.checksum());
    detail.put("itemCount", request.items().size());
    detail.put("sectionCount", sectionIds.size());
    detail.put("boundCount", boundCount);
    auditService.record(null, AuditService.ACTION_CHECKLIST_TEMPLATE_IMPORT,
        "checklist_template_version", String.valueOf(versionId), detail);

    log.info("检查表入库完成：template={} version={} 条款 {} 条，其中绑定自动回填规则 {} 条",
        templateId, versionId, request.items().size(), boundCount);
    return result(templateId, versionId, versionNo, request.items().size(), sectionIds.size(), boundCount, false);
  }

  /**
   * 租户下的模板列表（含最新版本）。
   *
   * <p>为什么带最新版本：建作业必须选一个**已发布**的版本，而前端原先只能手填版本 ID
   * （后端没有列版本的接口）。一次把“最新版本 + 它是否已发布”带出来，前端就能下拉选。
   *
   * @return 每个模板一行：{templateId, code, name, domainLabel, status, latestVersion?}
   *     （最新版本可能为空 → 只入库过没建过版本）
   */
  public List<Map<String, Object>> listTemplates() {
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query(
        """
        SELECT t.id, t.code, t.name, t.domain_label, t.status,
               v.id AS version_id, v.version_no, v.status AS version_status,
               v.item_count, v.released_at, v.released_by
        FROM checklist_template t
        LEFT JOIN checklist_template_version v ON v.id = (
            SELECT v2.id FROM checklist_template_version v2
            WHERE v2.template_id = t.id
            ORDER BY v2.version_no DESC
            LIMIT 1
        )
        WHERE t.tenant_id = ?
        ORDER BY t.id DESC
        """,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("templateId", rs.getLong("id"));
          row.put("code", rs.getString("code"));
          row.put("name", rs.getString("name"));
          row.put("domainLabel", rs.getString("domain_label"));
          row.put("status", rs.getString("status"));
          long versionId = rs.getLong("version_id");
          if (versionId > 0) {
            Map<String, Object> version = new LinkedHashMap<>();
            version.put("versionId", versionId);
            version.put("versionNo", rs.getInt("version_no"));
            version.put("status", rs.getString("version_status"));
            version.put("itemCount", rs.getInt("item_count"));
            version.put("releasedBy", rs.getString("released_by"));
            version.put("releasedAt", String.valueOf(rs.getTimestamp("released_at")));
            row.put("latestVersion", version);
          }
          return row;
        },
        tenantId);
  }

  /**
   * 发布模板版本（DRAFT → RELEASED）。发布是作业创建的前置条件（设计 §4.2）。
   *
   * @param versionId 版本 ID
   * @return {@code {versionId, status, itemCount}}
   * @throws ForbiddenException 非管理员
   * @throws NotFoundException 版本不存在或不属于当前租户（越权与不存在同一错误）
   * @throws IllegalArgumentException 状态不是 DRAFT，或版本里没有条款
   */
  @Transactional
  public Map<String, Object> releaseVersion(long versionId) {
    requireAdmin();
    Long tenantId = tenantScope.requireTenantId();

    Map<String, Object> version = jdbcTemplate.query(
        """
        SELECT v.status, v.item_count
        FROM checklist_template_version v
        JOIN checklist_template t ON t.id = v.template_id
        WHERE v.id = ? AND t.tenant_id = ?
        """,
        rs -> rs.next()
            ? Map.of("status", rs.getString("status"),
                     "itemCount", rs.getInt("item_count"))
            : null,
        versionId, tenantId);
    if (version == null) {
      throw new NotFoundException("模板版本不存在");
    }

    String status = String.valueOf(version.get("status"));
    if (!"DRAFT".equals(status)) {
      throw new IllegalArgumentException("只有 DRAFT 版本可以发布，当前状态：" + status);
    }
    int itemCount = ((Number) version.get("itemCount")).intValue();
    if (itemCount <= 0) {
      throw new IllegalArgumentException("版本里没有条款，不能发布");
    }

    jdbcTemplate.update(
        """
        UPDATE checklist_template_version
        SET status = 'RELEASED', released_at = NOW(), released_by = ?
        WHERE id = ?
        """,
        tenantScope.currentUsername(), versionId);
    auditService.record(null, AuditService.ACTION_CHECKLIST_VERSION_RELEASE,
        "checklist_template_version", String.valueOf(versionId),
        Map.of("from", status, "to", "RELEASED", "itemCount", itemCount));

    log.info("检查表版本已发布：version={} 条款 {} 条", versionId, itemCount);
    return Map.of("versionId", versionId, "status", "RELEASED", "itemCount", itemCount);
  }

  // ── 落库 ────────────────────────────────────────────────────────────

  private long ensureTemplate(Long tenantId, String code, String name, String domainLabel) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM checklist_template WHERE tenant_id = ? AND code = ?",
        (rs, rowNum) -> rs.getLong(1), tenantId, code);
    if (!ids.isEmpty()) {
      return ids.get(0);
    }
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO checklist_template (tenant_id, code, name, domain_label, status, created_by)
          VALUES (?, ?, ?, ?, 'ACTIVE', ?)
          """,
          new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setString(2, code);
      ps.setString(3, name);
      ps.setString(4, domainLabel == null ? "" : domainLabel);
      ps.setString(5, tenantScope.currentUsername());
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  private Optional<Long> findVersionByChecksum(long templateId, String checksum) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM checklist_template_version WHERE template_id = ? AND source_checksum = ?",
        (rs, rowNum) -> rs.getLong(1), templateId, checksum);
    return ids.isEmpty() ? Optional.empty() : Optional.of(ids.get(0));
  }

  private int nextVersionNo(long templateId) {
    Integer max = jdbcTemplate.queryForObject(
        "SELECT COALESCE(MAX(version_no), 0) FROM checklist_template_version WHERE template_id = ?",
        Integer.class, templateId);
    return (max == null ? 0 : max) + 1;
  }

  private long insertVersion(long templateId, int versionNo, ImportCommitRequest request) {
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO checklist_template_version
            (template_id, version_no, status, source_object_key, source_checksum, source_format, item_count)
          VALUES (?, ?, 'DRAFT', ?, ?, 'docx', 0)
          """,
          new String[] {"id"});
      ps.setLong(1, templateId);
      ps.setInt(2, versionNo);
      ps.setString(3, request.objectKey());
      ps.setString(4, request.checksum());
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  /**
   * 按层级顺序插分组树。
   *
   * <p>为什么必须先按 {@code level} 排序：子节点的 {@code parent_id} 要引用父节点已生成的主键，
   * 乱序插入会插出孤儿或直接 NPE。
   */
  private Map<String, Long> insertSections(long versionId, List<ImportCommitRequest.SectionPayload> sections) {
    Map<String, Long> ids = new LinkedHashMap<>();
    List<ImportCommitRequest.SectionPayload> ordered = sections.stream()
        .sorted((left, right) -> Integer.compare(left.level(), right.level()))
        .toList();
    for (ImportCommitRequest.SectionPayload section : ordered) {
      Long parentId = section.parentPath() == null || section.parentPath().isBlank()
          ? null
          : ids.get(section.parentPath());
      if (parentId == null && section.parentPath() != null && !section.parentPath().isBlank()) {
        throw new IllegalArgumentException(
            "分组层级不完整：节点 " + section.path() + " 的父节点 " + section.parentPath() + " 未出现");
      }
      KeyHolder keyHolder = new GeneratedKeyHolder();
      jdbcTemplate.update(con -> {
        var ps = con.prepareStatement(
            """
            INSERT INTO checklist_section (version_id, parent_id, level, name, path, sort_order)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            new String[] {"id"});
        ps.setLong(1, versionId);
        if (parentId == null) {
          ps.setNull(2, java.sql.Types.BIGINT);
        } else {
          ps.setLong(2, parentId);
        }
        ps.setInt(3, section.level());
        ps.setString(4, section.name());
        ps.setString(5, section.path());
        ps.setInt(6, section.sortOrder());
        return ps;
      }, keyHolder);
      ids.put(section.path(), keyHolder.getKey().longValue());
    }
    return ids;
  }

  /**
   * 落条款快照。
   *
   * @return 已绑定自动回填规则的条款数（供日志与响应核对）
   * @throws IllegalArgumentException 条款指向不存在的分组路径
   */
  private int insertItems(
      long versionId, List<ImportCommitRequest.ItemPayload> items, Map<String, Long> sectionIds) {
    int bound = 0;
    for (ImportCommitRequest.ItemPayload item : items) {
      Long sectionId = sectionIds.get(item.sectionPath());
      if (sectionId == null) {
        throw new IllegalArgumentException(
            "条款 " + item.itemNo() + " 指向不存在的分组路径：" + item.sectionPath());
      }
      String ruleCode = item.autoRuleCode() == null || item.autoRuleCode().isBlank()
          ? null
          : item.autoRuleCode();
      if (ruleCode != null) {
        bound++;
      }
      jdbcTemplate.update(
          """
          INSERT INTO checklist_item
            (version_id, section_id, item_no, sort_order, category, content, content_raw,
             is_key, auto_rule_code, full_score)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 2.00)
          """,
          versionId, sectionId, item.itemNo(), item.sortOrder(),
          item.category() == null || item.category().isBlank() ? "MANAGEMENT" : item.category(),
          item.content(), item.contentRaw() == null ? "" : item.contentRaw(),
          item.isKey() ? 1 : 0, ruleCode);
    }
    return bound;
  }

  private int countItems(long versionId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM checklist_item WHERE version_id = ?", Integer.class, versionId);
    return count == null ? 0 : count;
  }

  private int versionNo(long versionId) {
    Integer no = jdbcTemplate.queryForObject(
        "SELECT version_no FROM checklist_template_version WHERE id = ?", Integer.class, versionId);
    return no == null ? 0 : no;
  }

  private Map<String, Object> result(long templateId, long versionId, int versionNo, int itemCount,
                                     int sectionCount, int boundCount, boolean idempotent) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("templateId", templateId);
    body.put("versionId", versionId);
    body.put("versionNo", versionNo);
    body.put("itemCount", itemCount);
    body.put("sectionCount", sectionCount);
    body.put("boundCount", boundCount);
    body.put("idempotent", idempotent);
    return body;
  }

  // ── 文件与对象存储 ───────────────────────────────────────────────────

  private byte[] readTemplate(MultipartFile file) {
    if (file == null || file.isEmpty()) {
      throw new IllegalArgumentException("检查表文件为空");
    }
    if (file.getSize() > MAX_TEMPLATE_BYTES) {
      throw new IllegalArgumentException(
          "检查表文件过大：" + file.getSize() + " 字节，上限 " + MAX_TEMPLATE_BYTES + " 字节");
    }
    try {
      return file.getBytes();
    } catch (IOException ex) {
      throw new IllegalStateException("读取检查表文件失败：" + ex.getMessage(), ex);
    }
  }

  /** 原件留档：{@code checklist_template_version.source_object_key} 是 NOT NULL，必须落存储。 */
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
          .contentType(contentType == null || contentType.isBlank() ? DOCX_CONTENT_TYPE : contentType)
          .build());
    } catch (Exception ex) {
      throw new IllegalStateException("检查表原件写入对象存储失败：" + ex.getMessage(), ex);
    }
  }

  // ── 判权与工具 ───────────────────────────────────────────────────────

  /** 模板导入属 ADMIN 动作（设计 §4.5）。 */
  private void requireAdmin() {
    if (!tenantScope.isAdmin()) {
      throw new ForbiddenException("权限不足，需要 ADMIN 角色");
    }
  }

  @SuppressWarnings("unchecked")
  private static List<String> stringList(Object value) {
    return value instanceof List<?> list
        ? list.stream().map(String::valueOf).toList()
        : List.of();
  }

  private static String str(Object value) {
    return value == null ? "" : String.valueOf(value);
  }

  /** 供健康检查/调试：确认扫描服务地址已配置。 */
  Map<String, Object> target() {
    return engineClient.describeTarget();
  }
}