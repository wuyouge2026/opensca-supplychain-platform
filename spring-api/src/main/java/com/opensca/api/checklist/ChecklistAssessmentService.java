package com.opensca.api.checklist;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.GetObjectArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.RemoveObjectArgs;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.security.MessageDigest;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.InputStreamResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

/**
 * 检查表评估作业：创建、绑定扫描、自动回填落库、应答查询（设计 §4.3 的 P0 部分）。
 *
 * <p>职责切分（§D.9）：<b>口径</b>（规则判据、冲突消解、得分）在扫描服务，
 * 本类只做"取数 → 调引擎 → 落库 → 审计"。
 *
 * <p>两条硬约束：
 * <ul>
 *   <li><b>自动回填只写 machine_* 与生效值</b>，**永不写 {@code verdict}**（人工判定）；
 *       人工没填过时保持 {@code NOT_ASSESSED}，不会因为跑了一次回填就变成"已评估"；</li>
 *   <li><b>冲突消解与得分不由本类计算</b>：由扫描服务返回 {@code effectiveVerdict /
 *       conflictType / score}，本类原样落库——否则就是两份口径。</li>
 * </ul>
 */
@Service
public class ChecklistAssessmentService {

  private static final Logger log = LoggerFactory.getLogger(ChecklistAssessmentService.class);

  /** 作业默认状态（状态机在后续切片实现 submit/review/lock）。 */
  static final String STATUS_DRAFT = "DRAFT";
  static final String STATUS_SUBMITTED = "SUBMITTED";
  static final String STATUS_REVIEWED = "REVIEWED";
  static final String STATUS_LOCKED = "LOCKED";

  /** 允许的作业状态与跃迁：主路径 DRAFT→SUBMITTED→REVIEWED→LOCKED；重开回 DRAFT。 */
  private static final Set<String> STATUSES =
      Set.of(STATUS_DRAFT, STATUS_SUBMITTED, STATUS_REVIEWED, STATUS_LOCKED);

  private static final Map<String, Set<String>> ALLOWED_TRANSITIONS = Map.of(
      STATUS_DRAFT, Set.of(STATUS_SUBMITTED),
      STATUS_SUBMITTED, Set.of(STATUS_REVIEWED),
      STATUS_REVIEWED, Set.of(STATUS_LOCKED, STATUS_DRAFT),
      STATUS_LOCKED, Set.of(STATUS_DRAFT));

  /** 证据附件大小上限（20MB）；超限返回可读 400。 */
  static final int MAX_EVIDENCE_BYTES = 20 * 1024 * 1024;

  /** 证据对象键前缀：{@code checklist-evidence/{tenantId}/{assessmentId}/{uuid}.ext}。 */
  static final String EVIDENCE_OBJECT_PREFIX = "checklist-evidence";

  /** 上传附件缺省证据类型（表列缺省是 TEXT，用于纯文本证据；附件显式落 FILE）。 */
  static final String DEFAULT_EVIDENCE_TYPE = "FILE";

  private static final int EVIDENCE_TYPE_MAX = 16;
  private static final int EVIDENCE_NOTE_MAX = 10_000;
  private static final int EVIDENCE_FILE_NAME_MAX = 255;
  private static final int EVIDENCE_CONTENT_TYPE_MAX = 128;
  private static final int REVIEW_NOTE_MAX = 4_000;
  private static final int REOPEN_REASON_MAX = 1_000;

  /** 与 V12 的 {@code machine_reason}/{@code conflict_reason} 列宽一致；超长夹取而不是让整批回滚。 */
  static final int REASON_MAX = 500;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final ChecklistFactAssembler factAssembler;
  private final ChecklistEngineClient engineClient;
  private final JsonSupport json;
  private final MinioClient minioClient;
  private final AppProperties properties;

  public ChecklistAssessmentService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      ChecklistFactAssembler factAssembler,
      ChecklistEngineClient engineClient,
      JsonSupport json,
      MinioClient minioClient,
      AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.factAssembler = factAssembler;
    this.engineClient = engineClient;
    this.json = json;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  /**
   * 创建作业。
   *
   * @param projectId 项目 ID（必须是当前租户的项目）
   * @param templateVersionId 模板版本（必须是本租户且已发布）
   * @param name 作业名
   * @param assessorOrg 被评估方
   * @return {@code {assessmentId, status, itemTotal}}
   * @throws NotFoundException 项目或版本不存在/不属于本租户
   * @throws IllegalArgumentException 版本未发布
   */
  @Transactional
  public Map<String, Object> create(long projectId, long templateVersionId, String name, String assessorOrg) {
    return create("PROJECT", projectId, null, templateVersionId, name, assessorOrg);
  }

  /**
   * 创建作业（支持两种评估对象口径，见 V16 迁移注释）：
   *
   * <ul>
   *   <li>{@code scope=PROJECT}：单软件评估（既有语义，project 必填）；</li>
   *   <li>{@code scope=CUSTOMER}：客户级管理评估——按客户只做一次，事实取客户下全部软件的
   *       并集聚合（{@link ChecklistFactAssembler#assembleForCustomer}），project 可空。</li>
   * </ul>
   */
  public Map<String, Object> create(String scope, Long projectId, Long customerId,
                                    long templateVersionId, String name, String assessorOrg) {
    String resolvedScope = "CUSTOMER".equals(scope) ? "CUSTOMER" : "PROJECT";
    if ("CUSTOMER".equals(resolvedScope)) {
      if (customerId == null) {
        throw new IllegalArgumentException("客户级评估必须指定 customerId");
      }
    } else {
      if (projectId == null) {
        throw new IllegalArgumentException("单软件评估必须指定 projectId");
      }
    }
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null && "CUSTOMER".equals(resolvedScope)
        && !sessionCustomerId.equals(customerId)) {
      throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
    }
    if ("CUSTOMER".equals(resolvedScope)) {
      Integer customerFound = jdbcTemplate.queryForObject(
          "SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?",
          Integer.class, customerId, tenantId);
      if (customerFound == null || customerFound == 0) {
        throw new NotFoundException("客户不存在: " + customerId);
      }
    } else {
      requireProject(tenantId, projectId);
    }

    Map<String, Object> version = jdbcTemplate.query(
        """
        SELECT v.status, v.item_count
        FROM checklist_template_version v
        JOIN checklist_template t ON t.id = v.template_id
        WHERE v.id = ? AND t.tenant_id = ?
        """,
        rs -> rs.next()
            ? Map.of("status", rs.getString("status"), "itemCount", rs.getInt("item_count"))
            : null,
        templateVersionId, tenantId);
    if (version == null) {
      throw new NotFoundException("模板版本不存在");
    }
    if (!"RELEASED".equals(String.valueOf(version.get("status")))) {
      throw new IllegalArgumentException(
          "只能基于已发布的模板版本建作业，当前状态：" + version.get("status"));
    }

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO checklist_assessment
            (tenant_id, project_id, customer_id, scope, template_version_id, name, assessor_org, status, created_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'DRAFT', ?)
          """,
          new String[] {"id"});
      ps.setLong(1, tenantId);
      if ("CUSTOMER".equals(resolvedScope)) {
        ps.setNull(2, java.sql.Types.BIGINT);
        ps.setLong(3, customerId);
      } else {
        ps.setLong(2, projectId);
        ps.setNull(3, java.sql.Types.BIGINT);
      }
      ps.setString(4, resolvedScope);
      ps.setLong(5, templateVersionId);
      ps.setString(6, name);
      ps.setString(7, assessorOrg == null ? "" : assessorOrg);
      ps.setString(8, tenantScope.currentUsername());
      return ps;
    }, keyHolder);
    long assessmentId = keyHolder.getKey().longValue();

    Map<String, Object> auditDetail = new LinkedHashMap<>();
    auditDetail.put("scope", resolvedScope);
    auditDetail.put("templateVersionId", templateVersionId);
    auditDetail.put("name", name);
    if ("CUSTOMER".equals(resolvedScope)) {
      auditDetail.put("customerId", customerId);
    } else {
      auditDetail.put("projectId", projectId);
    }
    auditService.record(null, AuditService.ACTION_CHECKLIST_ASSESSMENT_CREATE,
        "checklist_assessment", String.valueOf(assessmentId), auditDetail);
    log.info("检查表作业已创建：id={} scope={} project={} customer={} version={}",
        assessmentId, resolvedScope, projectId, customerId, templateVersionId);
    return Map.of("assessmentId", assessmentId, "status", STATUS_DRAFT,
        "itemTotal", ((Number) version.get("itemCount")).intValue());
  }

  /**
   * 作业列表（含进度与冲突数）。
   *
   * @param projectId 可选项目过滤
   * @return 作业行列表（{@code templateVersionNo} 为版本号，供界面直接显示 vN；0 表示版本行缺失，不编造）
   */
  public List<Map<String, Object>> list(Long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String customerClause = sessionCustomerId == null ? ""
        : " AND (a.customer_id = ? OR a.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))";
    String sql = """
        SELECT a.id, a.project_id, p.name AS project_name, a.template_version_id,
               v.version_no AS template_version_no, a.name,
               a.assessor_org, a.status, a.created_at,
               (SELECT COUNT(*) FROM checklist_item i WHERE i.version_id = a.template_version_id)
                 AS item_total,
               (SELECT COUNT(*) FROM checklist_response r
                 WHERE r.assessment_id = a.id AND r.verdict <> 'NOT_ASSESSED') AS assessed,
               (SELECT COUNT(*) FROM checklist_response r
                 WHERE r.assessment_id = a.id AND r.conflict_flag = 1) AS conflict_count
        FROM checklist_assessment a
        LEFT JOIN project p ON p.id = a.project_id
        LEFT JOIN checklist_template_version v ON v.id = a.template_version_id
        WHERE a.tenant_id = ? AND (? IS NULL OR a.project_id = ?)
        """ + customerClause + "\n ORDER BY a.id DESC";
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    params.add(projectId);
    params.add(projectId);
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
      params.add(tenantId);
      params.add(sessionCustomerId);
    }
    return jdbcTemplate.query(sql,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("assessmentId", rs.getLong("id"));
          long pid = rs.getLong("project_id");
          row.put("projectId", rs.wasNull() ? null : pid);
          row.put("projectName", rs.getString("project_name"));
          row.put("templateVersionId", rs.getLong("template_version_id"));
          row.put("templateVersionNo", rs.getInt("template_version_no"));
          row.put("name", rs.getString("name"));
          row.put("assessorOrg", rs.getString("assessor_org"));
          row.put("status", rs.getString("status"));
          row.put("progress", Map.of("assessed", rs.getInt("assessed"),
              "total", rs.getInt("item_total")));
          row.put("conflictCount", rs.getInt("conflict_count"));
          return row;
        },
        params.toArray());
  }

  /**
   * 作业详情（含绑定的扫描任务）。
   *
   * @param assessmentId 作业 ID
   * @return 作业头 + 绑定扫描
   * @throws NotFoundException 不属于当前租户或不存在
   */
  public Map<String, Object> get(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);

    List<Map<String, Object>> scans = jdbcTemplate.query(
        """
        SELECT s.scan_task_id, s.is_primary, t.status
        FROM checklist_assessment_scan s
        JOIN scan_task t ON t.id = s.scan_task_id
        WHERE s.assessment_id = ?
        ORDER BY s.is_primary DESC, s.id
        """,
        (rs, rowNum) -> Map.<String, Object>of(
            "scanTaskId", rs.getLong("scan_task_id"),
            "isPrimary", rs.getInt("is_primary") == 1,
            "status", String.valueOf(rs.getString("status"))),
        assessmentId);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("assessmentId", assessment.id());
    body.put("projectId", assessment.projectId());
    body.put("templateVersionId", assessment.templateVersionId());
    body.put("templateVersionNo", assessment.templateVersionNo());
    body.put("name", assessment.name());
    body.put("assessorOrg", assessment.assessorOrg());
    body.put("status", assessment.status());
    body.put("rowVersion", assessment.rowVersion());
    body.put("scans", scans);
    return body;
  }

  // ── 生命周期（P1-3）：提交 / 复核 / 锁定 / 重开 ─────────────────────

  /**
   * 提交作业：{@code DRAFT → SUBMITTED}，写 {@code submitted_at}，并在首次提交时补
   * {@code started_at}。
   *
   * <p>提交后作业冻结（所有填写/证据/报告生成写路径拒绝），等待复核。
   *
   * @param assessmentId 作业 ID（必须属于当前租户）
   * @return {@code {assessmentId, fromStatus, status, rowVersion}}
   * @throws NotFoundException 作业不存在或跨租户
   * @throws StateConflictException 非法跃迁或并发改判
   */
  @Transactional
  public Map<String, Object> submit(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    String current = assertTransition(assessment, STATUS_SUBMITTED);
    int updated = jdbcTemplate.update(
        """
        UPDATE checklist_assessment
           SET status = ?, started_at = COALESCE(started_at, CURRENT_TIMESTAMP),
               submitted_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP,
               row_version = row_version + 1
         WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?
        """,
        STATUS_SUBMITTED, assessmentId, tenantId, current.toLowerCase(Locale.ROOT),
        assessment.rowVersion());
    requireSingleTransition(updated, assessmentId);
    String actor = tenantScope.currentUsername();
    auditService.record(actor, AuditService.ACTION_CHECKLIST_ASSESSMENT_SUBMITTED,
        "checklist_assessment", String.valueOf(assessmentId),
        transitionDetail(assessment, current, STATUS_SUBMITTED));
    log.info("检查表作业已提交：assessment={} {} -> {}", assessmentId, current, STATUS_SUBMITTED);
    return transitionResult(assessment, current, STATUS_SUBMITTED);
  }

  /**
   * 复核作业：{@code SUBMITTED → REVIEWED}，写 {@code reviewed_at}。
   *
   * <p>可选复核说明存进现有 {@code signer_json} 的 {@code review} 键（不新增列）：
   * {@code {"review":{"note":"...","reviewedBy":"...","reviewedAt":"..."}}}，保留该列里既有的
   * 签署栏参数。复核动作本身也记审计。
   *
   * @param assessmentId 作业 ID（必须属于当前租户）
   * @param note 可选复核说明（≤4000 字符）
   * @return {@code {assessmentId, fromStatus, status, rowVersion}}
   * @throws NotFoundException 作业不存在或跨租户
   * @throws StateConflictException 非法跃迁或并发改判
   */
  @Transactional
  public Map<String, Object> review(long assessmentId, String note) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    String current = assertTransition(assessment, STATUS_REVIEWED);
    String normalizedNote = normalizeOptionalText(note, "复核说明", REVIEW_NOTE_MAX);
    String actor = tenantScope.currentUsername();

    Map<String, Object> signer = new LinkedHashMap<>(json.readMap(assessment.signerJson()));
    Map<String, Object> review = new LinkedHashMap<>();
    if (normalizedNote != null) {
      review.put("note", normalizedNote);
    }
    review.put("reviewedBy", actor);
    review.put("reviewedAt", Instant.now().toString());
    signer.put("review", review);
    String signerJson = json.write(signer);

    int updated = jdbcTemplate.update(
        """
        UPDATE checklist_assessment
           SET status = ?, reviewed_at = CURRENT_TIMESTAMP, signer_json = CAST(? AS JSON),
               updated_at = CURRENT_TIMESTAMP, row_version = row_version + 1
         WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?
        """,
        STATUS_REVIEWED, signerJson, assessmentId, tenantId,
        current.toLowerCase(Locale.ROOT), assessment.rowVersion());
    requireSingleTransition(updated, assessmentId);

    Map<String, Object> detail = transitionDetail(assessment, current, STATUS_REVIEWED);
    detail.put("note", normalizedNote);
    auditService.record(actor, AuditService.ACTION_CHECKLIST_ASSESSMENT_REVIEWED,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表作业已复核：assessment={} {} -> {}", assessmentId, current, STATUS_REVIEWED);
    return transitionResult(assessment, current, STATUS_REVIEWED);
  }

  /**
   * 锁定作业：{@code REVIEWED → LOCKED}，写 {@code locked_at} 与
   * {@code locked_by = 当前用户}。锁定后全部写路径拒绝（仅可重开为 DRAFT）。
   *
   * @param assessmentId 作业 ID（必须属于当前租户）
   * @return {@code {assessmentId, fromStatus, status, rowVersion}}
   * @throws NotFoundException 作业不存在或跨租户
   * @throws StateConflictException 非法跃迁或并发改判
   */
  @Transactional
  public Map<String, Object> lock(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    String current = assertTransition(assessment, STATUS_LOCKED);
    String actor = tenantScope.currentUsername();
    int updated = jdbcTemplate.update(
        """
        UPDATE checklist_assessment
           SET status = ?, locked_at = CURRENT_TIMESTAMP, locked_by = ?,
               updated_at = CURRENT_TIMESTAMP, row_version = row_version + 1
         WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?
        """,
        STATUS_LOCKED, actor, assessmentId, tenantId, current.toLowerCase(Locale.ROOT),
        assessment.rowVersion());
    requireSingleTransition(updated, assessmentId);
    Map<String, Object> detail = transitionDetail(assessment, current, STATUS_LOCKED);
    detail.put("lockedBy", actor);
    auditService.record(actor, AuditService.ACTION_CHECKLIST_ASSESSMENT_LOCKED,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表作业已锁定：assessment={} {} -> {} by={}",
        assessmentId, current, STATUS_LOCKED, actor);
    return transitionResult(assessment, current, STATUS_LOCKED);
  }

  /**
   * 重开作业：{@code REVIEWED / LOCKED → DRAFT}，清空锁定与提交/复核时间戳
   * （{@code locked_at / locked_by / submitted_at / reviewed_at}）以便重新编辑。
   *
   * <p>谁能重开：与其它写路径一致，需要 {@code checklist:manage}（V33 授予 ADMIN/USER）；
   * 动作与原因写入审计，历史不因清空时间戳而丢失。
   *
   * @param assessmentId 作业 ID（必须属于当前租户）
   * @param reason 可选重开原因（≤1000 字符，仅记审计）
   * @return {@code {assessmentId, fromStatus, status, rowVersion}}
   * @throws NotFoundException 作业不存在或跨租户
   * @throws StateConflictException 仅在 REVIEWED/LOCKED 可重开，其余状态 409
   */
  @Transactional
  public Map<String, Object> reopen(long assessmentId, String reason) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    String current = assertTransition(assessment, STATUS_DRAFT);
    String normalizedReason = normalizeOptionalText(reason, "重开原因", REOPEN_REASON_MAX);
    int updated = jdbcTemplate.update(
        """
        UPDATE checklist_assessment
           SET status = ?, submitted_at = NULL, reviewed_at = NULL,
               locked_at = NULL, locked_by = NULL,
               updated_at = CURRENT_TIMESTAMP, row_version = row_version + 1
         WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?
        """,
        STATUS_DRAFT, assessmentId, tenantId, current.toLowerCase(Locale.ROOT),
        assessment.rowVersion());
    requireSingleTransition(updated, assessmentId);
    String actor = tenantScope.currentUsername();
    Map<String, Object> detail = transitionDetail(assessment, current, STATUS_DRAFT);
    detail.put("reason", normalizedReason);
    auditService.record(actor, AuditService.ACTION_CHECKLIST_ASSESSMENT_REOPENED,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表作业已重开：assessment={} {} -> {} by={}",
        assessmentId, current, STATUS_DRAFT, actor);
    return transitionResult(assessment, current, STATUS_DRAFT);
  }

  /**
   * 删除评估作业：**仅 DRAFT 可删**；SUBMITTED/REVIEWED/LOCKED 一律可读 409（先重开为 DRAFT）。
   *
   * <p>为什么要状态门而不是放开已提交作业的删除：提交/复核/锁定后的作业已经是审计口径的一部分
   * （评估结论、复核人、锁定人），静默物理删除等于抹掉一段评估历史——要改就先重开为 DRAFT，
   * 重开动作本身有审计，删的始终是"还没进入流转的草稿"。
   *
   * <p>级联范围（单事务，见本类 {@code @Transactional}）：按子表外键的反向顺序逐张显式删除——
   * {@code checklist_assessment_scan / checklist_response / checklist_evidence /
   * checklist_manual_fact / checklist_assessment_summary}，最后删 {@code checklist_assessment}
   * 本身。子表没有 {@code tenant_id} 列，租户谓词用父表子查询兜一层
   * （{@code assessment_id IN (SELECT id FROM checklist_assessment WHERE id = ? AND tenant_id = ?)}）：
   * 作业查找本身已按租户 404，这是 belt-and-braces，不依赖某个子表被漏删时的 FK 报错暴露问题。
   *
   * <p>MinIO 证据清理是**尽力而为**：先收集 {@code object_keys}（DB 删除前），DB 级联完成后逐个
   * 删除 {@code checklist-evidence/{tenant}/{assessment}/} 前缀下的对象（与 {@link #deleteEvidence}
   * 同款 {@code removeObject} 模式）。对象删除失败只 WARN 不回滚——库行已经删了，把请求变成 500
   * 只会误导调用方重试一个已经不存在的作业；残留对象可按前缀离线清理。
   *
   * <p><b>报告刻意保留</b>：{@code report} 行（{@code report.assessment_id} 为 ON DELETE SET NULL，
   * V12）与其 MinIO 对象不动——报告是独立交付物，客户可能还需要它；作业删除后报告仍在报告中心，
   * {@code assessment_id} 置 NULL 由数据库完成。
   *
   * @param assessmentId 作业 ID（必须属于当前租户，跨租户 404）
   * @return {@code {assessmentId, deleted:true, evidenceCount, responsesCount}}
   * @throws NotFoundException 作业不存在或跨租户
   * @throws StateConflictException 非 DRAFT 状态
   */
  @Transactional
  public Map<String, Object> deleteAssessment(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    String current = normalizeExistingStatus(assessment.status());
    if (!STATUS_DRAFT.equals(current)) {
      throw new StateConflictException("检查表作业状态为 " + current
          + "，不可删除（已提交/已评审/已锁定的作业不可删除；请先重开为 DRAFT）");
    }

    // 证据对象键必须在 DB 删除前收集：行删了就再也查不到了
    List<String> evidenceObjectKeys = jdbcTemplate.query(
        "SELECT object_key FROM checklist_evidence WHERE assessment_id = ?",
        (rs, rowNum) -> rs.getString(1), assessmentId);

    // 子表删除顺序与依赖一致；租户谓词走父表子查询（子表没有 tenant_id 列）
    String tenantSubquery =
        " WHERE assessment_id IN "
            + "(SELECT id FROM checklist_assessment WHERE id = ? AND tenant_id = ?)";
    int scans = jdbcTemplate.update("DELETE FROM checklist_assessment_scan" + tenantSubquery,
        assessmentId, tenantId);
    int responses = jdbcTemplate.update("DELETE FROM checklist_response" + tenantSubquery,
        assessmentId, tenantId);
    int evidence = jdbcTemplate.update("DELETE FROM checklist_evidence" + tenantSubquery,
        assessmentId, tenantId);
    jdbcTemplate.update("DELETE FROM checklist_manual_fact" + tenantSubquery,
        assessmentId, tenantId);
    jdbcTemplate.update("DELETE FROM checklist_assessment_summary" + tenantSubquery,
        assessmentId, tenantId);
    int deleted = jdbcTemplate.update(
        "DELETE FROM checklist_assessment WHERE id = ? AND tenant_id = ?",
        assessmentId, tenantId);
    if (deleted == 0) {
      // 走到这里说明头行在事务内被并发删除；可读 409 而不是让用户看到一个成功但没删的假象
      throw new StateConflictException("检查表作业状态已变更，请刷新后重试: " + assessmentId);
    }

    // 尽力清理 MinIO 证据对象（失败只告警，不回滚已提交的 DB 删除）
    for (String objectKey : evidenceObjectKeys) {
      if (objectKey == null || objectKey.isBlank()) {
        continue;
      }
      try {
        String bucket = properties.getMinio().getBucket();
        minioClient.removeObject(RemoveObjectArgs.builder()
            .bucket(bucket)
            .object(objectKey)
            .build());
      } catch (Exception ex) {
        log.warn("删除作业证据对象失败（数据库行已删除）：assessment={} objectKey={} err={}",
            assessmentId, objectKey, ex.getMessage());
      }
    }

    String actor = tenantScope.currentUsername();
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("assessmentId", assessment.id());
    detail.put("name", assessment.name());
    detail.put("scope", assessment.scope());
    detail.put("status", current);
    detail.put("evidenceCount", evidence);
    detail.put("responsesCount", responses);
    detail.put("scansCount", scans);
    detail.put("evidenceObjectsCleanup", evidenceObjectKeys.size());
    auditService.record(actor, AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表作业已删除：assessment={} name={} 应答 {} 条 / 证据 {} 条（报告行保留）",
        assessmentId, assessment.name(), responses, evidence);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("assessmentId", assessmentId);
    body.put("deleted", true);
    body.put("evidenceCount", evidence);
    body.put("responsesCount", responses);
    return body;
  }

  /** 状态机校验并返回当前规范化状态；非法跃迁抛 409。 */
  private static String assertTransition(AssessmentRow assessment, String target) {
    String current = normalizeExistingStatus(assessment.status());
    Set<String> allowed = ALLOWED_TRANSITIONS.getOrDefault(current, Set.of());
    if (!allowed.contains(target)) {
      String allowedText = allowed.isEmpty() ? "无" : String.join("/", allowed);
      throw new StateConflictException(
          "检查表作业状态不允许从 " + current + " 变为 " + target + "（允许: " + allowedText + "）");
    }
    return current;
  }

  private static void requireSingleTransition(int updated, long assessmentId) {
    if (updated == 0) {
      throw new StateConflictException("检查表作业状态已变更，请刷新后重试: " + assessmentId);
    }
  }

  private static Map<String, Object> transitionDetail(
      AssessmentRow assessment, String from, String to) {
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("assessmentId", assessment.id());
    detail.put("projectId", assessment.projectId());
    detail.put("scope", assessment.scope());
    detail.put("fromStatus", from);
    detail.put("toStatus", to);
    detail.put("rowVersion", assessment.rowVersion() + 1);
    return detail;
  }

  private static Map<String, Object> transitionResult(
      AssessmentRow assessment, String from, String to) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("assessmentId", assessment.id());
    body.put("fromStatus", from);
    body.put("status", to);
    body.put("rowVersion", assessment.rowVersion() + 1);
    return body;
  }

  /**
   * 绑定扫描任务（技术事实的基准）。
   *
   * @param assessmentId 作业 ID
   * @param scanTaskId 扫描任务 ID（必须属于本租户且属于该作业的项目）
   * @param isPrimary 是否设为主扫描（多扫描时取主扫描为事实基准）
   * @return {@code {assessmentId, scanTaskId, isPrimary}}
   * @throws NotFoundException 作业或扫描任务不存在/越权
   */
  @Transactional
  public Map<String, Object> bindScan(long assessmentId, long scanTaskId, boolean isPrimary) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);

    Integer found = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM scan_task WHERE id = ? AND tenant_id = ? AND project_id = ?",
        Integer.class, scanTaskId, tenantId, assessment.projectId());
    if (found == null || found == 0) {
      throw new NotFoundException("扫描任务不存在");
    }

    if (isPrimary) {
      jdbcTemplate.update(
          "UPDATE checklist_assessment_scan SET is_primary = 0 WHERE assessment_id = ?", assessmentId);
    }
    jdbcTemplate.update(
        """
        INSERT INTO checklist_assessment_scan (assessment_id, scan_task_id, is_primary, bound_by)
        VALUES (?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE is_primary = VALUES(is_primary), bound_by = VALUES(bound_by)
        """,
        assessmentId, scanTaskId, isPrimary ? 1 : 0, tenantScope.currentUsername());

    auditService.record(null, AuditService.ACTION_CHECKLIST_SCAN_BIND,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("scanTaskId", scanTaskId, "isPrimary", isPrimary));
    log.info("作业绑定扫描：assessment={} scanTask={} primary={}", assessmentId, scanTaskId, isPrimary);
    return Map.of("assessmentId", assessmentId, "scanTaskId", scanTaskId, "isPrimary", isPrimary);
  }

  /**
   * 执行自动回填并落库（**只写 machine_* 与生效值**）。
   *
   * <p>事实来源：作业已绑定的**主扫描**（没有则取该项目最近一次成功扫描）；没绑定任何扫描时
   * 仍然调用引擎——引擎会按事实（全为 0/None）判定为"无数据不预填"，这正是我们要的语义。
   *
   * @param assessmentId 作业 ID
   * @return {@code {filled, skippedCount, skippedSample[], effectiveChanges, autoRulesStatus}}
   * @throws NotFoundException 作业不存在/越权
   */
  @Transactional
  public Map<String, Object> autofill(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);

    Long scanTaskId = primaryScanTask(assessmentId);
    // 叠加评估人已确认的事实：R7/R9/R10/R11 的判据平台查不到，没确认就不预填
    ChecklistFacts facts = assembleFacts(assessment, scanTaskId);

    // 逐条请求：条款号 + 绑定规则 + 现有人工判定（冲突消解要用到人工值，由引擎算）
    List<Map<String, Object>> payloadItems = new ArrayList<>();
    Map<String, Long> itemIds = new LinkedHashMap<>();
    Map<String, String> humanVerdicts = new LinkedHashMap<>();
    jdbcTemplate.query(
        """
        SELECT i.id, i.item_no, i.auto_rule_code, r.verdict
        FROM checklist_item i
        LEFT JOIN checklist_response r ON r.assessment_id = ? AND r.item_id = i.id
        WHERE i.version_id = ? AND i.auto_rule_code IS NOT NULL
        ORDER BY i.sort_order
        """,
        rs -> {
          long itemId = rs.getLong("id");
          String itemNo = rs.getString("item_no");
          itemIds.put(itemNo, itemId);
          String human = rs.getString("verdict");
          humanVerdicts.put(itemNo, human);
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("itemNo", itemNo);
          row.put("autoRuleCode", rs.getString("auto_rule_code"));
          if (human != null && !"NOT_ASSESSED".equals(human)) {
            row.put("manualVerdict", human);
          }
          payloadItems.add(row);
        },
        assessmentId, assessment.templateVersionId());

    if (payloadItems.isEmpty()) {
      return Map.of("filled", 0, "skippedCount", 0, "skippedSample", List.of(),
          "effectiveChanges", 0, "autoRulesStatus", "");
    }

    Map<String, Object> result = engineClient.autofill(assessment.projectId(), facts, payloadItems);
    List<Map<String, Object>> responses = mapList(result.get("responses"));
    int prefilled = 0;
    int changed = 0;
    int cleared = 0;
    for (Map<String, Object> row : responses) {
      String itemNo = str(row.get("itemNo"));
      Long itemId = itemIds.get(itemNo);
      if (itemId == null) {
        continue;
      }
      String effective = str(row.get("effectiveVerdict"));
      // 注意不能用 getOrDefault：键存在但值为 null（条款还没有应答行）时它返回 null 而不是默认值，
      // 下面那个 .equals 会 NPE（这是真机验证时才逮到的，单测不容易碰到）
      String human = orDefault(humanVerdicts.get(itemNo), "NOT_ASSESSED");
      if (!human.equals(effective)) {
        changed++;
      }
      Double score = row.get("score") instanceof Number number ? number.doubleValue() : null;

      if (!Boolean.TRUE.equals(row.get("prefilled"))) {
        // 规则这次没命中（例如评估人撑销了某项确认）→ **清空上次写入的机器判定**。
        // 不清会残留一份“依据已不存在”的结论，而报告是读库生成的（设计 §D.14）。
        // 生效值/得分仍用引擎按人工判定算出的值 —— Java 不重写口径。
        cleared += jdbcTemplate.update(
            """
            UPDATE checklist_response
            SET machine_verdict = NULL, machine_rule_code = NULL, machine_reason = NULL,
                machine_evidence_json = NULL, effective_verdict = ?,
                conflict_flag = 0, conflict_type = NULL, conflict_reason = NULL,
                score = ?, updated_by = ?
            WHERE assessment_id = ? AND item_id = ?
            """,
            effective, score, tenantScope.currentUsername(), assessmentId, itemId);
        // 没有行就不建：本来就没有“已知信息”可写
        continue;
      }
      prefilled++;
      jdbcTemplate.update(
          """
          INSERT INTO checklist_response
            (assessment_id, item_id, machine_verdict, machine_rule_code, machine_reason,
             machine_evidence_json, effective_verdict, conflict_flag, conflict_type,
             conflict_reason, score, updated_by)
          VALUES (?, ?, ?, ?, ?, CAST(? AS JSON), ?, ?, ?, ?, ?, ?)
          ON DUPLICATE KEY UPDATE
            machine_verdict = VALUES(machine_verdict),
            machine_rule_code = VALUES(machine_rule_code),
            machine_reason = VALUES(machine_reason),
            machine_evidence_json = VALUES(machine_evidence_json),
            effective_verdict = VALUES(effective_verdict),
            conflict_flag = VALUES(conflict_flag),
            conflict_type = VALUES(conflict_type),
            conflict_reason = VALUES(conflict_reason),
            score = VALUES(score),
            updated_by = VALUES(updated_by)
          """,
          assessmentId, itemId, str(row.get("verdict")), str(row.get("ruleCode")),
          clamp(str(row.get("machineReason"))), json.write(row.get("machineEvidence")),
          effective, Boolean.TRUE.equals(row.get("conflict")) ? 1 : 0,
          nullable(row.get("conflictType")), conflictReason(row),
          score,
          tenantScope.currentUsername());
    }

    List<Map<String, Object>> skipped = mapList(result.get("skipped"));
    auditService.record(null, AuditService.ACTION_CHECKLIST_AUTOFILL_RUN,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("filled", responses.size(), "skipped", skipped.size(),
            "scanTaskId", scanTaskId == null ? "" : scanTaskId));

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("filled", prefilled);
    body.put("cleared", cleared);
    body.put("skippedCount", skipped.size());
    body.put("skippedSample", skipped.size() > 5 ? skipped.subList(0, 5) : skipped);
    body.put("effectiveChanges", changed);
    body.put("autoRulesStatus", str(result.get("autoRulesStatus")));
    log.info("自动回填完成：assessment={} 预填 {} 条、跳过 {} 条、生效值变化 {} 条",
        assessmentId, responses.size(), skipped.size(), changed);
    return body;
  }

  /** 合法的人工判定取值（与 Python 侧 Verdict 枚举同名）。 */
  static final List<String> VERDICT_NAMES =
      List.of("CONFORM", "PARTIAL", "NON_CONFORM", "NOT_ASSESSED", "NOT_APPLICABLE");

  /** 单次批量写入上限（设计 §4.1：≤ 200）。 */
  static final int MAX_BATCH = 200;

  /**
   * 保存单条人工应答，并**当场重算生效判定与冲突**。
   *
   * <p>两条硬要求：
   * <ol>
   *   <li><b>留空 = 未评估</b>：{@code verdict} 为空时落 {@code NOT_ASSESSED}，
   *       <b>绝不写成“不符合”</b>——那是替被评估方下结论；</li>
   *   <li><b>生效值与冲突由扫描服务算</b>（{@code /resolve}）：本类只读写与审计，
   *       不在 Java 里实现第二份口径（设计 §D.9）。</li>
   * </ol>
   *
   * @param assessmentId 作业 ID
   * @param itemNo 条款号（必须在作业所用版本内）
   * @param verdict 人工判定枚举名（空 = 未评估）
   * @param situationNote 情况说明
   * @param responder 应答人
   * @return 该条的完整判定（含 machine/effective/conflict/score）
   * @throws NotFoundException 作业或条款不存在/越权
   * @throws IllegalArgumentException 判定取值不合法
   */
  @Transactional
  public Map<String, Object> saveResponse(long assessmentId, String itemNo, String verdict,
                                          String situationNote, String responder) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    long itemId = requireItemId(assessment.templateVersionId(), itemNo);
    String manual = parseVerdict(verdict);

    // 先向引擎取回生效判定（网络调用），成功后再写库：原实现先 INSERT 再 /resolve，
    // /resolve 失败时批量接口虽报 failed，已插入的人工判定仍会随外层事务提交（脏数据：
    // verdict 已改而 effective_verdict 仍为 NOT_ASSESSED）。
    Map<String, Object> current = jdbcTemplate.query(
        "SELECT verdict, machine_verdict FROM checklist_response "
            + "WHERE assessment_id = ? AND item_id = ?",
        rs -> rs.next() ? Map.of(
            "verdict", String.valueOf(rs.getString("verdict")),
            "machine", String.valueOf(rs.getString("machine_verdict"))) : Map.of(),
        assessmentId, itemId);
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("itemNo", itemNo);
    request.put("manualVerdict", manual);
    Object machine = current.get("machine");
    if (machine != null && !"null".equals(machine) && !"".equals(machine)) {
      request.put("machineVerdict", machine);
    }
    List<Map<String, Object>> rows = mapList(engineClient.resolve(List.of(request)).get("responses"));
    if (rows.isEmpty()) {
      throw new IllegalStateException("引擎未返回生效判定：" + itemNo);
    }
    Map<String, Object> row = rows.get(0);

    // 人工列 + 生效列同一事务内原子写入（engineClient 已在写库前成功）
    jdbcTemplate.update(
        """
        INSERT INTO checklist_response
          (assessment_id, item_id, verdict, situation_note, responder, responded_at, updated_by)
        VALUES (?, ?, ?, ?, ?, NOW(), ?)
        ON DUPLICATE KEY UPDATE
          verdict = VALUES(verdict), situation_note = VALUES(situation_note),
          responder = VALUES(responder), responded_at = NOW(),
          updated_by = VALUES(updated_by)
        """,
        assessmentId, itemId, manual, situationNote, responder, tenantScope.currentUsername());
    jdbcTemplate.update(
        """
        UPDATE checklist_response
        SET effective_verdict = ?, conflict_flag = ?, conflict_type = ?, conflict_reason = ?,
            score = ?, updated_by = ?
        WHERE assessment_id = ? AND item_id = ?
        """,
        str(row.get("effectiveVerdict")),
        Boolean.TRUE.equals(row.get("conflict")) ? 1 : 0,
        nullable(row.get("conflictType")),
        conflictReason(row),
        row.get("score") instanceof Number number ? number.doubleValue() : null,
        tenantScope.currentUsername(), assessmentId, itemId);

    auditService.record(null, AuditService.ACTION_CHECKLIST_RESPONSE_SAVE,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("itemNo", itemNo, "verdict", manual));
    return row;
  }

  /**
   * 批量保存人工应答（**部分成功**语义）。
   *
   * <p>为什么不一了百了地整批回滚：批量置“不适用”时若被个别条款挡住，
   * 不该让其余 199 条白做。失败原因逐条回给调用方，由界面提示。
   *
   * @param assessmentId 作业 ID
   * @param items {@code [{itemNo, verdict?, situationNote?, responder?}]}
   * @return {@code {saved, failed:[{itemNo, reason}]}}
   */
  @Transactional
  public Map<String, Object> saveResponses(long assessmentId, List<Map<String, Object>> items) {
    if (items == null || items.isEmpty()) {
      throw new IllegalArgumentException("items 不能为空");
    }
    if (items.size() > MAX_BATCH) {
      throw new IllegalArgumentException("单次批量上限 " + MAX_BATCH + " 条，当前 " + items.size());
    }
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);

    List<Map<String, Object>> failed = new ArrayList<>();
    int saved = 0;
    for (Map<String, Object> row : items) {
      String itemNo = str(row.get("itemNo"));
      try {
        saveResponse(assessmentId, itemNo, nullable(row.get("verdict")),
            nullable(row.get("situationNote")), nullable(row.get("responder")));
        saved++;
      } catch (RuntimeException ex) {
        failed.add(Map.of("itemNo", itemNo,
            "reason", ex.getMessage() == null ? "保存失败" : ex.getMessage()));
      }
    }
    auditService.record(null, AuditService.ACTION_CHECKLIST_RESPONSE_BATCH,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("saved", saved, "failed", failed.size()));
    log.info("批量填写完成：assessment={} 成功 {} 条 / 失败 {} 条",
        assessmentId, saved, failed.size());
    return Map.of("saved", saved, "failed", failed);
  }

  /** 校验条款号属于该版本并返回主键。 */
  private long requireItemId(long versionId, String itemNo) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM checklist_item WHERE version_id = ? AND item_no = ?",
        (rs, rowNum) -> rs.getLong(1), versionId, itemNo);
    if (ids.isEmpty()) {
      throw new NotFoundException("条款不存在：" + itemNo);
    }
    return ids.get(0);
  }

  /**
   * 解析人工判定（只收**枚举名**：接口是机器调的，模糊输入宁可 400 不猜）。
   *
   * @return 枚举名；空值一律 {@code NOT_ASSESSED}（＝未评估，**不是“不符合”**）
   */
  static String parseVerdict(String verdict) {
    if (verdict == null || verdict.isBlank()) {
      return "NOT_ASSESSED";
    }
    String cleaned = verdict.trim().toUpperCase();
    if (!VERDICT_NAMES.contains(cleaned)) {
      throw new IllegalArgumentException("判定取值不合法：" + verdict
          + "（允许：" + String.join("/", VERDICT_NAMES) + "）");
    }
    return cleaned;
  }

  /** 调引擎重算某一条的生效值与冲突（机器判定从库里带过去，不重算规则）。 */
  /**
   * 逐条应答查询（供填写界面）。
   *
   * @param assessmentId 作业 ID
   * @return 条款 + 人工/机器/生效判定 + 冲突标记（按检查表顺序）
   * @throws NotFoundException 作业不存在/越权
   */
  public List<Map<String, Object>> listResponses(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    return jdbcTemplate.query(
        """
        SELECT i.item_no, i.sort_order, i.category, i.is_key, i.auto_rule_code, i.content,
               r.verdict, r.situation_note, r.responder,
               r.machine_verdict, r.machine_rule_code, r.machine_reason, r.effective_verdict,
               r.conflict_flag, r.conflict_type, r.score
        FROM checklist_item i
        LEFT JOIN checklist_response r ON r.assessment_id = ? AND r.item_id = i.id
        WHERE i.version_id = ?
        ORDER BY i.sort_order
        """,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("itemNo", rs.getString("item_no"));
          row.put("sortOrder", rs.getInt("sort_order"));
          row.put("category", rs.getString("category"));
          row.put("isKey", rs.getInt("is_key") == 1);
          row.put("autoRuleCode", rs.getString("auto_rule_code"));
          row.put("content", rs.getString("content"));
          row.put("verdict", orDefault(rs.getString("verdict"), "NOT_ASSESSED"));
          row.put("situationNote", rs.getString("situation_note"));
          row.put("responder", rs.getString("responder"));
          row.put("machineVerdict", rs.getString("machine_verdict"));
          row.put("machineRuleCode", rs.getString("machine_rule_code"));
          row.put("machineReason", rs.getString("machine_reason"));
          row.put("effectiveVerdict", orDefault(rs.getString("effective_verdict"), "NOT_ASSESSED"));
          row.put("conflict", rs.getInt("conflict_flag") == 1);
          row.put("conflictType", rs.getString("conflict_type"));
          row.put("score", rs.getObject("score"));
          return row;
        },
        assessmentId, assessment.templateVersionId());
  }

  // ── 合成与报告（③） ────────────────────────────────────────────────

  /**
   * 重算合成并**落快照**（口径在扫描服务；本方法只装配输入、落库、审计）。
   *
   * @param assessmentId 作业 ID
   * @return 引擎返回的完整摘要
   * @throws NotFoundException 作业不存在/越权
   */
  @Transactional
  public Map<String, Object> recomputeSummary(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    ChecklistFacts facts = assembleFacts(assessment, primaryScanTask(assessmentId));
    Map<String, Object> summary = engineClient.summarize(
        engineItems(assessmentId, assessment.templateVersionId()), facts);
    persistSummary(assessmentId, assessment.templateVersionId(), summary);
    auditService.record(null, AuditService.ACTION_CHECKLIST_SUMMARY_RECOMPUTE,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("conclusion", str(summary.get("conclusion")),
               "coverage", str(summary.get("coverage"))));
    log.info("合成已落快照：assessment={} 结论={} 覆盖率={}",
        assessmentId, summary.get("conclusion"), summary.get("coverage"));
    return summary;
  }

  /**
   * 读合成快照（**不实时算**）。
   *
   * <p>为什么不做“没快照就实时算”：那会让调用方分不清“报告口径”与“此刻的临时数”。
   * 明说“尚未合成，请先重算”更安全（也是 §D.9 降级策略的一部分：宁可报缺，不给旧值）。
   *
   * @param assessmentId 作业 ID
   * @return 快照（标量列 + persisted=true）
   * @throws IllegalArgumentException 尚无快照
   */
  public Map<String, Object> summarySnapshot(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    List<Map<String, Object>> rows = jdbcTemplate.query(
        """
        SELECT computed_at, engine_version, item_total, applicable_total, assessed_total,
               not_assessed_total, not_applicable_total, earned_score, full_score, score_rate,
               coverage_rate, conclusion, veto_passed, conflict_count, waived_count, payload_hash
        FROM checklist_assessment_summary WHERE assessment_id = ?
        """,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("engineVersion", rs.getString("engine_version"));
          row.put("itemTotal", rs.getInt("item_total"));
          row.put("applicableTotal", rs.getInt("applicable_total"));
          row.put("assessedTotal", rs.getInt("assessed_total"));
          row.put("notAssessedTotal", rs.getInt("not_assessed_total"));
          row.put("notApplicableTotal", rs.getInt("not_applicable_total"));
          row.put("earnedScore", rs.getBigDecimal("earned_score"));
          row.put("fullScore", rs.getBigDecimal("full_score"));
          row.put("scoreRate", rs.getBigDecimal("score_rate"));
          row.put("coverageRate", rs.getBigDecimal("coverage_rate"));
          row.put("conclusion", rs.getString("conclusion"));
          row.put("vetoPassed", rs.getInt("veto_passed") == 1);
          row.put("conflictCount", rs.getInt("conflict_count"));
          row.put("waivedCount", rs.getInt("waived_count"));
          row.put("payloadHash", rs.getString("payload_hash"));
          row.put("computedAt", String.valueOf(rs.getTimestamp("computed_at")));
          return row;
        },
        assessmentId);
    if (rows.isEmpty()) {
      throw new IllegalArgumentException("尚未合成：请先调用 POST /summary:recompute");
    }
    Map<String, Object> body = new LinkedHashMap<>(rows.get(0));
    body.put("assessmentId", assessmentId);
    body.put("persisted", true);
    return body;
  }

  /**
   * 材料缺口清单（**实时算**：它随填写进度变化，且只是提示清单，不承担报告口径）。
   *
   * @param assessmentId 作业 ID
   * @return 未评估/未提供材料的条款分组
   */
  public List<Map<String, Object>> missingMaterials(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    ChecklistFacts facts = assembleFacts(assessment, primaryScanTask(assessmentId));
    Map<String, Object> summary = engineClient.summarize(
        engineItems(assessmentId, assessment.templateVersionId()), facts);
    return mapList(summary.get("missingMaterials"));
  }

  /**
   * 生成检查表报告：调扫描服务渲染 docx → 落 MinIO → 登记 {@code report} 行。
   *
   * <p>{@code business_task_id} 写 {@code chk:{assessmentId}}（该列 NOT NULL，检查表报告用它标识归属，
   * 见附录 D.6 的约束）；报告行通过 {@code assessment_id} 与作业关联，租户归属由作业校验保证。
   *
   * @param assessmentId 作业 ID
   * @param blocks 引擎无法推导的章节数据（缺省则渲染会被引擎拒回 400，并列出缺哪些根键）
   * @param params 报告参数（编号/密级/日期/签署栏）
   * @return {@code {reportId, objectKey, sizeBytes}}
   * @throws IllegalArgumentException 渲染校验未通过（如缺章节数据）
   */
  /**
   * 按评估口径分派事实聚合：CUSTOMER 评估走客户并集聚合
   * （{@code assembleForCustomer}），PROJECT 评估走单项目聚合（既有口径）。
   */
  private ChecklistFacts assembleFacts(AssessmentRow assessment, Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    Map<String, Object> manualFacts = readManualFacts(assessment.id());
    if ("CUSTOMER".equals(assessment.scope())) {
      return factAssembler.assembleForCustomer(tenantId, assessment.customerId(), manualFacts);
    }
    return factAssembler.assemble(tenantId, assessment.projectId(), scanTaskId, manualFacts);
  }

  /**
   * 综合报告与检测表报告共用的引擎负载（装配链同源，见 plan.md CON-1）。
   *
   * <p>{@code projectId} 是<b>可选上下文</b>：客户级管理评估（{@code scope=CUSTOMER}）按客户只做
   * 一次，{@code checklist_assessment.project_id} 就是 {@code NULL}（V20），因此这里是
   * {@link Long} 而不是 {@code long}——拆箱会把"没有项目"当成故障炸掉整条装配链
   * （2026-12-15 P0-1：id=10 的客户级作业 /autofill 与 /report 双 500）。
   *
   * <p>下游只读 {@code items/facts/blocks}；项目级报告要用的 {@code projectId} 由调用方
   * 自己判空（见 {@code ReportCompositeService}），不得直接拆箱。
   */
  public record EnginePayload(long assessmentId, Long projectId, long templateVersionId,
                              Long scanTaskId, List<Map<String, Object>> items,
                              ChecklistFacts facts, Map<String, Object> blocks) {}

  /**
   * 组装引擎渲染负载（条款/事实/章节）。检测表报告（generateReport）与综合报告
   * （ReportCompositeService）共用同一装配链，避免两端各拼一遍出现口径漂移。
   *
   * @param assessmentId 作业 ID（必须是当前租户的作业）
   * @param blocks 调用方传入的章节数据（覆盖作业上已保存的同名字段）
   * @param params 报告参数（参与叙述性章节的占位与兑底）
   * @return {@link EnginePayload}
   * @throws NotFoundException 作业不存在/不属于当前租户
   */
  public EnginePayload assembleEnginePayload(long assessmentId, Map<String, Object> blocks,
                                             Map<String, Object> params) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    Long scanTaskId = primaryScanTask(assessmentId);
    // 客户级作业没有项目可查（primaryScanTask 恒为 null），报告取数改按客户聚合：
    // 客户下每个软件各自最近一次已完成扫描（口径见 specs/2026-12-15-p0-1b-customer-report.md）
    CustomerScans customerScans = "CUSTOMER".equals(assessment.scope())
        ? resolveCustomerScans(tenantId, assessment.customerId())
        : CustomerScans.NONE;
    ChecklistFacts facts = assembleFacts(assessment, scanTaskId);
    Map<String, Object> stored = readReportBlocks(assessmentId);
    if (blocks != null && !blocks.isEmpty()) {
      stored.putAll(blocks);
    }
    Map<String, Object> assembled = fillMissingRoots(mergeEngineCoverage(assessmentId, scanTaskId,
        buildNarrativeBlocks(assessment, scanTaskId, customerScans,
            buildStructureBlocks(assessmentId, scanTaskId,
                buildRemediationBlocks(assessment, tenantId,
                    buildRiskBlocks(assessment, scanTaskId, customerScans, stored)),
                facts),
            params, facts),
        facts));
    return new EnginePayload(assessmentId, assessment.projectId(), assessment.templateVersionId(),
        scanTaskId, engineItems(assessmentId, assessment.templateVersionId()), facts, assembled);
  }

  @Transactional
  public Map<String, Object> generateReport(long assessmentId, Map<String, Object> blocks,
                                            Map<String, Object> params) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    EnginePayload payload = assembleEnginePayload(assessmentId, blocks, params);
    Long scanTaskId = payload.scanTaskId();
    byte[] docx = engineClient.render(payload.items(), payload.facts(), payload.blocks(), params);

    String objectKey = "checklist-reports/" + tenantId + "/" + assessmentId + "/"
        + System.currentTimeMillis() + ".docx";
    putObject(objectKey, docx);

    String name = "软件供应链安全风险评估报告-" + assessmentId + ".docx";
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO report (scan_task_id, business_task_id, name, format, object_key, assessment_id, tenant_id)
          VALUES (?, ?, ?, 'docx', ?, ?, ?)
          """, new String[] {"id"});
      if (scanTaskId == null) {
        ps.setNull(1, java.sql.Types.BIGINT);
      } else {
        ps.setLong(1, scanTaskId);
      }
      ps.setString(2, "chk:" + assessmentId);
      ps.setString(3, name);
      ps.setString(4, objectKey);
      ps.setLong(5, assessmentId);
      // V41：report.tenant_id 是查询侧租户过滤列（ReportService WHERE r.tenant_id = ?）；
      // 漏写会让新报告在报告中心/下载/门户中全部不可见。
      ps.setLong(6, tenantId);
      return ps;
    }, keyHolder);
    long reportId = keyHolder.getKey().longValue();

    auditService.record(null, AuditService.ACTION_CHECKLIST_REPORT_EXPORT,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("reportId", reportId, "objectKey", objectKey, "sizeBytes", docx.length));
    log.info("检查表报告已生成：assessment={} report={} {} 字节", assessmentId, reportId, docx.length);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("reportId", reportId);
    body.put("objectKey", objectKey);
    body.put("sizeBytes", docx.length);
    return body;
  }

  /**
   * 该作业最近一次报告行的 id（供下载；没有则 404）。
   *
   * @param assessmentId 作业 ID
   * @return report 表主键
   * @throws NotFoundException 作业不存在/越权，或还没有报告
   */
  public long latestReportId(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM report WHERE assessment_id = ? ORDER BY id DESC LIMIT 1",
        (rs, rowNum) -> rs.getLong(1), assessmentId);
    if (ids.isEmpty()) {
      throw new NotFoundException("该作业还没有报告，请先生成");
    }
    return ids.get(0);
  }

  // ── 证据材料（P1-3）：上传 / 列表 / 下载 / 删除 ─────────────────────

  /**
   * 上传证据附件：落 MinIO 对象并登记 {@code checklist_evidence}。
   *
   * <ul>
   *   <li>文件非空且 ≤ {@value #MAX_EVIDENCE_BYTES} 字节（20MB），否则可读 400；</li>
   *   <li>作业必须属于当前租户（跨租户 404），且处于可编辑的 DRAFT 状态（提交/复核/锁定后
   *       409）；</li>
   *   <li>对象键：{@code checklist-evidence/{tenantId}/{assessmentId}/{uuid}.{ext}}；</li>
   *   <li>checksum 为文件内容 SHA-256（小写十六进制）；</li>
   *   <li>{@code uploaded_by} 写当前登录用户；审计记 {@code CHECKLIST_EVIDENCE_ADD}。</li>
   * </ul>
   *
   * @param assessmentId 作业 ID
   * @param file multipart 文件（非空）
   * @param itemId 可选条款 ID；若提供必须属于该作业的模板版本
   * @param note 可选证据说明
   * @param evidenceType 可选证据类型（缺省 FILE，≤16 字符）
   * @return 新登记的证据元数据
   */
  @Transactional
  public Map<String, Object> uploadEvidence(long assessmentId, MultipartFile file, Long itemId,
                                            String note, String evidenceType) {
    if (file == null || file.isEmpty() || file.getSize() <= 0) {
      throw new IllegalArgumentException("上传文件不能为空");
    }
    if (file.getSize() > MAX_EVIDENCE_BYTES) {
      throw new IllegalArgumentException("证据文件过大：上限 20MB（" + MAX_EVIDENCE_BYTES
          + " 字节），当前 " + file.getSize() + " 字节");
    }
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    String normalizedType = normalizeEvidenceType(evidenceType);
    String normalizedNote = normalizeOptionalText(note, "证据说明", EVIDENCE_NOTE_MAX);
    if (itemId != null) {
      assertItemInVersion(itemId, assessment.templateVersionId());
    }
    byte[] content;
    try {
      content = file.getBytes();
    } catch (IOException ex) {
      throw new IllegalArgumentException("读取上传文件失败：" + ex.getMessage(), ex);
    }
    if (content.length == 0) {
      throw new IllegalArgumentException("上传文件不能为空");
    }
    if (content.length > MAX_EVIDENCE_BYTES) {
      throw new IllegalArgumentException("证据文件过大：上限 20MB（" + MAX_EVIDENCE_BYTES
          + " 字节），当前 " + content.length + " 字节");
    }
    String checksum = sha256Hex(content);
    String fileName = sanitizeFileName(file.getOriginalFilename());
    String contentType = normalizeContentType(file.getContentType());
    String objectKey = EVIDENCE_OBJECT_PREFIX + "/" + tenantId + "/" + assessmentId + "/"
        + UUID.randomUUID() + extensionSuffix(fileName);
    String actor = tenantScope.currentUsername();

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO checklist_evidence
            (assessment_id, item_id, evidence_type, object_key, file_name, content_type,
             size_bytes, checksum, note, uploaded_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, assessmentId);
      if (itemId == null) {
        ps.setNull(2, Types.BIGINT);
      } else {
        ps.setLong(2, itemId);
      }
      ps.setString(3, normalizedType);
      ps.setString(4, objectKey);
      ps.setString(5, fileName);
      ps.setString(6, contentType);
      ps.setLong(7, content.length);
      ps.setString(8, checksum);
      if (normalizedNote == null) {
        ps.setNull(9, Types.VARCHAR);
      } else {
        ps.setString(9, normalizedNote);
      }
      ps.setString(10, actor);
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("证据登记失败：未取回自增主键");
    }
    long evidenceId = key.longValue();

    // 先落库再写对象：写对象失败时事务回滚，不会留下无对象的证据行
    putObject(objectKey, content, contentType);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("evidenceId", evidenceId);
    detail.put("itemId", itemId);
    detail.put("evidenceType", normalizedType);
    detail.put("fileName", fileName);
    detail.put("sizeBytes", content.length);
    detail.put("checksum", checksum);
    detail.put("objectKey", objectKey);
    auditService.record(actor, AuditService.ACTION_CHECKLIST_EVIDENCE_ADD,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表证据已上传：assessment={} evidence={} file={} {} 字节",
        assessmentId, evidenceId, fileName, content.length);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("evidenceId", evidenceId);
    body.put("assessmentId", assessmentId);
    body.put("itemId", itemId);
    body.put("evidenceType", normalizedType);
    body.put("objectKey", objectKey);
    body.put("fileName", fileName);
    body.put("contentType", contentType);
    body.put("sizeBytes", content.length);
    body.put("checksum", checksum);
    body.put("note", normalizedNote);
    body.put("uploadedBy", actor);
    return body;
  }

  /**
   * 证据列表（租户/作业过滤，只回元数据不读对象字节）。
   *
   * @param assessmentId 作业 ID（必须属于当前租户）
   * @return 证据行列表（按 id 升序）
   */
  public List<Map<String, Object>> listEvidence(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    return jdbcTemplate.query(
        """
        SELECT id, assessment_id, item_id, evidence_type, ref_type, ref_id, object_key,
               file_name, content_type, size_bytes, checksum, note, uploaded_by, created_at
        FROM checklist_evidence WHERE assessment_id = ? ORDER BY id
        """,
        evidenceRowMapper(), assessmentId).stream().map(ChecklistAssessmentService::evidenceMap).toList();
  }

  /**
   * 下载证据附件：先按当前租户校验作业，再按 {@code assessment_id + evidence_id} 取行
   * （跨租户/跨作业统一 404），最后从 MinIO 取对象流。
   *
   * @param assessmentId 作业 ID
   * @param evidenceId 证据 ID
   * @return 原始文件名 + 内容类型 + 大小 + 输入流资源
   */
  public EvidenceDownload openEvidence(long assessmentId, long evidenceId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    EvidenceRow evidence = requireEvidence(assessmentId, evidenceId);
    if (evidence.objectKey() == null || evidence.objectKey().isBlank()) {
      throw new IllegalArgumentException("该证据没有可下载的附件对象: " + evidenceId);
    }
    try {
      String bucket = properties.getMinio().getBucket();
      InputStream stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(bucket)
          .object(evidence.objectKey())
          .build());
      String fileName = evidence.fileName() == null || evidence.fileName().isBlank()
          ? "evidence-" + evidenceId : evidence.fileName();
      String contentType = evidence.contentType() == null || evidence.contentType().isBlank()
          ? "application/octet-stream" : evidence.contentType();
      long sizeBytes = evidence.sizeBytes() == null ? -1L : evidence.sizeBytes();
      return new EvidenceDownload(fileName, contentType, sizeBytes, new InputStreamResource(stream));
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取证据文件失败: " + ex.getMessage(), ex);
    }
  }

  /**
   * 删除证据：仅 DRAFT 可删；先删数据库行，再尽力删除 MinIO 对象（失败只告警不阻断，
   * 不把已删行的请求变成 500），最后记审计。
   *
   * @param assessmentId 作业 ID
   * @param evidenceId 证据 ID
   * @return {@code {evidenceId, deleted:true}}
   */
  @Transactional
  public Map<String, Object> deleteEvidence(long assessmentId, long evidenceId) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    EvidenceRow evidence = requireEvidence(assessmentId, evidenceId);
    int deleted = jdbcTemplate.update(
        "DELETE FROM checklist_evidence WHERE id = ? AND assessment_id = ?",
        evidenceId, assessmentId);
    if (deleted == 0) {
      throw new NotFoundException("证据不存在: " + evidenceId);
    }
    if (evidence.objectKey() != null && !evidence.objectKey().isBlank()) {
      try {
        String bucket = properties.getMinio().getBucket();
        minioClient.removeObject(RemoveObjectArgs.builder()
            .bucket(bucket)
            .object(evidence.objectKey())
            .build());
      } catch (Exception ex) {
        log.warn("删除证据对象失败（数据库行已删除）：evidence={} objectKey={} err={}",
            evidenceId, evidence.objectKey(), ex.getMessage());
      }
    }
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("evidenceId", evidenceId);
    detail.put("fileName", evidence.fileName());
    detail.put("objectKey", evidence.objectKey());
    auditService.record(tenantScope.currentUsername(),
        AuditService.ACTION_CHECKLIST_EVIDENCE_DELETE,
        "checklist_assessment", String.valueOf(assessmentId), detail);
    log.info("检查表证据已删除：assessment={} evidence={}", assessmentId, evidenceId);
    return Map.of("evidenceId", evidenceId, "deleted", true);
  }

  /** 证据下载结果（控制器据此设置响应头，流式输出不落内存）。 */
  public record EvidenceDownload(String fileName, String contentType, long sizeBytes,
                                 InputStreamResource resource) {}

  /** 证据行（{@code checklist_evidence} 元数据；不含对象字节）。 */
  private record EvidenceRow(long id, long assessmentId, Long itemId, String evidenceType,
                             String refType, Long refId, String objectKey, String fileName,
                             String contentType, Long sizeBytes, String checksum, String note,
                             String uploadedBy, Timestamp createdAt) {}

  private RowMapper<EvidenceRow> evidenceRowMapper() {
    return (rs, rowNum) -> new EvidenceRow(
        rs.getLong("id"),
        rs.getLong("assessment_id"),
        nullableLong(rs, "item_id"),
        rs.getString("evidence_type"),
        rs.getString("ref_type"),
        nullableLong(rs, "ref_id"),
        rs.getString("object_key"),
        rs.getString("file_name"),
        rs.getString("content_type"),
        nullableLong(rs, "size_bytes"),
        rs.getString("checksum"),
        rs.getString("note"),
        rs.getString("uploaded_by"),
        rs.getTimestamp("created_at"));
  }

  private static Map<String, Object> evidenceMap(EvidenceRow evidence) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("evidenceId", evidence.id());
    row.put("assessmentId", evidence.assessmentId());
    row.put("itemId", evidence.itemId());
    row.put("evidenceType", evidence.evidenceType());
    row.put("refType", evidence.refType());
    row.put("refId", evidence.refId());
    row.put("objectKey", evidence.objectKey());
    row.put("fileName", evidence.fileName());
    row.put("contentType", evidence.contentType());
    row.put("sizeBytes", evidence.sizeBytes());
    row.put("checksum", evidence.checksum());
    row.put("note", evidence.note());
    row.put("uploadedBy", evidence.uploadedBy());
    row.put("createdAt", evidence.createdAt() == null ? null : evidence.createdAt().toString());
    return row;
  }

  /** 读取证据行（调用方已完成作业租户校验；跨作业按不存在 404）。 */
  private EvidenceRow requireEvidence(long assessmentId, long evidenceId) {
    List<EvidenceRow> rows = jdbcTemplate.query(
        """
        SELECT id, assessment_id, item_id, evidence_type, ref_type, ref_id, object_key,
               file_name, content_type, size_bytes, checksum, note, uploaded_by, created_at
        FROM checklist_evidence WHERE id = ? AND assessment_id = ?
        """,
        evidenceRowMapper(), evidenceId, assessmentId);
    if (rows.isEmpty()) {
      throw new NotFoundException("证据不存在: " + evidenceId);
    }
    return rows.get(0);
  }

  /** 条款必须属于作业所用模板版本（防把证据挂到别的版本/租户的条款上）。 */
  private void assertItemInVersion(long itemId, long templateVersionId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM checklist_item WHERE id = ? AND version_id = ?",
        Integer.class, itemId, templateVersionId);
    if (count == null || count == 0) {
      throw new NotFoundException("条款不存在或不属于该作业的模板版本: " + itemId);
    }
  }

  private static String normalizeEvidenceType(String raw) {
    if (raw == null || raw.isBlank()) {
      return DEFAULT_EVIDENCE_TYPE;
    }
    String value = raw.trim().toUpperCase(Locale.ROOT);
    if (value.length() > EVIDENCE_TYPE_MAX) {
      throw new IllegalArgumentException("evidenceType 过长（上限 " + EVIDENCE_TYPE_MAX + " 字符）");
    }
    return value;
  }

  private static String normalizeContentType(String raw) {
    String value = raw == null ? "" : raw.trim();
    if (value.isEmpty()) {
      return "application/octet-stream";
    }
    return value.length() <= EVIDENCE_CONTENT_TYPE_MAX
        ? value : value.substring(0, EVIDENCE_CONTENT_TYPE_MAX);
  }

  private static String sanitizeFileName(String original) {
    String raw = original == null ? "" : original.trim();
    int slash = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
    if (slash >= 0) {
      raw = raw.substring(slash + 1);
    }
    raw = raw.replaceAll("\\p{Cntrl}", "_");
    if (raw.isBlank() || ".".equals(raw) || "..".equals(raw)) {
      return "evidence.bin";
    }
    return raw.length() <= EVIDENCE_FILE_NAME_MAX ? raw : raw.substring(0, EVIDENCE_FILE_NAME_MAX);
  }

  /** 对象键扩展名：只保留字母数字后缀，避免把路径/特殊字符带进对象键。 */
  private static String extensionSuffix(String fileName) {
    int dot = fileName.lastIndexOf('.');
    if (dot < 0 || dot >= fileName.length() - 1) {
      return "";
    }
    String ext = fileName.substring(dot + 1).toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9]", "");
    if (ext.isEmpty()) {
      return "";
    }
    return "." + (ext.length() <= 16 ? ext : ext.substring(0, 16));
  }

  private static String sha256Hex(byte[] content) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      return HexFormat.of().formatHex(digest.digest(content));
    } catch (Exception ex) {
      throw new IllegalStateException("计算 SHA-256 失败：" + ex.getMessage(), ex);
    }
  }

  private static String normalizeOptionalText(String raw, String label, int maxLength) {
    if (raw == null) {
      return null;
    }
    String text = raw.trim();
    if (text.isEmpty()) {
      return null;
    }
    if (text.length() > maxLength) {
      throw new IllegalArgumentException(label + "过长（上限 " + maxLength + " 字符）");
    }
    return text;
  }

  // ── ③ 的内部工具 ──────────────────────────────────────────────

  /**
   * 装配引擎输入：条款 + 人工/机器判定（一次 JOIN 取齐）。
   *
   * <p>分组字段由 {@code checklist_section.path}（物化路径，段内已转义）拆出，
   * 不用递归查父节点。
   */
  private List<Map<String, Object>> engineItems(long assessmentId, long versionId) {
    return jdbcTemplate.query(
        """
        SELECT i.item_no, i.auto_rule_code, i.content, i.is_key, s.path AS section_path,
               r.verdict, r.machine_verdict, r.machine_rule_code, r.machine_reason
        FROM checklist_item i
        JOIN checklist_section s ON s.id = i.section_id
        LEFT JOIN checklist_response r ON r.assessment_id = ? AND r.item_id = i.id
        WHERE i.version_id = ?
        ORDER BY i.sort_order
        """,
        (rs, rowNum) -> {
          String[] parts = str(rs.getString("section_path")).split("/");
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("itemNo", rs.getString("item_no"));
          row.put("section", parts.length > 0 ? parts[0] : "");
          row.put("l1", parts.length > 1 ? parts[1] : "");
          row.put("l2", parts.length > 2 ? parts[2] : "");
          row.put("content", rs.getString("content"));
          row.put("autoRuleCode", rs.getString("auto_rule_code"));
          row.put("isKey", rs.getInt("is_key") == 1);
          row.put("manualVerdict", rs.getString("verdict"));
          row.put("machineVerdict", rs.getString("machine_verdict"));
          row.put("machineReason", rs.getString("machine_reason"));
          return row;
        },
        assessmentId, versionId);
  }

  /** 快照落库（一作业一行，靠 uk_summary_assessment upsert）。 */
  private void persistSummary(long assessmentId, long versionId, Map<String, Object> summary) {
    Map<String, Object> overall = map(summary.get("overall"));
    Map<String, Object> counts = map(summary.get("counts"));
    int total = intOf(overall.get("total"));
    int notApplicable = intOf(counts.get("不适用"));
    jdbcTemplate.update(
        """
        INSERT INTO checklist_assessment_summary
          (assessment_id, template_version_id, engine_version, item_total, applicable_total,
           assessed_total, not_assessed_total, not_applicable_total, earned_score, full_score,
           score_rate, coverage_rate, conclusion, veto_passed, veto_json, maturity_level,
           missing_material_json, conflict_count, waived_count, section_scores_json, payload_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS JSON), '未评估',
                CAST(? AS JSON), ?, ?, CAST(? AS JSON), ?)
        ON DUPLICATE KEY UPDATE
          template_version_id = VALUES(template_version_id),
          engine_version = VALUES(engine_version), item_total = VALUES(item_total),
          applicable_total = VALUES(applicable_total), assessed_total = VALUES(assessed_total),
          not_assessed_total = VALUES(not_assessed_total),
          not_applicable_total = VALUES(not_applicable_total),
          earned_score = VALUES(earned_score), full_score = VALUES(full_score),
          score_rate = VALUES(score_rate), coverage_rate = VALUES(coverage_rate),
          conclusion = VALUES(conclusion), veto_passed = VALUES(veto_passed),
          veto_json = VALUES(veto_json), maturity_level = VALUES(maturity_level),
          missing_material_json = VALUES(missing_material_json),
          conflict_count = VALUES(conflict_count), waived_count = VALUES(waived_count),
          section_scores_json = VALUES(section_scores_json), payload_hash = VALUES(payload_hash),
          computed_at = NOW()
        """,
        assessmentId, versionId, str(summary.get("engineVersion")), total, total - notApplicable,
        intOf(overall.get("judged")), intOf(counts.get("未评估")), notApplicable,
        decimalOf(overall.get("earned")), decimalOf(overall.get("full")),
        decimalOf(overall.get("rate")), decimalOf(summary.get("coverage")),
        str(summary.get("conclusion")),
        Boolean.TRUE.equals(summary.get("vetoPassed")) ? 1 : 0,
        json.write(summary.get("gates")),
        json.write(summary.get("missingMaterials")),
        intOf(summary.get("conflictCount")), intOf(summary.get("exemptionCount")),
        json.write(summary.get("groups")), str(summary.get("payloadHash")));
  }

  /**
   * 把“本次启用了哪些检测组件、各检出多少”并入报告章节数据（第六章 t6 工具链/检测手段）。
   *
   * <p>**只列确实产出发现的组件**（按 {@code finding.raw_json.extra_data.source} 聚合）：
   * 平台侧没有“本次扫描开了哪些开关”的落库记录，列全清单就等于臆造。
   * 因此“没出现的组件”既可能是没开、也可能是开了没命中——报告不替它下结论。
   *
   * <p>调用方在 {@code blocks} 里已经给了同名字段时**以其为准**（putIfAbsent），
   * 便于以后接人工编写的工具链说明。
   *
   * @param assessmentId 作业 ID
   * @param scanTaskId 主扫描任务（为空则统计该项目全部扫描的发现）
   * @param blocks 调用方给的章节数据
   * @param facts 事实快照（严重度分布用）
   * @return 合并后的章节数据
   */
  private Map<String, Object> mergeEngineCoverage(long assessmentId, Long scanTaskId,
                                                  Map<String, Object> blocks,
                                                  ChecklistFacts facts) {
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);
    Map<String, Object> t6 = new LinkedHashMap<>(map(merged.get("t6")));

    List<Map<String, Object>> rows = jdbcTemplate.query(
        """
        SELECT COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.extra_data.source')), '未标注') AS source,
               COUNT(*) AS n
        FROM finding
        WHERE project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)
          AND (? IS NULL OR scan_task_id = ?)
        GROUP BY COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.extra_data.source')), '未标注')
        ORDER BY n DESC
        """,
        (rs, rowNum) -> Map.<String, Object>of(
            "source", rs.getString("source"), "count", rs.getInt("n")),
        assessmentId, scanTaskId, scanTaskId);

    if (!rows.isEmpty()) {
      String toolchain = rows.stream()
          .map(row -> row.get("source") + " " + row.get("count") + " 条")
          .collect(java.util.stream.Collectors.joining("、"));
      t6.putIfAbsent("toolchain", "已产出发现的检测组件：" + toolchain);
      t6.putIfAbsent("detection", facts.findingTotal() + " 条发现（严重 "
          + facts.severity("critical") + " / 高 " + facts.severity("high")
          + " / 中 " + facts.severity("medium") + " / 低 " + facts.severity("low") + "）");
    }
    if (!t6.isEmpty()) {
      merged.put("t6", t6);
    }
    return merged;
  }

  /** 漏洞清单取前多少条（报告篇幅与可读性的取舍）；每张表的取数上限都在这里集中。 */
  static final int VULN_ROW_LIMIT = 50;

  /** 主要风险取前多少条 */
  static final int TOP_RISK_LIMIT = 5;

  private static final List<String> SEVERITY_ORDER = List.of("critical", "high", "medium", "low");
  private static final Map<String, String> SEVERITY_LABELS = Map.of(
      "critical", "严重", "high", "高", "medium", "中", "low", "低");

  /**
   * 从发现（finding）装配“漏洞与风险”章节数据（批次 1）。
   *
   * <p><b>只填 findings 支撑得住的</b>：
   * <ul>
   *   <li>{@code vulns}：漏洞清单（按严重度排序，取前 {@value #VULN_ROW_LIMIT} 条）；</li>
   *   <li>{@code risk_distribution}：按检出严重度的分布（列名是 stage，值域写清楚是“严重/高/中/低”）；</li>
   *   <li>{@code top_risks}：前 {@value #TOP_RISK_LIMIT} 条高/严重发现（等级取严重度）；</li>
   * </ul>
   *
   * <p><b>刻意不生成的</b>：{@code risks}（风险登记需可能性/影响/责任人/期限）与
   * {@code treatments}（处置策略/责任人/期限）——finding 里根本没有这些字段，
   * 凭空编就是替评估人下结论。这两张留给人工填，报告页签会提示。
   *
   * <p><b>两种评估口径的差别只在取数范围</b>（{@link #reportFindings}）：项目级是该项目的发现，
   * 客户级是客户下每个软件最近一次已完成扫描的发现；行形状由同一个 {@link #findingMapper()}
   * 决定，所以两类报告的表格列不会漂移。
   *
   * <p>调用方在 {@code blocks} 里给了同名字段时以其为准（不覆盖人工编写的章节）。
   */
  private Map<String, Object> buildRiskBlocks(AssessmentRow assessment, Long scanTaskId,
                                              CustomerScans customerScans,
                                              Map<String, Object> blocks) {
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);
    List<Map<String, Object>> findings = reportFindings(assessment, scanTaskId, customerScans);

    if (findings.isEmpty()) {
      return merged;
    }

    if ("CUSTOMER".equals(assessment.scope())) {
      // t6/t36 与下面的漏洞清单用同一份聚合发现，避免“清单 35 条、风险概要 0 条”自相矛盾。
      // 项目级不走这里（仍由 mergeEngineCoverage / buildStructureBlocks 的原有 SQL 取数）。
      customerStatsBlocks(findings).forEach(merged::putIfAbsent);
    }

    if (!merged.containsKey("vulns")) {
      List<Map<String, Object>> vulns = new ArrayList<>();
      int index = 1;
      for (Map<String, Object> finding : findings) {
        if (index > VULN_ROW_LIMIT) {
          break;
        }
        vulns.add(Map.of(
            "i", String.valueOf(index++),
            "id", str(finding.get("id")),
            "component", str(finding.get("component")),
            "version", orDefault(str(finding.get("version")), "—"),
            "severity", severityMarks(str(finding.get("level"))),
            "publicity", "□ 已公开 □ 未公开",
            "fix", fixText(finding),
            "advice", truncate(str(finding.get("recommendation")), 40)));
      }
      merged.put("vulns", vulns);
    }

    Map<String, Long> counts = new LinkedHashMap<>();
    for (Map<String, Object> finding : findings) {
      String level = str(finding.get("level"));
      if (!level.isBlank()) {
        counts.merge(level, 1L, Long::sum);
      }
    }
    if (!merged.containsKey("risk_distribution") && !counts.isEmpty()) {
      long total = counts.values().stream().mapToLong(Long::longValue).sum();
      List<Map<String, Object>> distribution = new ArrayList<>();
      for (String level : SEVERITY_ORDER) {
        long count = counts.getOrDefault(level, 0L);
        if (count == 0) {
          continue;
        }
        distribution.add(Map.of(
            "stage", SEVERITY_LABELS.get(level) + "（按检出严重度）",
            "item_count", String.valueOf(count),
            "risky", String.valueOf(count),
            "ratio", Math.round(count * 100.0 / total) + "%"));
      }
      merged.put("risk_distribution", distribution);
    }

    if (!merged.containsKey("top_risks")) {
      List<Map<String, Object>> top = new ArrayList<>();
      int index = 1;
      for (Map<String, Object> finding : findings) {
        String level = str(finding.get("level"));
        if (!"critical".equals(level) && !"high".equals(level)) {
          continue;
        }
        if (index > TOP_RISK_LIMIT) {
          break;
        }
        top.add(Map.of(
            "no", String.format("R-%02d", index++),
            "desc", truncate(str(finding.get("title")), 60),
            "level", "■ " + SEVERITY_LABELS.getOrDefault(level, level),
            "module", "—",
            "clause", "—"));
      }
      if (!top.isEmpty()) {
        merged.put("top_risks", top);
      }
    }
    return merged;
  }

  // ── 报告的风险登记 / 处置计划 / 优先级：对接 remediation_plan（V32） ──

  /** 风险登记与处置计划各自的行数上限（篇幅取舍与 {@link #VULN_ROW_LIMIT} 同一考量）。 */
  static final int RISK_ROW_LIMIT = 20;
  static final int TREATMENT_ROW_LIMIT = 20;
  /** 优先级表行数上限。 */
  static final int PRIORITY_ROW_LIMIT = 10;

  /** 整改策略中文标签（与 web/src/pages/RemediationPlans.jsx 的 STRATEGY_LABELS 一致）。 */
  private static final Map<String, String> STRATEGY_LABELS = Map.of(
      "MITIGATE", "缓解", "ACCEPT", "接受", "TRANSFER", "转移", "AVOID", "避免");

  /** 整改状态中文标签（与 web/src/pages/RemediationPlans.jsx 的 STATUS_LABELS 一致）。 */
  private static final Map<String, String> REMEDIATION_STATUS_LABELS = Map.of(
      "OPEN", "待开始", "IN_PROGRESS", "进行中", "DONE", "已完成",
      "VERIFIED", "已验证", "CLOSED", "已关闭");

  /** 等级画法与 top_risks 一致：单值前加 ■；无依据时不编造，写 —。 */
  private static final String NO_LEVEL = "—";

  /**
   * 计划行 → 报告内部行（项目口径与客户口径共用同一个映射器，形状与 finding 取数同款约束）。
   *
   * <p>{@code finding_severity} 来自 {@code LEFT JOIN finding}（{@link #planMapperForReport()}）：
   * 计划未关联 finding（或关联行已不存在）时为 null，等级不编造。
   */
  private static final String REMEDIATION_PLAN_COLUMNS = """
      rp.id, rp.project_id, rp.finding_id, rp.asset_id, rp.title, rp.strategy, rp.owner,
      rp.due_date, rp.status, rp.measures, f.severity AS finding_severity
      """;

  /** 计划行排序：逾期口径同服务层（期限早且未完成在前），其余按 id 稳定排序。 */
  private static final String REMEDIATION_PLAN_ORDER =
      "ORDER BY CASE WHEN rp.due_date IS NULL THEN 1 ELSE 0 END, rp.due_date ASC, rp.id";

  /** 未关闭（进行中）的计划才算"风险登记"行：DONE/VERIFIED/CLOSED 已经处置完毕。 */
  private static boolean isOpenPlan(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    return !"DONE".equals(value) && !"VERIFIED".equals(value) && !"CLOSED".equals(value);
  }

  /** 状态文本：库里的混合大小写/未知值统一转大写查标签；未知值原样回显，不吞枚举信息。 */
  private static String statusLabel(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    return REMEDIATION_STATUS_LABELS.getOrDefault(value, value);
  }

  /** 计划行 → 报告内部行的映射器（两个取数口径共用，列形状一致）。 */
  private static RowMapper<Map<String, Object>> planMapperForReport() {
    return (ResultSet rs, int rowNum) -> {
      java.sql.Date dueDate = rs.getDate("due_date");
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("id", rs.getLong("id"));
      row.put("finding_id", nullableLong(rs, "finding_id"));
      row.put("title", rs.getString("title"));
      row.put("strategy", rs.getString("strategy"));
      row.put("owner", rs.getString("owner"));
      row.put("due_date", dueDate == null ? null : dueDate.toLocalDate().toString());
      row.put("status", rs.getString("status"));
      row.put("measures", rs.getString("measures"));
      row.put("severity", normalizeSeverity(rs.getString("finding_severity")));
      return row;
    };
  }

  /**
   * 由整改计划装配「风险登记（t34）/ 处置计划（t42）/ 整改优先级（t45）」三张表。
   *
   * <p>这三张此前只留「未填写」占位（第 3 档兜底），V32 有了 {@code remediation_plan} 实体后
   * 数据是现成的：标题/策略/责任人/期限/措施。装配规则：
   * <ul>
   *   <li><b>risks</b>：每条**未关闭**（状态不在 DONE/VERIFIED/CLOSED）的计划一行；
   *       等级由关联发现的严重度推导（无关联不编造，写 —）；处置状态并入 note 列
   *       （该表没有独立状态列，13 列绑定见 checklist_template.map.yaml）；</li>
   *   <li><b>treatments</b>：**全部**计划各一行（含已关闭，处置证据要在报告里可追溯）；
   *       策略转中文标签；该表同样没有状态列，状态并入 action 文案；</li>
   *   <li><b>priorities</b>：未关闭计划按严重度推导 P0/P1/P2（严重→P0、高→P1、其余→P2）；</li>
   *   <li>取数范围：项目级=本作业项目；客户级=客户下全部项目；租户谓词一律在 SQL 上。</li>
   * </ul>
   *
   * <p><b>合并优先级不变</b>：调用方/已存 blocks 给了同名字段时以其为准（putIfAbsent）——
   * 自动装配只补缺，不覆盖人工编写或历史已存的章节；三张表都取不到计划时也不放空行，
   * 留给 {@link #fillMissingRoots} 的「未填写」占位（语义仍是"查了没有计划"）。
   *
   * @param assessment 作业行（租户校验通过后才有值）
   * @param tenantId 当前租户
   * @param blocks 上游章节（含调用方传入与已存数据）
   * @return 合并后的章节数据
   */
  private Map<String, Object> buildRemediationBlocks(AssessmentRow assessment, Long tenantId,
                                                     Map<String, Object> blocks) {
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);
    List<Map<String, Object>> plans = reportPlans(assessment, tenantId);
    if (plans.isEmpty()) {
      return merged;
    }

    if (!merged.containsKey("risks")) {
      List<Map<String, Object>> risks = new ArrayList<>();
      int index = 1;
      for (Map<String, Object> plan : plans) {
        if (!isOpenPlan(str(plan.get("status")))) {
          continue;
        }
        if (index > RISK_ROW_LIMIT) {
          break;
        }
        String severity = str(plan.get("severity"));
        String level = severity.isBlank() ? NO_LEVEL : "■ " + SEVERITY_LABELS.getOrDefault(severity, severity);
        // basis 写“依据什么登记”：有就是关联的发现（可回查 finding 表），无关联不编造写 —
        Long findingId = plan.get("finding_id") instanceof Long id ? id : null;
        String basis = findingId == null ? "—" : "关联发现 #" + findingId;
        risks.add(placeholder(
            "no", String.format("R-%02d", index++),
            "stage", orDefault(SEVERITY_LABELS.getOrDefault(severity, ""), ""),
            "desc", truncate(str(plan.get("title")), 60),
            "p", "", "s", "",
            "level", level,
            "exists", "■ 是",
            "basis", basis,
            "action", truncate(str(plan.get("measures")), 60),
            "vp", "", "vs", "", "vlevel", "",
            "note", "状态：" + statusLabel(str(plan.get("status")))));
      }
      if (!risks.isEmpty()) {
        merged.put("risks", risks);
      }
    }

    if (!merged.containsKey("treatments")) {
      List<Map<String, Object>> treatments = new ArrayList<>();
      int index = 1;
      for (Map<String, Object> plan : plans) {
        if (index > TREATMENT_ROW_LIMIT) {
          break;
        }
        String statusText = statusLabel(str(plan.get("status")));
        String action = truncate(str(plan.get("measures")), 60);
        // 该表绑定只有 no/strategy/action/owner/due 五列，处置状态并入 action 文案保证可见
        String actionWithStatus = action.isBlank() ? "（状态：" + statusText + "）"
            : action + "（状态：" + statusText + "）";
        treatments.add(Map.of(
            "no", String.format("R-%02d", index++),
            "strategy", "■ " + STRATEGY_LABELS.getOrDefault(
                str(plan.get("strategy")).toUpperCase(Locale.ROOT),
                str(plan.get("strategy"))),
            "action", actionWithStatus,
            "owner", orDefault(str(plan.get("owner")), "—"),
            "due", orDefault(str(plan.get("due_date")), "")));
      }
      if (!treatments.isEmpty()) {
        merged.put("treatments", treatments);
      }
    }

    if (!merged.containsKey("priorities")) {
      List<Map<String, Object>> priorities = new ArrayList<>();
      for (Map<String, Object> plan : plans) {
        if (priorities.size() >= PRIORITY_ROW_LIMIT) {
          break;
        }
        if (!isOpenPlan(str(plan.get("status")))) {
          continue;
        }
        priorities.add(Map.of(
            "level", planPriority(str(plan.get("severity"))),
            "item", truncate(str(plan.get("title")), 60),
            "due", orDefault(str(plan.get("due_date")), "")));
      }
      if (!priorities.isEmpty()) {
        merged.put("priorities", priorities);
      }
    }
    return merged;
  }

  /** 优先级推导：关联严重发现的计划先整改（P0 > P1 > P2），无关联一律 P2。 */
  private static String planPriority(String severity) {
    return switch (severity) {
      case "critical" -> "P0";
      case "high" -> "P1";
      default -> "P2";
    };
  }

  /**
   * 报告用的整改计划集合（项目口径与客户口径，同一个映射器）。
   *
   * <p>PROJECT：本作业项目的全部计划（计划按 project_id 挂在项目上，不随单次扫描过滤）。
   * CUSTOMER：客户下全部项目的计划（{@code p.customer_id} 枚举项目）。
   *
   * <p><b>租户隔离</b>：{@code rp.tenant_id}、{@code project.tenant_id}（客户级再加
   * {@code customer.tenant_id}）都必须等于当前租户——与 {@link #resolveCustomerScans}
   * 的三重限定同款；severity 经 {@code LEFT JOIN finding} 关联（可能为 null，等级不编造）。
   *
   * @param assessment 作业行（含 projectId / customerId / scope）
   * @param tenantId 当前租户
   * @return 计划行（空列表 = 该范围内没有计划）
   */
  private List<Map<String, Object>> reportPlans(AssessmentRow assessment, Long tenantId) {
    if (!"CUSTOMER".equals(assessment.scope())) {
      if (assessment.projectId() == null) {
        // 防御：项目级作业理论上必有项目；没有就不查（避免全租户范围误伤）
        return List.of();
      }
      return jdbcTemplate.query(
          "SELECT " + REMEDIATION_PLAN_COLUMNS + " FROM remediation_plan rp\n"
              + "LEFT JOIN finding f ON f.id = rp.finding_id\n"
              + "WHERE rp.tenant_id = ? AND rp.project_id = ?\n"
              + REMEDIATION_PLAN_ORDER,
          planMapperForReport(), tenantId, assessment.projectId());
    }
    if (assessment.customerId() == null) {
      return List.of();
    }
    return jdbcTemplate.query(
        "SELECT " + REMEDIATION_PLAN_COLUMNS + " FROM remediation_plan rp\n"
            + "JOIN project p ON p.id = rp.project_id\n"
            + "JOIN customer c ON c.id = p.customer_id\n"
            + "LEFT JOIN finding f ON f.id = rp.finding_id\n"
            + "WHERE rp.tenant_id = ? AND p.customer_id = ?\n"
            + "  AND c.tenant_id = ? AND p.tenant_id = ?\n"
            + REMEDIATION_PLAN_ORDER,
        planMapperForReport(), tenantId, assessment.customerId(), tenantId, tenantId);
  }

  // ── 报告的发现取数：项目口径 / 客户口径 ──────────────────────────────

  /**
   * 报告表格取数的列（项目口径与客户口径**共用同一段 SQL 与同一个映射器**，
   * 否则两张报告的列名/取值口径会各走各的）。
   *
   * <p>{@code source} 与 {@code status} 不直接进表格：前者供客户级 t6 工具链聚合，
   * 后者供客户级 t36 风险概要统计（项目级这两项仍走各自原有 SQL）。
   */
  private static final String REPORT_FINDING_COLUMNS = """
      f.title, f.component_name, f.component_version, f.severity, f.status,
      COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.extra_data.source')), '未标注') AS source,
      COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.cve_id')),
               JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.cveId')),
               JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.rule_id')),
               JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.ruleId')),
               CONCAT('#', f.id)) AS vuln_id,
      COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.extra_data.fixed_version')), '')
        AS fixed_version,
      COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.recommendation')), '')
        AS recommendation
      """;

  /** 报告里的发现排序：严重在前（与界面一致），同级按 id 稳定排序。 */
  private static final String REPORT_FINDING_ORDER = """
      ORDER BY CASE LOWER(f.severity)
                 WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
               f.id
      """;

  /** 发现行 → 报告内部行（键名固定，两个口径共用）。 */
  private static RowMapper<Map<String, Object>> findingMapper() {
    return (ResultSet rs, int rowNum) -> {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("id", rs.getString("vuln_id"));
      row.put("title", rs.getString("title"));
      row.put("component", rs.getString("component_name"));
      row.put("version", rs.getString("component_version"));
      row.put("level", normalizeSeverity(rs.getString("severity")));
      row.put("fixedVersion", rs.getString("fixed_version"));
      row.put("recommendation", rs.getString("recommendation"));
      row.put("source", rs.getString("source"));
      row.put("status", rs.getString("status"));
      return row;
    };
  }

  /**
   * 报告用的发现集合（两种评估口径，同一个映射器）。
   *
   * <p>PROJECT：沿用原口径——该项目的发现；作业绑定了主扫描时限定该次扫描。
   *
   * <p>CUSTOMER：客户下每个软件**各自最近一次已完成扫描**的发现（{@link #resolveCustomerScans}）。
   * 没有可选来源时返回空集：不跨项目编数，也不拿 0 冒充“查过了没有”。
   */
  private List<Map<String, Object>> reportFindings(AssessmentRow assessment, Long scanTaskId,
                                                   CustomerScans customerScans) {
    if (!"CUSTOMER".equals(assessment.scope())) {
      return jdbcTemplate.query(
          "SELECT " + REPORT_FINDING_COLUMNS
              + " FROM finding f\n"
              + "WHERE f.project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)\n"
              + "  AND (? IS NULL OR f.scan_task_id = ?)\n"
              + REPORT_FINDING_ORDER,
          findingMapper(), assessment.id(), scanTaskId, scanTaskId);
    }
    if (customerScans.isEmpty()) {
      return List.of();
    }
    List<Long> taskIds = customerScans.taskIds();
    return jdbcTemplate.query(
        "SELECT " + REPORT_FINDING_COLUMNS
            + " FROM finding f\nWHERE f.scan_task_id IN (" + placeholders(taskIds.size()) + ")\n"
            + REPORT_FINDING_ORDER,
        findingMapper(), taskIds.toArray());
  }

  /**
   * 客户级的 {@code t6}（检测手段/工具链）与 {@code t36}（风险概要）——与漏洞清单**同源**。
   *
   * <p>为什么客户级不从 facts 取：{@code assembleForCustomer} 的事实是“客户下全部扫描”的并集
   * （既有 V20 口径，用于判据与得分），而报告表格取的是“最新已完成扫描”。同一张报告里两个数字
   * 若各用一套口径就会自相矛盾，所以这里统一按传入的聚合发现集算。
   *
   * <p>取值格式与项目级 t6/t36 完全一致（前者是“已产出发现的检测组件：…”与“N 条发现（…）”；
   * 后者是“发现总数 / 未标误报·未关闭 / 未复测通过 / 已复测·已关闭”四列）。
   */
  private static Map<String, Object> customerStatsBlocks(List<Map<String, Object>> findings) {
    Map<String, Long> bySeverity = new LinkedHashMap<>();
    Map<String, Long> bySource = new LinkedHashMap<>();
    int risky = 0;
    int residual = 0;
    int effective = 0;
    for (Map<String, Object> finding : findings) {
      String level = str(finding.get("level"));
      if (!level.isBlank()) {
        bySeverity.merge(level, 1L, Long::sum);
      }
      bySource.merge(orDefault(str(finding.get("source")), "未标注"), 1L, Long::sum);
      String status = str(finding.get("status")).toLowerCase();
      if (!"false_positive".equals(status) && !"closed".equals(status)) {
        risky++;
      }
      if (!"retested".equals(status) && !"closed".equals(status)) {
        residual++;
      }
      if ("retested".equals(status) || "closed".equals(status)) {
        effective++;
      }
    }
    String toolchain = bySource.entrySet().stream()
        .sorted(Map.Entry.<String, Long>comparingByValue().reversed()
            .thenComparing(Map.Entry.comparingByKey()))
        .map(entry -> entry.getKey() + " " + entry.getValue() + " 条")
        .collect(java.util.stream.Collectors.joining("、"));

    Map<String, Object> blocks = new LinkedHashMap<>();
    blocks.put("t6", Map.of(
        "toolchain", "已产出发现的检测组件：" + toolchain,
        "detection", findings.size() + " 条发现（严重 " + bySeverity.getOrDefault("critical", 0L)
            + " / 高 " + bySeverity.getOrDefault("high", 0L)
            + " / 中 " + bySeverity.getOrDefault("medium", 0L)
            + " / 低 " + bySeverity.getOrDefault("low", 0L) + "）"));
    blocks.put("t36", Map.of(
        "total", "发现总数 " + findings.size(),
        "risky", "未标误报/未关闭 " + risky,
        "residual", "未复测通过 " + residual,
        "effective", "已复测/已关闭 " + effective));
    return blocks;
  }

  /**
   * 客户级报告的发现来源：客户下**每个软件各自最近一次已完成扫描**。
   *
   * <p>为什么不是“客户下全部扫描”：同一软件的多次扫描会重复检出同一批漏洞，按次累加会把
   * 一个漏洞在报告里数成两条；取每个软件的最新已完成扫描，既保住“当前态”，又让计数可复核。
   *
   * @param scans 选中的扫描（一个软件至多一条，顺序按项目首次出现的顺序）
   */
  private record CustomerScans(List<CustomerScan> scans) {

    /** 非客户级作业／客户没有可用扫描。 */
    static final CustomerScans NONE = new CustomerScans(List.of());

    boolean isEmpty() {
      return scans.isEmpty();
    }

    List<Long> taskIds() {
      return scans.stream().map(CustomerScan::scanTaskId).toList();
    }
  }

  /** 参与客户级聚合的一次已完成扫描（{@code projectId} 只用于去重，不进报告）。 */
  private record CustomerScan(long projectId, long scanTaskId, String status, String updatedAt) {}

  /**
   * 解析客户级报告的取数来源。
   *
   * <p><b>租户隔离是三重限定</b>：{@code customer.tenant_id}、{@code project.tenant_id} 与
   * {@code scan_task.tenant_id} 都必须等于当前租户——只靠 {@code project.customer_id} 等于作业上的
   * 客户 ID 是不够的（作业行与客户行的归属是两次独立写入，历史数据可能不一致）。
   *
   * <p>排序 {@code updated_at DESC, id DESC} 后逐项目取第一条**已完成**的扫描：更新的失败/进行中
   * 扫描不会顶掉它（失败的扫描 finding 可能只入了一半，拿它当报告基准就是拿半成品下结论）。
   *
   * @param tenantId 当前租户
   * @param customerId 作业上的客户（可空：客户级作业理论上非空，防御性判空）
   * @return 每个软件一条“最新已完成扫描”；客户没有软件或没有已完成扫描时为空
   */
  private CustomerScans resolveCustomerScans(long tenantId, Long customerId) {
    if (customerId == null) {
      return CustomerScans.NONE;
    }
    List<CustomerScan> candidates = jdbcTemplate.query(
        """
        SELECT st.id AS scan_task_id, st.project_id, st.status, st.updated_at
        FROM scan_task st
        JOIN project p ON p.id = st.project_id
        JOIN customer c ON c.id = p.customer_id
        WHERE p.customer_id = ? AND c.tenant_id = ? AND p.tenant_id = ? AND st.tenant_id = ?
        ORDER BY st.project_id, st.updated_at DESC, st.id DESC
        """,
        (rs, rowNum) -> new CustomerScan(
            rs.getLong("project_id"), rs.getLong("scan_task_id"),
            String.valueOf(rs.getString("status")),
            String.valueOf(rs.getTimestamp("updated_at"))),
        customerId, tenantId, tenantId, tenantId);
    Map<Long, CustomerScan> latestPerProject = new LinkedHashMap<>();
    for (CustomerScan scan : candidates) {
      if (!isCompletedScan(scan.status())) {
        continue;
      }
      // 已按 updated_at DESC, id DESC 排序：同一项目的第一条已完成扫描就是“最新已完成”
      latestPerProject.putIfAbsent(scan.projectId(), scan);
    }
    return new CustomerScans(List.copyOf(latestPerProject.values()));
  }

  /** 已完成扫描的状态取值（与 {@link ChecklistFactAssembler} 的 COMPLETED_STATUS 一致）。 */
  private static boolean isCompletedScan(String status) {
    return "COMPLETED".equalsIgnoreCase(status) || "SUCCESS".equalsIgnoreCase(status);
  }

  /**
   * 装配“证据与说明”章节数据（批次 2）：{@code evidence / revisions / improve / bibliography / signers}。
   *
   * <p>数据全来自**库里已有的**，不编造：
   * <ul>
   *   <li>{@code evidence}：绑定扫描任务 + 客户级聚合扫描（每个软件最新一次已完成扫描）
   *       + {@code checklist_evidence} 记录 + 人工确认事实；</li>
   *   <li>{@code revisions}：本报告的版本/日期/生成人（即这条记录本身）；</li>
   *   <li>{@code improve}：由事实**复述**出的待办（不写建议性措辞，不替评估人下结论）；</li>
   *   <li>{@code bibliography}：检查表模板与版本、本次扫描任务；</li>
   *   <li>{@code signers}：参数未提供签署栏时给一个**待签空骨架**（有值时由 apply_params 盖）。</li>
   * </ul>
   */
  private Map<String, Object> buildNarrativeBlocks(AssessmentRow assessment, Long scanTaskId,
                                                   CustomerScans customerScans,
                                                   Map<String, Object> blocks,
                                                   Map<String, Object> params,
                                                   ChecklistFacts facts) {
    long assessmentId = assessment.id();
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);

    if (!merged.containsKey("evidence")) {
      List<Map<String, Object>> evidence = new ArrayList<>();
      jdbcTemplate.query(
          """
          SELECT s.scan_task_id, t.status, t.updated_at
          FROM checklist_assessment_scan s
          JOIN scan_task t ON t.id = s.scan_task_id
          WHERE s.assessment_id = ?
          ORDER BY s.is_primary DESC, s.id
          """,
          rs -> {
            String date = String.valueOf(rs.getTimestamp("updated_at"));
            evidence.add(Map.of(
                "i", String.valueOf(evidence.size() + 1),
                "name", "扫描任务 #" + rs.getLong("scan_task_id") + "（" + rs.getString("status") + "）",
                "type", "■ 扫描结果",
                "clause", "A/B/C 全条款（技术事实基准）",
                "owner", "本平台",
                "date", date.substring(0, Math.min(10, date.length()))));
          },
          assessmentId);
      // 客户级作业没有 project 可查，扫描证据来自聚合来源（每个软件最新一次已完成扫描），
      // 行形状与上面的绑定扫描一致——报告里能追溯“这份客户报告用的是哪几次扫描”。
      if (!customerScans.isEmpty()) {
        for (CustomerScan scan : customerScans.scans()) {
          String date = scan.updatedAt();
          evidence.add(Map.of(
              "i", String.valueOf(evidence.size() + 1),
              "name", "扫描任务 #" + scan.scanTaskId() + "（" + scan.status() + "）",
              "type", "■ 扫描结果",
              "clause", "A/B/C 全条款（技术事实基准）",
              "owner", "本平台",
              "date", date.substring(0, Math.min(10, date.length()))));
        }
      }
      jdbcTemplate.query(
          """
          SELECT evidence_type, ref_type, ref_id, file_name, note, uploaded_by, created_at
          FROM checklist_evidence WHERE assessment_id = ? ORDER BY id LIMIT 20
          """,
          rs -> {
            String name = orDefault(orDefault(rs.getString("file_name"), rs.getString("note")),
                "引用 " + str(rs.getString("ref_type")) + " #" + rs.getLong("ref_id"));
            String created = String.valueOf(rs.getTimestamp("created_at"));
            evidence.add(Map.of(
                "i", String.valueOf(evidence.size() + 1),
                "name", truncate(name, 40),
                "type", "■ " + str(rs.getString("evidence_type")),
                "clause", "—",
                "owner", orDefault(rs.getString("uploaded_by"), "—"),
                "date", created.substring(0, Math.min(10, created.length()))));
          },
          assessmentId);
      int manualFacts = readManualFacts(assessmentId).size();
      if (manualFacts > 0) {
        evidence.add(Map.of(
            "i", String.valueOf(evidence.size() + 1),
            "name", "评估人确认事实 " + manualFacts + " 项（内网源 / 替代品 / 审计报告 / 配置基线 / root 运行）",
            "type", "■ 人工确认",
            "clause", "依赖人工事实的条款（R7/R9/R10/R11）",
            "owner", tenantScope.currentUsername(),
            "date", java.time.LocalDate.now().toString()));
      }
      if (!evidence.isEmpty()) {
        merged.put("evidence", evidence);
      }
    }

    if (!merged.containsKey("revisions")) {
      String version = params == null ? "" : str(params.get("版本"));
      merged.put("revisions", List.of(Map.of(
          "version", version.isBlank() ? "v1.0" : version,
          "date", java.time.LocalDate.now().toString(),
          "editor", tenantScope.currentUsername(),
          "note", "由平台按评估作业 #" + assessmentId + " 生成",
          "scope", "全文")));
    }

    if (!merged.containsKey("improve")) {
      List<String> improve = new ArrayList<>();
      if (facts.aboveMedium() > 0) {
        improve.add("处置 " + facts.aboveMedium() + " 条中危及以上发现（严重 "
            + facts.severity("critical") + " / 高 " + facts.severity("high")
            + " / 中 " + facts.severity("medium") + "）后复评");
      }
      if (facts.fixVersionAvailable() > 0) {
        improve.add(facts.fixVersionAvailable() + " 条发现已有修复版本，需升级并验证");
      }
      if (facts.licenseUndeclared() > 0) {
        improve.add("补充 " + facts.licenseUndeclared() + " 个组件的许可证声明");
      }
      if (!improve.isEmpty()) {
        merged.put("improve", improve);
      }
    }

    if (!merged.containsKey("bibliography")) {
      List<Map<String, Object>> bibliography = new ArrayList<>();
      jdbcTemplate.query(
          """
          SELECT t.name, v.version_no, v.source_checksum
          FROM checklist_template_version v JOIN checklist_template t ON t.id = v.template_id
          WHERE v.id = ?
          """,
          rs -> {
            String checksum = str(rs.getString("source_checksum"));
            bibliography.add(Map.of("no", "1", "name", rs.getString("name") + "（v"
                + rs.getInt("version_no") + "，checksum "
                + checksum.substring(0, Math.min(8, checksum.length())) + "）"));
          },
          assessment.templateVersionId());
      if (scanTaskId != null) {
        bibliography.add(Map.of("no", "2",
            "name", "扫描任务 #" + scanTaskId + "（SBOM / 漏洞库 / 许可证策略等检测结果）"));
      }
      if (!bibliography.isEmpty()) {
        merged.put("bibliography", bibliography);
      }
    }

    if (!merged.containsKey("signers")) {
      Map<String, Object> provided = params == null ? Map.of() : map(params.get("签署栏"));
      if (provided.isEmpty()) {
        merged.put("signers", List.of(
            Map.of("role", "编制", "name", "", "duty", "", "sign", "", "date", ""),
            Map.of("role", "审核", "name", "", "duty", "", "sign", "", "date", ""),
            Map.of("role", "批准", "name", "", "duty", "", "sign", "", "date", "")));
      }
    }
    return merged;
  }

  /**
   * 装配“结构与风险统计”两张表（t7 构成图谱 / t36 风险统计）——能自动的都自动。
   *
   * <p>{@code t7}：图谱节点/边、组件数来自扫描与拓扑（SBOM 格式取最新一条记录）；
   * 图谱深度与直接/间接组件数**本平台未计算**，因此写“—（未评估）”而不是编个数。
   *
   * <p>{@code t36}：四列口径来自 {@code finding.status}，并且在值里写清口径：
   * “未标误报/未关闭”“未复测通过”“已复测/已关闭”——不写“残余风险 7”这种没口径的数字。
   */
  private Map<String, Object> buildStructureBlocks(long assessmentId, Long scanTaskId,
                                                   Map<String, Object> blocks,
                                                   ChecklistFacts facts) {
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);

    if (!merged.containsKey("t7")) {
      Map<String, Object> t7 = new LinkedHashMap<>();
      t7.put("graph", facts.topologyNodes() > 0
          ? "■ 有（" + facts.topologyNodes() + " 节点 / " + facts.topologyEdges() + " 边）"
          : "□ 无");
      t7.put("graph_level", "—（图谱深度未评估）");
      t7.put("graph_updated", latestScanUpdatedAt(assessmentId));
      t7.put("sbom_format", sbomFormat(assessmentId, scanTaskId));
      t7.put("components", String.valueOf(facts.componentsTotal()));
      t7.put("direct", "—");
      t7.put("indirect", "—");
      merged.put("t7", t7);
    }

    if (!merged.containsKey("t36")) {
      Map<String, Object> counts = jdbcTemplate.queryForMap(
          """
          SELECT COUNT(*) AS total,
                 SUM(CASE WHEN LOWER(status) NOT IN ('false_positive','closed')
                          THEN 1 ELSE 0 END) AS risky,
                 SUM(CASE WHEN LOWER(status) NOT IN ('retested','closed')
                          THEN 1 ELSE 0 END) AS residual,
                 SUM(CASE WHEN LOWER(status) IN ('retested','closed')
                          THEN 1 ELSE 0 END) AS effective
          FROM finding
          WHERE project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)
            AND (? IS NULL OR scan_task_id = ?)
          """,
          assessmentId, scanTaskId, scanTaskId);
      merged.put("t36", Map.of(
          "total", "发现总数 " + intOf(counts.get("total")),
          "risky", "未标误报/未关闭 " + intOf(counts.get("risky")),
          "residual", "未复测通过 " + intOf(counts.get("residual")),
          "effective", "已复测/已关闭 " + intOf(counts.get("effective"))));
    }
    return merged;
  }

  /** 作业绑定扫描里最近一次的更新时间（供 t7.graph_updated）。 */
  private String latestScanUpdatedAt(long assessmentId) {
    List<String> values = jdbcTemplate.query(
        """
        SELECT t.updated_at FROM checklist_assessment_scan s
        JOIN scan_task t ON t.id = s.scan_task_id
        WHERE s.assessment_id = ? ORDER BY t.updated_at DESC LIMIT 1
        """,
        (rs, rowNum) -> String.valueOf(rs.getTimestamp(1)), assessmentId);
    if (values.isEmpty()) {
      return "—";
    }
    String value = values.get(0);
    return value.length() >= 10 ? value.substring(0, 10) : value;
  }

  /** 该项目/该次扫描最新的 SBOM 格式（供 t7.sbom_format）。 */
  private String sbomFormat(long assessmentId, Long scanTaskId) {
    List<String> values = jdbcTemplate.query(
        """
        SELECT sb.format FROM sbom_record sb
        WHERE sb.project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)
          AND (? IS NULL OR sb.scan_task_id = ?)
        ORDER BY sb.id DESC LIMIT 1
        """,
        (rs, rowNum) -> String.valueOf(rs.getString(1)), assessmentId, scanTaskId, scanTaskId);
    return values.isEmpty() ? "—" : values.get(0);
  }

  /**
   * 兜底：给**没有事实源、需人工填**的章节补“存在但标注未填写”的占位。
   *
   * <p>为什么这么做：渲染校验要求根键存在（宁可拒回也不产半成品），但评估依据/产品清单/
   * 测评方法/优势短板/跟踪安排这五张没有事实源。补占位让**报告能出去、缺什么一目了然**，
   * 比“整份报告生不出来”更可用；调用方给了真值时以其为准（putIfAbsent）。
   *
   * <p>第二类占位是 {@code t6 / vulns / risk_distribution / top_risks / evidence}：它们**有**
   * 事实源（发现与扫描），但对“客户下还没有软件 / 还没有已完成扫描”的客户级作业来说，
   * 事实就是“没有”。这几张以前不兜底，于是一个合法的空客户会被渲染校验 400 拒回
   * （2026-12-15 P0-1b：id=10 客户级报告缺 5 个根键）。占位写「暂无数据」而不是编 0 条漏洞：
   * “查了没有”和“没得查”在报告里必须能分辨。
   */
  private static Map<String, Object> fillMissingRoots(Map<String, Object> blocks) {
    Map<String, Object> merged = new LinkedHashMap<>(blocks == null ? Map.of() : blocks);
    merged.putIfAbsent("standards",
        List.of(Map.of("no", "—", "name", "未填写", "version", "")));
    merged.putIfAbsent("products",
        List.of(Map.of("i", "—", "name", "未填写", "version", "",
            "role", "□ 供方 □ 需方", "clauses", "")));
    merged.putIfAbsent("methods",
        List.of(Map.of("method", "未填写", "done", "□ 是 □ 否", "target", "")));
    merged.putIfAbsent("t28",
        Map.of("strength", "未填写", "improve", "未填写", "weak", "未填写"));
    merged.putIfAbsent("t46",
        Map.of("next_date", "未填写", "review_mode", "□ 材料复核 □ 现场复核", "cycle", ""));
    // 以下几张同样无事实源：风险登记/处置计划需要可能性·影响·责任人·期限，
    // 周期任务与成熟度阶段需要评估结论——都不编，补“未填写”占位（第 3 档兜底）
    merged.putIfAbsent("t5",
        Map.of("name", "未填写", "version", "", "type", "", "lang", "", "deploy", "",
            "usage", "", "users", "", "level", ""));
    merged.putIfAbsent("risks", List.of(placeholder(
        "no", "R-01", "stage", "", "desc", "未填写", "p", "", "s", "", "level", "",
        "exists", "", "basis", "", "action", "", "vp", "", "vs", "", "vlevel", "",
        "note", "")));
    merged.putIfAbsent("treatments", List.of(Map.of(
        "no", "R-01", "strategy", "未填写", "action", "", "owner", "", "due", "")));
    merged.putIfAbsent("cycle_tasks", List.of(Map.of(
        "code", "T01", "task", "未填写", "interval", "", "actual", "", "status", "— 未评估",
        "last", "—")));
    merged.putIfAbsent("maturity_stages", List.of(Map.of(
        "stage", "未填写", "org", "未评估", "system", "未评估", "risk", "未评估",
        "level", "未评估")));
    merged.putIfAbsent("priorities", List.of(Map.of("level", "P0", "item", "未填写", "due", "")));
    merged.putIfAbsent("distribution", List.of(Map.of("name", "未填写", "value", "□ 是 □ 否")));
    // 发现类章节的“暂无数据”兜底（客户级空数据时由这里保证报告仍能渲染）
    merged.putIfAbsent("t6", Map.of("toolchain", "暂无数据", "detection", "暂无数据"));
    merged.putIfAbsent("vulns", List.of(Map.of(
        "i", "—", "id", "—", "component", "暂无数据", "version", "—",
        "severity", severityMarks(""), "publicity", "□ 已公开 □ 未公开",
        "fix", "—", "advice", "—")));
    merged.putIfAbsent("risk_distribution", List.of(Map.of(
        "stage", "暂无数据", "item_count", "0", "risky", "0", "ratio", "0%")));
    merged.putIfAbsent("top_risks", List.of(Map.of(
        "no", "—", "desc", "暂无数据", "level", "—", "module", "—", "clause", "—")));
    merged.putIfAbsent("evidence", List.of(Map.of(
        "i", "—", "name", "暂无数据", "type", "—", "clause", "—", "owner", "—", "date", "—")));
    // improve 由事实复述生成，事实全 0 时它也不存在；它同样是渲染校验的必需根键
    // （映射清单 required_roots 里 54 个之一），否则“空客户能出报告”只差这一张。
    merged.putIfAbsent("improve", List.of("暂无数据"));
    return merged;
  }

  /**
   * 构造一行占位数据：{@code placeholder("no", "R-01", "desc", "未填写", ...)}。
   *
   * <p>为什么不用 {@code Map.of}：它最多支持 10 对键值，而风险登记那张表有 13 列
   * （编译期就会报“找不到合适的方法”）。
   */
  private static Map<String, Object> placeholder(String... keyValues) {
    Map<String, Object> row = new LinkedHashMap<>();
    for (int index = 0; index + 1 < keyValues.length; index += 2) {
      row.put(keyValues[index], keyValues[index + 1]);
    }
    return row;
  }

  private static String fixText(Map<String, Object> finding) {
    String fixed = str(finding.get("fixedVersion"));
    return fixed.isBlank() ? "■ 未修复" : "■ 有修复版本（" + fixed + "）";
  }

  private static String severityMarks(String level) {
    return SEVERITY_ORDER.stream()
        .map(item -> (item.equals(level) ? "■ " : "□ ") + SEVERITY_LABELS.get(item))
        .collect(java.util.stream.Collectors.joining(" "));
  }

  private static String normalizeSeverity(String severity) {
    String text = severity == null ? "" : severity.toLowerCase();
    if (text.contains("crit")) {
      return "critical";
    }
    if (text.contains("high")) {
      return "high";
    }
    if (text.contains("med")) {
      return "medium";
    }
    if (text.contains("low")) {
      return "low";
    }
    return "";
  }

  private static String truncate(String text, int limit) {
    String value = text == null ? "" : text.replaceAll("\\s+", " ").trim();
    return value.length() <= limit ? value : value.substring(0, limit) + "…";
  }

  /**
   * 读该作业已保存的报告章节数据（人工提供的“无事实源章节”）。
   *
   * @param assessmentId 作业 ID
   * @return 根键 → 章节数据；没存过返回空 map
   * @throws NotFoundException 作业不存在/越权
   */
  public Map<String, Object> reportBlocks(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    return readReportBlocks(assessmentId);
  }

  /**
   * 保存报告章节数据（整体覆盖：前端提交的就是完整的一份）。
   *
   * <p>为什么要落库而不是每次生成时现传：这 12 张表是评估人**一次填写、多次复用**的内容，
   * 现传的话刷新就没了（原来就是这个状态）。合并优先级：调用方传入 &gt; 本处存储 &gt; 自动装配 &gt; 占位。
   *
   * @param assessmentId 作业 ID
   * @param blocks 根键 → 章节数据（传空对象 = 清空已存的）
   * @return 保存后的内容
   */
  @Transactional
  public Map<String, Object> putReportBlocks(long assessmentId, Map<String, Object> blocks) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    Map<String, Object> payload = blocks == null ? Map.of() : blocks;
    jdbcTemplate.update(
        "UPDATE checklist_assessment SET report_blocks_json = CAST(? AS JSON) WHERE id = ?",
        json.write(payload), assessmentId);
    auditService.record(null, AuditService.ACTION_CHECKLIST_REPORT_BLOCKS_SAVE,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("roots", payload.keySet()));
    log.info("报告章节数据已保存：assessment={} 根键 {} 个", assessmentId, payload.size());
    return payload;
  }

  /** 读库（调用方已完成租户校验）。 */
  private Map<String, Object> readReportBlocks(long assessmentId) {
    List<String> rows = jdbcTemplate.query(
        "SELECT report_blocks_json FROM checklist_assessment WHERE id = ?",
        (rs, rowNum) -> rs.getString(1), assessmentId);
    if (rows.isEmpty() || rows.get(0) == null || rows.get(0).isBlank()) {
      return new LinkedHashMap<>();
    }
    return new LinkedHashMap<>(json.readMap(rows.get(0)));
  }

  /** 报告 docx 落对象存储（与原件同桶；键按租户/作业分层，便于归档清理）。 */
  private void putObject(String objectKey, byte[] content) {
    putObject(objectKey, content,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
  }

  /** 通用对象写入（证据附件按原始 content-type 落桶）。 */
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
      throw new IllegalStateException("写入对象存储失败：" + ex.getMessage(), ex);
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> map(Object value) {
    return value instanceof Map<?, ?> row ? (Map<String, Object>) row : Map.of();
  }

  private static int intOf(Object value) {
    return value instanceof Number number ? number.intValue() : 0;
  }

  private static BigDecimal decimalOf(Object value) {
    return value instanceof Number number ? BigDecimal.valueOf(number.doubleValue()) : null;
  }

  // ── 内部 ────────────────────────────────────────────────────────────

  /**
   * 读取该作业已确认的人工事实（键 → 值）。
   *
   * <p>值已解码：布尔是 {@code Boolean}，{@code eol_components} 是 {@code List<String>}。
   * **未确认的键根本不出现**（不是 false）——界面据此显示“未确认”。
   *
   * @param assessmentId 作业 ID
   * @return 已确认事实；可能为空 map
   * @throws NotFoundException 作业不存在/越权
   */
  public Map<String, Object> manualFacts(long assessmentId) {
    Long tenantId = tenantScope.requireTenantId();
    requireAssessment(tenantId, assessmentId);
    return readManualFacts(assessmentId);
  }

  /**
   * 写入（或清除）人工确认事实。
   *
   * <p><b>语义（关键）</b>：值为 {@code null} = **清除该确认 → 回到“未确认”**，而不是存成 false；
   * 键不存在 = 不动该项。这样评估人能撤销一个填错的确认，而不至于把它变成“确认过的不是”。
   *
   * @param assessmentId 作业 ID
   * @param body 键必须落在 {@link ChecklistFactAssembler#MANUAL_FACT_KEYS} 或
   *     {@link ChecklistFactAssembler#EOL_COMPONENTS_KEY} 内（白名单，防脏键静默入库）
   * @return 更新后的完整确认集合
   * @throws NotFoundException 作业不存在/越权
   * @throws IllegalArgumentException 键不在白名单，或值类型不对
   */
  @Transactional
  public Map<String, Object> putManualFacts(long assessmentId, Map<String, Object> body) {
    Long tenantId = tenantScope.requireTenantId();
    AssessmentRow assessment = requireAssessment(tenantId, assessmentId);
    requireEditable(assessment);
    if (body == null || body.isEmpty()) {
      throw new IllegalArgumentException("请求体不能为空");
    }

    List<String> allowed = new ArrayList<>(ChecklistFactAssembler.MANUAL_FACT_KEYS);
    allowed.add(ChecklistFactAssembler.EOL_COMPONENTS_KEY);
    List<String> unknown = body.keySet().stream()
        .filter(key -> !allowed.contains(key))
        .sorted()
        .toList();
    if (!unknown.isEmpty()) {
      throw new IllegalArgumentException("不认识的事实键：" + String.join("、", unknown)
          + "（允许：" + String.join("、", allowed) + "）");
    }

    for (Map.Entry<String, Object> entry : body.entrySet()) {
      String encoded = encodeFactValue(entry.getKey(), entry.getValue());
      if (encoded == null) {
        jdbcTemplate.update(
            "DELETE FROM checklist_manual_fact WHERE assessment_id = ? AND fact_key = ?",
            assessmentId, entry.getKey());
        continue;
      }
      jdbcTemplate.update(
          """
          INSERT INTO checklist_manual_fact (assessment_id, fact_key, fact_value, confirmed_by)
          VALUES (?, ?, ?, ?)
          ON DUPLICATE KEY UPDATE fact_value = VALUES(fact_value),
                                  confirmed_by = VALUES(confirmed_by)
          """,
          assessmentId, entry.getKey(), encoded, tenantScope.currentUsername());
    }

    Map<String, Object> updated = readManualFacts(assessmentId);
    auditService.record(null, AuditService.ACTION_CHECKLIST_MANUAL_FACT_SET,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("keys", body.keySet(), "confirmed", updated.size()));
    log.info("人工确认事实已更新：assessment={} 现有 {} 项", assessmentId, updated.size());
    return updated;
  }

  /** 读库（调用方已完成租户校验；值解码成 Boolean / List&lt;String&gt;）。 */
  private Map<String, Object> readManualFacts(long assessmentId) {
    Map<String, Object> facts = new LinkedHashMap<>();
    jdbcTemplate.query(
        "SELECT fact_key, fact_value FROM checklist_manual_fact "
            + "WHERE assessment_id = ? ORDER BY fact_key",
        rs -> {
          String key = rs.getString("fact_key");
          String value = rs.getString("fact_value");
          if (ChecklistFactAssembler.EOL_COMPONENTS_KEY.equals(key)) {
            facts.put(key, json.readStringList(value));
          } else if ("true".equalsIgnoreCase(value)) {
            facts.put(key, Boolean.TRUE);
          } else if ("false".equalsIgnoreCase(value)) {
            facts.put(key, Boolean.FALSE);
          } else {
            facts.put(key, value);
          }
        },
        assessmentId);
    return facts;
  }

  /**
   * 编码事实值。
   *
   * @return 落库文本；{@code null} 表示“清除该确认”
   * @throws IllegalArgumentException 值类型不对（宁可 400，也不静默存个怪值）
   */
  private String encodeFactValue(String key, Object value) {
    if (value == null) {
      return null;
    }
    if (ChecklistFactAssembler.EOL_COMPONENTS_KEY.equals(key)) {
      if (!(value instanceof List<?> list)) {
        throw new IllegalArgumentException(key + " 需要字符串数组");
      }
      return json.write(list.stream().map(String::valueOf).toList());
    }
    if (value instanceof Boolean bool) {
      return bool ? "true" : "false";
    }
    if (value instanceof String text
        && ("true".equalsIgnoreCase(text) || "false".equalsIgnoreCase(text))) {
      return text.toLowerCase();
    }
    throw new IllegalArgumentException(key + " 需要布尔值（true/false）或 null（清除）");
  }

  /** 作业行（租户校验通过后才有值）。
   *
   * <p>{@code templateVersionNo} 是版本号（界面显示 vN 用），0 表示版本行缺失——不编造一个号。
   */
  private record AssessmentRow(long id, Long projectId, long templateVersionId, int templateVersionNo,
                               String name, String assessorOrg, String status,
                               String scope, Long customerId, int rowVersion, String signerJson) {}

  private AssessmentRow requireAssessment(long tenantId, long assessmentId) {
    Long sessionCustomerId = TenantContext.customerId();
    String customerClause = sessionCustomerId == null ? ""
        : " AND (a.customer_id = ? OR a.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))";
    String sql = """
         SELECT a.id, a.project_id, a.template_version_id, v.version_no AS template_version_no,
                a.name, a.assessor_org, a.status, a.scope, a.customer_id,
                a.row_version, a.signer_json
         FROM checklist_assessment a
         LEFT JOIN checklist_template_version v ON v.id = a.template_version_id
         WHERE a.id = ? AND a.tenant_id = ?
         """ + customerClause;
    List<Object> params = new ArrayList<>(List.of(assessmentId, tenantId));
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
      params.add(tenantId);
      params.add(sessionCustomerId);
    }
    List<AssessmentRow> rows = jdbcTemplate.query(sql,
         (rs, rowNum) -> new AssessmentRow(rs.getLong("id"),
             rs.getObject("project_id") == null ? null : rs.getLong("project_id"),
             rs.getLong("template_version_id"), rs.getInt("template_version_no"),
             rs.getString("name"),
             rs.getString("assessor_org"), rs.getString("status"),
             rs.getString("scope"),
             rs.getObject("customer_id") == null ? null : rs.getLong("customer_id"),
             rs.getInt("row_version"),
             rs.getString("signer_json")),
         params.toArray());
    if (rows.isEmpty()) {
      throw new NotFoundException("作业不存在");
    }
    return rows.get(0);
  }

  /** 规范化库里的状态；未知状态按状态冲突拒绝（409），不静默放行。 */
  private static String normalizeExistingStatus(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new StateConflictException("检查表作业当前状态不合法: " + status);
    }
    return value;
  }

  /**
   * 写路径的不可变守卫：只有 DRAFT 允许修改。提交后（SUBMITTED/REVIEWED/LOCKED）一律拒绝，
   * 需要修改时先由有权限的用户重开为 DRAFT。服务层每个写方法都调用它，控制器不能绕过。
   */
  private static void requireEditable(AssessmentRow assessment) {
    String status = normalizeExistingStatus(assessment.status());
    if (!STATUS_DRAFT.equals(status)) {
      throw new StateConflictException("检查表作业状态为 " + status
          + "，不可修改（仅 DRAFT 可编辑；如需修改请先重开为 DRAFT）");
    }
  }

  private static Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private void requireProject(long tenantId, long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    Integer found = sessionCustomerId == null
        ? jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
            Integer.class, projectId, tenantId)
        : jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            Integer.class, projectId, tenantId, sessionCustomerId);
    if (found == null || found == 0) {
      throw new NotFoundException("项目不存在");
    }
  }

  /** 主扫描任务（多扫描时取 is_primary；没标主则取最早绑定的）。 */
  private Long primaryScanTask(long assessmentId) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT scan_task_id FROM checklist_assessment_scan WHERE assessment_id = ? "
            + "ORDER BY is_primary DESC, id LIMIT 1",
        (rs, rowNum) -> rs.getLong(1), assessmentId);
    return ids.isEmpty() ? null : ids.get(0);
  }

  /** 冲突说明（报告/界面显示"为什么这条取更严"）。 */
  private String conflictReason(Map<String, Object> row) {
    if (!Boolean.TRUE.equals(row.get("conflict"))) {
      return null;
    }
    return clamp("机器判定 " + str(row.get("verdictLabel")) + "，人工判定 "
        + str(row.get("manualVerdict")) + "，二者冲突，以更严者为准（"
        + str(row.get("conflictType")) + "）");
  }

  /** 按列宽夹取（V12 的 machine_reason/conflict_reason 是 VARCHAR(500)）。 */
  static String clamp(String text) {
    if (text == null) {
      return null;
    }
    return text.length() <= REASON_MAX ? text : text.substring(0, REASON_MAX);
  }

  private static String str(Object value) {
    return value == null ? "" : String.valueOf(value);
  }

  private static String nullable(Object value) {
    return value == null || "".equals(value) ? null : String.valueOf(value);
  }

  private static String orDefault(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value;
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> mapList(Object value) {
    return value instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
  }

  /**
   * 生成 {@code ?,?,?} 占位符（用于 {@code IN} 列表）。
   *
   * <p>为什么拼占位符而不是拼值：值仍全部走 {@code PreparedStatement} 参数，
   * 拼的只是“有几个问号”，不存在 SQL 注入面。
   *
   * @param count 元素个数（必须大于 0；调用方在此之前判空，避免生成非法的 {@code IN ()}）
   */
  private static String placeholders(int count) {
    return String.join(",", Collections.nCopies(count, "?"));
  }
}
