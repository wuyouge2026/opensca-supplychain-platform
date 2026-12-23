package com.opensca.api.project;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 例外审批实体（2026-12-19 P2-b，V40 {@code project_exception_approval}）。
 *
 * <p>高风险不可修时的风险接受：原因 / 补偿措施 / 审批人 / 有效期 / 到期复核。
 * 职责切分：
 * <ul>
 *   <li><b>创建</b>：{@link #create} 仅限 ADMIN（{@link AdminGuard}——例外审批是管理员动作，
 *       文档明确口径；{@code project:edit} 由控制器先行校验，服务层再判角色）。关联发现可空
 *       （null = 项目级例外）；非空时校验发现归属该项目（跨项目 404）。</li>
 *   <li><b>读取</b>：{@link #list} 租户隔离（跨租户按不存在 404）；<b>到期复核</b>——
 *       惰性把 {@code valid_until < today} 的 ACTIVE 写回 EXPIRED（写回 + 审计
 *       {@code EXCEPTION_EXPIRED}）；客户级汇总/仪表盘联动留 P3，不在此表达。</li>
 *   <li><b>撤销</b>：{@link #revoke} 仅限 ADMIN；REVOKED 是终态（重复撤销 409）；
 *       审计 {@code EXCEPTION_REVOKED}。</li>
 * </ul>
 *
 * <p>审计：{@code EXCEPTION_CREATED} / {@code EXCEPTION_REVOKED} / {@code EXCEPTION_EXPIRED}。
 */
@Service
public class ProjectExceptionService {

  private static final Logger log = LoggerFactory.getLogger(ProjectExceptionService.class);

  /** 审计动作：例外创建。 */
  public static final String ACTION_EXCEPTION_CREATED = "EXCEPTION_CREATED";
  /** 审计动作：例外撤销。 */
  public static final String ACTION_EXCEPTION_REVOKED = "EXCEPTION_REVOKED";
  /** 审计动作：例外到期（读路径惰性写回时留痕）。 */
  public static final String ACTION_EXCEPTION_EXPIRED = "EXCEPTION_EXPIRED";

  public static final String STATUS_ACTIVE = "ACTIVE";
  public static final String STATUS_EXPIRED = "EXPIRED";
  public static final String STATUS_REVOKED = "REVOKED";

  private static final Set<String> STATUSES =
      Set.of(STATUS_ACTIVE, STATUS_EXPIRED, STATUS_REVOKED);

  private static final Set<String> RISK_LEVELS =
      Set.of("critical", "high", "medium", "low");

  /** 列表分派用的惰性到期 SQL 片段（测试与实现同口径锚点）。 */
  static final String LAZY_EXPIRE_WHERE =
      "WHERE project_id = ? AND tenant_id = ? AND status = 'ACTIVE' AND valid_until < ?";

  /** 例外行投影（列表 / 撤销共用同一 SELECT 形状）。 */
  public record ExceptionRow(long id, long projectId, Long findingId, String riskLevel,
      String reason, String compensation, String approver, LocalDate validUntil,
      String status, String createdBy, Instant createdAt, Instant updatedAt) {}

  private static final String EXCEPTION_COLUMNS =
      "id, project_id, finding_id, risk_level, reason, compensation, approver, valid_until, "
          + "status, created_by, created_at, updated_at";

  /**
   * 创建请求。
   *
   * @param findingId    关联发现 ID（可空 = 项目级例外）
   * @param riskLevel    风险等级 critical/high/medium/low（大小写不敏感，服务层归一小写）
   * @param reason       例外原因（为什么不能修/为什么接受）
   * @param compensation 补偿措施（接受风险后的缓解手段）
   * @param approver     审批人姓名/账号（业务留痕）
   * @param validUntil   有效期截止日（含当日；必须 >= 今天）
   */
  public record CreateRequest(Long findingId, String riskLevel, String reason,
      String compensation, String approver, LocalDate validUntil) {}

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;

  public ProjectExceptionService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
  }

  // ── 创建（ADMIN 专属） ────────────────────────────────────

  /**
   * 创建例外审批（仅限 ADMIN）。
   *
   * <p>为什么服务层再判一次角色：{@code project:edit} 只表达「能编辑项目」，例外审批是
   * 更高门槛的管理员动作（文档明确口径）；AdminGuard 判角色集合（大小写不敏感），
   * 非 ADMIN 403 且不触达数据层。
   *
   * @throws ForbiddenException 非 ADMIN（403）
   * @throws NotFoundException  关联发现不存在或不属于该项目（404）
   * @throws IllegalArgumentException 风险等级非法 / 有效期在过去 / 文案超长（400）
   */
  @Transactional
  public Map<String, Object> create(long projectId, CreateRequest request) {
    AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();

    String riskLevel = normalizeRiskLevel(request.riskLevel());
    String reason = normalizeText(request.reason(), "例外原因", 500);
    String compensation = normalizeText(request.compensation(), "补偿措施", 500);
    String approver = normalizeText(request.approver(), "审批人", 80);
    LocalDate validUntil = request.validUntil();
    if (validUntil == null || validUntil.isBefore(LocalDate.now())) {
      throw new IllegalArgumentException("有效期不能为空且不能早于今天: " + validUntil);
    }
    if (request.findingId() != null) {
      requireFindingInProject(request.findingId(), projectId);
    }

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO project_exception_approval
            (tenant_id, project_id, finding_id, risk_level, reason, compensation,
             approver, valid_until, status, created_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
          """, new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setLong(2, projectId);
      if (request.findingId() == null) {
        ps.setNull(3, java.sql.Types.BIGINT);
      } else {
        ps.setLong(3, request.findingId());
      }
      ps.setString(4, riskLevel);
      ps.setString(5, reason);
      ps.setString(6, compensation);
      ps.setString(7, approver);
      ps.setDate(8, java.sql.Date.valueOf(validUntil));
      ps.setString(9, actor);
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("例外登记未返回主键");
    }
    long exceptionId = key.longValue();

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("projectId", projectId);
    detail.put("findingId", request.findingId());
    detail.put("riskLevel", riskLevel);
    detail.put("approver", approver);
    detail.put("validUntil", validUntil.toString());
    auditService.record(actor, ACTION_EXCEPTION_CREATED,
        "project_exception_approval", String.valueOf(exceptionId), detail);
    log.info("例外审批已创建：project={} exception={} finding={} by={}",
        projectId, exceptionId, request.findingId(), actor);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("id", exceptionId);
    body.put("projectId", projectId);
    body.put("findingId", request.findingId());
    body.put("riskLevel", riskLevel);
    body.put("reason", reason);
    body.put("compensation", compensation);
    body.put("approver", approver);
    body.put("validUntil", validUntil.toString());
    body.put("status", STATUS_ACTIVE);
    body.put("createdBy", actor);
    return body;
  }

  // ── 列表 + 惰性到期 ──────────────────────────────────────

  /**
   * 例外列表（含已过期标记；到期复核是读路径惰性写回）。
   *
   * <p>先把 {@code valid_until < today} 的 ACTIVE 行写回 EXPIRED（逐行审计
   * {@code EXCEPTION_EXPIRED}），再读回列表——「看到的就是已复核的」，用户不需要再点
   * 任何刷新。REVOKED 不参与惰性到期（撤销是终态，撤销的行到期不重复过期）。
   *
   * @throws NotFoundException 项目不存在或不属于当前租户（跨租户 404）
   */
  @Transactional
  public Map<String, Object> list(long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    String projectName = requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();

    lazyExpire(projectId, tenantId, actor);

    List<ExceptionRow> rows = jdbcTemplate.query(
        "SELECT " + EXCEPTION_COLUMNS + " FROM project_exception_approval "
            + "WHERE project_id = ? AND tenant_id = ? "
            + "ORDER BY CASE status WHEN 'ACTIVE' THEN 0 WHEN 'EXPIRED' THEN 1 ELSE 2 END, "
            + "valid_until ASC, id DESC",
        exceptionRowMapper(), projectId, tenantId);

    List<Map<String, Object>> items = new ArrayList<>(rows.size());
    for (ExceptionRow row : rows) {
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("id", row.id());
      item.put("projectId", row.projectId());
      item.put("findingId", row.findingId());
      item.put("riskLevel", row.riskLevel());
      item.put("reason", row.reason());
      item.put("compensation", row.compensation());
      item.put("approver", row.approver());
      item.put("validUntil", row.validUntil() == null ? null : row.validUntil().toString());
      item.put("expired", STATUS_EXPIRED.equals(row.status())
          || (STATUS_ACTIVE.equals(row.status()) && row.validUntil() != null
              && row.validUntil().isBefore(LocalDate.now())));
      item.put("status", row.status());
      item.put("createdBy", row.createdBy());
      item.put("createdAt", row.createdAt());
      items.add(item);
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("projectId", projectId);
    result.put("projectName", projectName);
    result.put("items", items);
    return result;
  }

  /** 惰性到期：valid_until < today 的 ACTIVE 写回 EXPIRED，逐行审计；失败只记日志。 */
  private void lazyExpire(long projectId, Long tenantId, String actor) {
    try {
      List<ExceptionRow> expired = jdbcTemplate.query(
          "SELECT " + EXCEPTION_COLUMNS + " FROM project_exception_approval "
              + LAZY_EXPIRE_WHERE,
          exceptionRowMapper(), projectId, tenantId, LocalDate.now());
      if (expired.isEmpty()) {
        return;
      }
      jdbcTemplate.update(
          "UPDATE project_exception_approval SET status = 'EXPIRED' " + LAZY_EXPIRE_WHERE,
          projectId, tenantId, LocalDate.now());
      for (ExceptionRow row : expired) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("projectId", projectId);
        detail.put("findingId", row.findingId());
        detail.put("validUntil", row.validUntil() == null ? null : row.validUntil().toString());
        detail.put("expiredAt", Instant.now().toString());
        auditService.record(actor, ACTION_EXCEPTION_EXPIRED,
            "project_exception_approval", String.valueOf(row.id()), detail);
      }
      log.info("例外到期惰性写回完成：project={} count={}", projectId, expired.size());
    } catch (RuntimeException ex) {
      // 到期复核是附加信息：写回失败不拖垮列表（行下次读取还会再试）
      log.warn("例外到期惰性写回失败（不影响列表读取）: project={}", projectId, ex);
    }
  }

  // ── 撤销（ADMIN 专属） ────────────────────────────────────

  /**
   * 撤销例外（仅限 ADMIN；REVOKED 是终态）。
   *
   * <p>撤销语义：风险接受的决定被撤回——此后该发现/项目重新按未例外口径参与统计与门禁
   * （联动是 P3 客户级汇总批次的事，本服务只管状态本身）。
   *
   * @throws ForbiddenException 非 ADMIN（403）
   * @throws NotFoundException  例外不存在（含跨租户，404）
   * @throws StateConflictException 已 REVOKED（重复撤销，409）
   */
  @Transactional
  public Map<String, Object> revoke(long projectId, long exceptionId) {
    AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    requireProjectName(tenantId, projectId);
    String actor = tenantScope.currentUsername();

    List<ExceptionRow> found = jdbcTemplate.query(
        "SELECT " + EXCEPTION_COLUMNS + " FROM project_exception_approval "
            + "WHERE id = ? AND project_id = ? AND tenant_id = ?",
        exceptionRowMapper(), exceptionId, projectId, tenantId);
    if (found.isEmpty()) {
      throw new NotFoundException("例外不存在: " + exceptionId);
    }
    ExceptionRow row = found.get(0);
    if (STATUS_REVOKED.equals(normalizeExistingStatus(row.status()))) {
      throw new StateConflictException("例外 " + exceptionId + " 已撤销，不能重复撤销");
    }

    jdbcTemplate.update(
        "UPDATE project_exception_approval SET status = 'REVOKED' "
            + "WHERE id = ? AND tenant_id = ?",
        exceptionId, tenantId);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("projectId", projectId);
    detail.put("findingId", row.findingId());
    detail.put("previousStatus", row.status());
    detail.put("riskLevel", row.riskLevel());
    auditService.record(actor, ACTION_EXCEPTION_REVOKED,
        "project_exception_approval", String.valueOf(exceptionId), detail);
    log.info("例外审批已撤销：project={} exception={} by={}", projectId, exceptionId, actor);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("id", exceptionId);
    body.put("status", STATUS_REVOKED);
    return body;
  }

  // ── 校验与映射 ────────────────────────────────────────────

  private RowMapper<ExceptionRow> exceptionRowMapper() {
    return (rs, rowNum) -> new ExceptionRow(
        rs.getLong("id"),
        rs.getLong("project_id"),
        rs.getObject("finding_id") == null ? null : rs.getLong("finding_id"),
        rs.getString("risk_level"),
        rs.getString("reason"),
        rs.getString("compensation"),
        rs.getString("approver"),
        localDate(rs, "valid_until"),
        rs.getString("status"),
        rs.getString("created_by"),
        instant(rs, "created_at"),
        instant(rs, "updated_at"));
  }

  private static LocalDate localDate(ResultSet rs, String column) throws SQLException {
    java.sql.Date value = rs.getDate(column);
    return value == null ? null : value.toLocalDate();
  }

  private static Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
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

  /** 关联发现必须属于该项目（跨项目/不存在 404）。 */
  private void requireFindingInProject(long findingId, long projectId) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM finding WHERE id = ? AND project_id = ?",
        (rs, rowNum) -> rs.getLong(1), findingId, projectId);
    if (ids.isEmpty()) {
      throw new NotFoundException("发现不存在或不属于该项目: " + findingId);
    }
  }

  private static String normalizeRiskLevel(String raw) {
    String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    if (!RISK_LEVELS.contains(value)) {
      throw new IllegalArgumentException(
          "风险等级不合法: " + raw + "（允许值: critical/high/medium/low）");
    }
    return value;
  }

  private static String normalizeExistingStatus(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new StateConflictException("例外当前状态不合法: " + status);
    }
    return value;
  }

  private static String normalizeText(String raw, String field, int max) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException(field + "不能为空");
    }
    String value = raw.trim();
    if (value.length() > max) {
      throw new IllegalArgumentException(field + "过长（上限 " + max + " 字符）");
    }
    return value;
  }
}
