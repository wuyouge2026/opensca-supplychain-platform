package com.opensca.api.remediation;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 整改与防护措施的业务实体服务（V32）。
 *
 * <p>为什么单开 remediation_plan 而不是复用 remediation_draft：
 * 草稿只是“AI 写了什么文本”，没有责任人/期限/措施/验证闭环；本实体回答
 * “整改了多少（byStatus/total）/ 谁负责（owner）/ 何时完成（dueDate）/ 谁验证关闭
 * （verifiedBy/verifiedAt）”，且不把 finding.status 借来近似整改完成度。
 *
 * <p>安全与审计约束：
 * <ul>
 *   <li><b>租户隔离</b>：读写 SQL 一律带 {@code tenant_id = ?}；详情/更新/状态推进
 *       跨租户与不存在统一 404，不泄露存在性；创建时项目/finding/asset 必须同属当前租户
 *       且 finding/asset 必须属于同一项目。</li>
 *   <li><b>状态机</b>：{@code OPEN → IN_PROGRESS → DONE → VERIFIED → CLOSED}，
 *       另允许 {@code DONE → IN_PROGRESS}（验证不通过打回）；CLOSED 是终态，没有 DELETE
 *       （软关闭即 CLOSED，保留处置证据）。非法跃迁返回可读 409，非法枚举 400。</li>
 *   <li><b>闭环证据</b>：进入 DONE 或 VERIFIED 时必须已有/随请求提交非空
 *       {@code verificationNote}；进入 VERIFIED 时写入当前用户为 {@code verifiedBy}
 *       与当前时间 {@code verifiedAt}。</li>
 *   <li><b>审计</b>：创建/编辑/状态推进分别记 {@code REMEDIATION_PLAN_CREATED} /
 *       {@code UPDATED} / {@code STATUS_CHANGED}，目标类型 {@code remediation_plan}。</li>
 * </ul>
 */
@Service
public class RemediationPlanService {

  /** 整改策略合法集合；与 V32 迁移注释及前端保持一致。 */
  static final Set<String> STRATEGIES = Set.of("MITIGATE", "ACCEPT", "TRANSFER", "AVOID");

  /** 整改状态合法集合。 */
  static final Set<String> STATUSES =
      Set.of("OPEN", "IN_PROGRESS", "DONE", "VERIFIED", "CLOSED");

  /** 允许的状态跃迁：顺序推进 + DONE 验证不通过打回 IN_PROGRESS；CLOSED 无出边。 */
  private static final Map<String, Set<String>> ALLOWED_TRANSITIONS = Map.of(
      "OPEN", Set.of("IN_PROGRESS"),
      "IN_PROGRESS", Set.of("DONE"),
      "DONE", Set.of("IN_PROGRESS", "VERIFIED"),
      "VERIFIED", Set.of("CLOSED"),
      "CLOSED", Set.of());

  /**
   * 逾期口径（单一口径，列表/计数/列表项 overdue 标记共用）：
   * 有 due_date 且早于今天，并且状态尚未进入 DONE/VERIFIED/CLOSED。
   * LOWER(status) 兼容历史混合大小写。
   */
  static final String OVERDUE_CONDITION =
      "due_date IS NOT NULL AND due_date < CURDATE()"
          + " AND LOWER(status) NOT IN ('done','verified','closed')";

  private static final String STATUS_OPEN = "OPEN";
  private static final String STATUS_IN_PROGRESS = "IN_PROGRESS";
  private static final String STATUS_DONE = "DONE";
  private static final String STATUS_VERIFIED = "VERIFIED";
  private static final String STATUS_CLOSED = "CLOSED";

  private static final int TITLE_MAX_LENGTH = 500;
  private static final int OWNER_MAX_LENGTH = 120;
  private static final int TEXT_MAX_LENGTH = 10000;

  /** 列表/详情共用列；overdue 由调用方在 SELECT 里追加 CASE 表达式。 */
  private static final String PLAN_COLUMNS = """
      id, project_id, finding_id, asset_id, title, strategy, owner, due_date, status,
      measures, verification_note, created_by, verified_by, verified_at, created_at, updated_at
      """;

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;

  public RemediationPlanService(
      JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
  }

  // ── 查询与计数 ───────────────────────────────────────────

  /**
   * 整改计划列表 + 管理计数。
   *
   * <p>计数口径：{@code total}/{@code byStatus}/{@code overdue} 是当前租户（可选项目）
   * 范围内的全量，不受 {@code status}/{@code overdue} 过滤影响；{@code items} 应用过滤；
   * {@code matched} 是过滤后的返回条数。
   *
   * @param projectId 可选：按项目过滤
   * @param status    可选：按状态过滤（大小写不敏感，非法值 400）
   * @param overdue   可选：true 时只返回逾期计划
   */
  public Map<String, Object> listPlans(Long projectId, String status, Boolean overdue) {
    Long tenantId = tenantScope.requireTenantId();
    String statusFilter = normalizeStatusFilter(status);

    StringBuilder baseWhere = new StringBuilder("tenant_id = ?");
    List<Object> baseParams = new ArrayList<>();
    baseParams.add(tenantId);
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      baseWhere.append(" AND project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)");
      baseParams.add(tenantId);
      baseParams.add(sessionCustomerId);
    }
    if (projectId != null) {
      baseWhere.append(" AND project_id = ?");
      baseParams.add(projectId);
    }

    StringBuilder itemSql = new StringBuilder("SELECT ").append(PLAN_COLUMNS)
        .append(", CASE WHEN ").append(OVERDUE_CONDITION).append(" THEN 1 ELSE 0 END AS overdue")
        .append(" FROM remediation_plan WHERE ").append(baseWhere);
    List<Object> itemParams = new ArrayList<>(baseParams);
    if (statusFilter != null) {
      itemSql.append(" AND LOWER(status) = ?");
      itemParams.add(statusFilter.toLowerCase(Locale.ROOT));
    }
    if (Boolean.TRUE.equals(overdue)) {
      itemSql.append(" AND ").append(OVERDUE_CONDITION);
    }
    itemSql.append(
        " ORDER BY CASE WHEN due_date IS NULL THEN 1 ELSE 0 END, due_date ASC, id DESC");
    List<RemediationPlanDto> items =
        jdbcTemplate.query(itemSql.toString(), planMapper(), itemParams.toArray());

    List<StatusCount> counts = jdbcTemplate.query(
        "SELECT LOWER(status) AS status, COUNT(*) AS cnt FROM remediation_plan WHERE "
            + baseWhere + " GROUP BY LOWER(status)",
        (rs, rowNum) -> new StatusCount(rs.getString("status"), rs.getLong("cnt")),
        baseParams.toArray());
    Map<String, Long> byStatus = new LinkedHashMap<>();
    for (String s : List.of(STATUS_OPEN, STATUS_IN_PROGRESS, STATUS_DONE, STATUS_VERIFIED, STATUS_CLOSED)) {
      byStatus.put(s, 0L);
    }
    long total = 0;
    for (StatusCount count : counts) {
      long cnt = count.count();
      total += cnt;
      String key = count.status() == null || count.status().isBlank()
          ? "UNKNOWN"
          : count.status().trim().toUpperCase(Locale.ROOT);
      byStatus.merge(key, cnt, Long::sum);
    }

    Long overdueCount = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM remediation_plan WHERE " + baseWhere + " AND " + OVERDUE_CONDITION,
        Long.class, baseParams.toArray());

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("items", items);
    result.put("total", total);
    result.put("byStatus", byStatus);
    result.put("overdue", overdueCount == null ? 0L : overdueCount);
    result.put("matched", items.size());
    return result;
  }

  /** 读取当前租户下的单条整改计划；跨租户/不存在统一 404。 */
  private RemediationPlanDto getPlan(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    try {
      if (sessionCustomerId == null) {
        return jdbcTemplate.queryForObject(
            "SELECT " + PLAN_COLUMNS + ", CASE WHEN " + OVERDUE_CONDITION
                + " THEN 1 ELSE 0 END AS overdue"
                + " FROM remediation_plan WHERE id = ? AND tenant_id = ?",
            planMapper(), id, tenantId);
      }
      return jdbcTemplate.queryForObject(
          "SELECT " + PLAN_COLUMNS + ", CASE WHEN " + OVERDUE_CONDITION
              + " THEN 1 ELSE 0 END AS overdue"
              + " FROM remediation_plan WHERE id = ? AND tenant_id = ?"
              + " AND project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)",
          planMapper(), id, tenantId, tenantId, sessionCustomerId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("整改计划不存在: " + id);
    }
  }

  // ── 创建 ─────────────────────────────────────────────────

  /**
   * 新建整改计划。初始状态固定为 OPEN；projectId 必填，findingId/assetId 可选但必须
   * 属于同一项目与当前租户（跨租户按不存在 404）。
   */
  @Transactional
  public RemediationPlanDto createPlan(
      RemediationPlanController.CreateRemediationPlanRequest request) {
    String title = normalizeTitle(request.title());
    String strategy = normalizeStrategy(request.strategy());
    String owner = normalizeOwner(request.owner());
    String measures = normalizeText(request.measures(), "整改措施", TEXT_MAX_LENGTH);
    String status = request.status() == null || request.status().isBlank()
        ? STATUS_OPEN
        : normalizeStatus(request.status());
    if (!STATUS_OPEN.equals(status)) {
      throw new IllegalArgumentException(
          "新建整改计划初始状态只能是 OPEN（其余状态请通过状态推进接口变更）");
    }
    if (request.projectId() == null) {
      throw new IllegalArgumentException("项目 ID 不能为空");
    }

    Long tenantId = tenantScope.requireTenantId();
    assertProjectOwned(request.projectId(), tenantId);
    if (request.findingId() != null) {
      assertFindingOwned(request.findingId(), request.projectId(), tenantId);
    }
    if (request.assetId() != null) {
      assertAssetOwned(request.assetId(), request.projectId(), tenantId);
    }

    String actor = tenantScope.currentUsername();
    Date dueDate = request.dueDate() == null ? null : Date.valueOf(request.dueDate());
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO remediation_plan
            (tenant_id, project_id, finding_id, asset_id, title, strategy, owner, due_date,
             status, measures, created_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setLong(2, request.projectId());
      if (request.findingId() == null) {
        ps.setNull(3, Types.BIGINT);
      } else {
        ps.setLong(3, request.findingId());
      }
      if (request.assetId() == null) {
        ps.setNull(4, Types.BIGINT);
      } else {
        ps.setLong(4, request.assetId());
      }
      ps.setString(5, title);
      ps.setString(6, strategy);
      if (owner == null) {
        ps.setNull(7, Types.VARCHAR);
      } else {
        ps.setString(7, owner);
      }
      if (dueDate == null) {
        ps.setNull(8, Types.DATE);
      } else {
        ps.setDate(8, dueDate);
      }
      ps.setString(9, status);
      if (measures == null) {
        ps.setNull(10, Types.VARCHAR);
      } else {
        ps.setString(10, measures);
      }
      ps.setString(11, actor);
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("新建整改计划失败：未取回自增主键");
    }
    long id = key.longValue();

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("planId", id);
    detail.put("projectId", request.projectId());
    detail.put("findingId", request.findingId());
    detail.put("assetId", request.assetId());
    detail.put("title", title);
    detail.put("strategy", strategy);
    detail.put("owner", owner);
    detail.put("dueDate", request.dueDate() == null ? null : request.dueDate().toString());
    detail.put("status", status);
    auditService.record(actor, AuditService.ACTION_REMEDIATION_PLAN_CREATED,
        "remediation_plan", String.valueOf(id), detail);
    return getPlan(id);
  }

  // ── 编辑 ─────────────────────────────────────────────────

  /**
   * 编辑计划内容。只更新 title/strategy/owner/due_date/measures；归属与状态不可在此修改，
   * 状态只能走 {@link #changeStatus}。已 CLOSED 的计划不可再编辑（保留关闭证据）。
   */
  @Transactional
  public RemediationPlanDto updatePlan(
      long id, RemediationPlanController.UpdateRemediationPlanRequest request) {
    String title = normalizeTitle(request.title());
    String strategy = normalizeStrategy(request.strategy());
    String owner = normalizeOwner(request.owner());
    String measures = normalizeText(request.measures(), "整改措施", TEXT_MAX_LENGTH);

    Long tenantId = tenantScope.requireTenantId();
    RemediationPlanDto existing = getPlan(id);
    if (STATUS_CLOSED.equals(normalizeExistingStatus(existing.status()))) {
      throw new StateConflictException("已关闭的整改计划不可修改: " + id);
    }

    Date dueDate = request.dueDate() == null ? null : Date.valueOf(request.dueDate());
    int updated = jdbcTemplate.update(
        """
        UPDATE remediation_plan
           SET title = ?, strategy = ?, owner = ?, due_date = ?, measures = ?,
               updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND tenant_id = ?
        """,
        title, strategy, owner, dueDate, measures, id, tenantId);
    if (updated == 0) {
      throw new NotFoundException("整改计划不存在: " + id);
    }

    String actor = tenantScope.currentUsername();
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("planId", id);
    detail.put("projectId", existing.projectId());
    detail.put("title", title);
    detail.put("strategy", strategy);
    detail.put("owner", owner);
    detail.put("dueDate", request.dueDate() == null ? null : request.dueDate().toString());
    detail.put("status", existing.status());
    auditService.record(actor, AuditService.ACTION_REMEDIATION_PLAN_UPDATED,
        "remediation_plan", String.valueOf(id), detail);
    return getPlan(id);
  }

  // ── 状态推进与闭环 ───────────────────────────────────────

  /**
   * 推进整改计划状态。
   *
   * <p>允许的跃迁：OPEN→IN_PROGRESS、IN_PROGRESS→DONE、DONE→VERIFIED、VERIFIED→CLOSED，
   * 以及 DONE→IN_PROGRESS（验证不通过打回）；CLOSED 为终态。非法跃迁抛
   * {@link StateConflictException}（409），非法枚举抛 {@link IllegalArgumentException}（400）。
   *
   * <p>进入 DONE/VERIFIED 时 verificationNote 必须非空（随请求提交或已存在于计划）；
   * 进入 VERIFIED 时写入 verifiedBy=当前用户、verifiedAt=当前时间。
   */
  @Transactional
  public RemediationPlanDto changeStatus(
      long id, RemediationPlanController.StatusChangeRequest request) {
    String target = normalizeStatus(request.status());
    Long tenantId = tenantScope.requireTenantId();
    RemediationPlanDto existing = getPlan(id);
    String current = normalizeExistingStatus(existing.status());

    Set<String> allowed = ALLOWED_TRANSITIONS.getOrDefault(current, Set.of());
    if (!allowed.contains(target)) {
      String allowedText = allowed.isEmpty() ? "无（终态）" : String.join("/", allowed);
      throw new StateConflictException(
          "整改计划状态不允许从 " + current + " 变为 " + target + "（允许: " + allowedText + "）");
    }

    String note = normalizeText(request.verificationNote(), "验证说明", TEXT_MAX_LENGTH);
    if (note == null) {
      note = existing.verificationNote();
    }
    if ((STATUS_DONE.equals(target) || STATUS_VERIFIED.equals(target))
        && (note == null || note.isBlank())) {
      throw new IllegalArgumentException(
          "进入 " + target + " 前必须填写验证说明 verificationNote");
    }

    String actor = tenantScope.currentUsername();
    String verifiedBy = existing.verifiedBy();
    Timestamp verifiedAt =
        existing.verifiedAt() == null ? null : Timestamp.from(existing.verifiedAt());
    if (STATUS_VERIFIED.equals(target)) {
      verifiedBy = actor;
      verifiedAt = Timestamp.from(Instant.now());
    }

    int updated = jdbcTemplate.update(
        """
        UPDATE remediation_plan
           SET status = ?, verification_note = ?, verified_by = ?, verified_at = ?,
               updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND tenant_id = ? AND LOWER(status) = ?
        """,
        target, note, verifiedBy, verifiedAt, id, tenantId, current.toLowerCase(Locale.ROOT));
    if (updated == 0) {
      throw new StateConflictException("整改计划状态已变更，请刷新后重试: " + id);
    }

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("planId", id);
    detail.put("projectId", existing.projectId());
    detail.put("fromStatus", current);
    detail.put("toStatus", target);
    detail.put("verificationNote", note);
    auditService.record(actor, AuditService.ACTION_REMEDIATION_PLAN_STATUS_CHANGED,
        "remediation_plan", String.valueOf(id), detail);
    return getPlan(id);
  }

  // ── 归属校验 ─────────────────────────────────────────────

  private void assertProjectOwned(Long projectId, Long tenantId) {
    Long sessionCustomerId = TenantContext.customerId();
    Integer count = sessionCustomerId == null
        ? jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
            Integer.class, projectId, tenantId)
        : jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            Integer.class, projectId, tenantId, sessionCustomerId);
    if (count == null || count == 0) {
      throw new NotFoundException("项目不存在或不属于当前租户/客户: " + projectId);
    }
  }

  private void assertFindingOwned(Long findingId, Long projectId, Long tenantId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM finding WHERE id = ? AND project_id = ?"
            + " AND project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
        Integer.class, findingId, projectId, tenantId);
    if (count == null || count == 0) {
      throw new NotFoundException("风险发现不存在或不属于当前项目: " + findingId);
    }
  }

  private void assertAssetOwned(Long assetId, Long projectId, Long tenantId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM asset WHERE id = ? AND project_id = ? AND tenant_id = ?",
        Integer.class, assetId, projectId, tenantId);
    if (count == null || count == 0) {
      throw new NotFoundException("资产不存在或不属于当前项目: " + assetId);
    }
  }

  // ── 规范化与映射 ─────────────────────────────────────────

  static String normalizeStrategy(String raw) {
    String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
    if (!STRATEGIES.contains(value)) {
      throw new IllegalArgumentException(
          "整改策略不合法: " + raw + "（允许值: MITIGATE/ACCEPT/TRANSFER/AVOID）");
    }
    return value;
  }

  static String normalizeStatus(String raw) {
    String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new IllegalArgumentException(
          "整改计划状态不合法: " + raw + "（允许值: OPEN/IN_PROGRESS/DONE/VERIFIED/CLOSED）");
    }
    return value;
  }

  private static String normalizeStatusFilter(String raw) {
    return raw == null || raw.isBlank() ? null : normalizeStatus(raw);
  }

  private static String normalizeTitle(String raw) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException("整改计划标题不能为空");
    }
    String title = raw.trim();
    if (title.length() > TITLE_MAX_LENGTH) {
      throw new IllegalArgumentException("整改计划标题过长（上限 " + TITLE_MAX_LENGTH + " 字符）");
    }
    return title;
  }

  private static String normalizeOwner(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String owner = raw.trim();
    if (owner.length() > OWNER_MAX_LENGTH) {
      throw new IllegalArgumentException("整改负责人过长（上限 " + OWNER_MAX_LENGTH + " 字符）");
    }
    return owner;
  }

  private static String normalizeText(String raw, String label, int maxLength) {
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

  private static String normalizeExistingStatus(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new StateConflictException("整改计划当前状态不合法: " + status);
    }
    return value;
  }

  private RowMapper<RemediationPlanDto> planMapper() {
    return (rs, rowNum) -> {
      Date dueDate = rs.getDate("due_date");
      Timestamp verifiedAt = rs.getTimestamp("verified_at");
      Timestamp createdAt = rs.getTimestamp("created_at");
      Timestamp updatedAt = rs.getTimestamp("updated_at");
      return new RemediationPlanDto(
          rs.getLong("id"),
          rs.getLong("project_id"),
          nullableLong(rs, "finding_id"),
          nullableLong(rs, "asset_id"),
          rs.getString("title"),
          rs.getString("strategy"),
          rs.getString("owner"),
          dueDate == null ? null : dueDate.toLocalDate(),
          rs.getString("status"),
          rs.getString("measures"),
          rs.getString("verification_note"),
          rs.getString("created_by"),
          rs.getString("verified_by"),
          verifiedAt == null ? null : verifiedAt.toInstant(),
          rs.getBoolean("overdue"),
          createdAt == null ? null : createdAt.toInstant(),
          updatedAt == null ? null : updatedAt.toInstant());
    };
  }

  private static Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  /** byStatus 聚合行。 */
  private record StatusCount(String status, long count) {}
}
