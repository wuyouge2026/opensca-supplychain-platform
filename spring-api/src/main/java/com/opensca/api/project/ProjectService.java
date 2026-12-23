package com.opensca.api.project;

import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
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

@Service
public class ProjectService {
  private static final org.slf4j.Logger log =
      org.slf4j.LoggerFactory.getLogger(ProjectService.class);

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;
  private final CustomerScope customerScope;
  private final ProjectStageService projectStageService;

  public ProjectService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope) {
    this(jdbcTemplate, auditService, tenantScope, customerScope, null);
  }

  /**
   * 完整构造器：{@code projectStageService} 为七阶段编排层的入口，建项目后自动实例化。
   *
   * <p>保留旧四参构造器：不依赖阶段编排的调用方（旧单测等）仍可装配；生产由 Spring
   * 按本构造器装配（多构造器时须显式 {@code @Autowired}，与 ReportService 同口径），
   * 阶段实例化随之生效。
   *
   * @param projectStageService 可空；null 时建项目不实例化阶段（向后兼容的装配口径）
   */
  @org.springframework.beans.factory.annotation.Autowired
  public ProjectService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope, ProjectStageService projectStageService) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
    this.projectStageService = projectStageService;
  }

  public List<ProjectDto> listProjects(Long customerId) {
    Long tenantId = tenantScope.requireTenantId();
    customerId = customerScope.requireOwnedCustomer(customerId);
    var sql = new StringBuilder("""
        SELECT p.id, p.name, p.code, p.supplier_name, p.owner, p.status, p.description,
               p.created_at, p.updated_at, p.customer_id, c.name AS customer_name
        FROM project p
        LEFT JOIN customer c ON c.id = p.customer_id
        WHERE p.tenant_id = ?
        """);
    var params = new ArrayList<Object>();
    params.add(tenantId);
    if (customerId != null) {
      sql.append(" AND p.customer_id = ?");
      params.add(customerId);
    }
    sql.append(" ORDER BY p.id DESC");
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  /**
   * 按名称 / 编号模糊搜索项目（供 Copilot 等需要"从名称解析 id"的场景）。
   *
   * <p>始终带租户过滤；customerId 为空时在全部可见客户内搜索（调用方如需
   * 限定客户由其自行保证）。关键词匹配 name 与 code 两列，大小写不敏感。
   *
   * @param keyword 名称或编号片段（非空；空串返回空列表）
   * @param customerId 可选客户过滤；null 表示不限
   * @return 命中的项目（按 id 倒序，最新在前），调用方自行限制条数
   */
  public List<ProjectDto> searchProjects(String keyword, Long customerId) {
    String kw = keyword == null ? "" : keyword.trim();
    if (kw.isEmpty()) {
      return List.of();
    }
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      if (customerId != null && !sessionCustomerId.equals(customerId)) {
        throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
      }
      customerId = sessionCustomerId;
    }
    var sql = new StringBuilder("""
        SELECT p.id, p.name, p.code, p.supplier_name, p.owner, p.status, p.description,
               p.created_at, p.updated_at, p.customer_id, c.name AS customer_name
        FROM project p
        LEFT JOIN customer c ON c.id = p.customer_id
        WHERE p.tenant_id = ?
          AND (LOWER(p.name) LIKE ? OR LOWER(p.code) LIKE ?)
        """);
    var params = new ArrayList<Object>();
    params.add(tenantId);
    String like = "%" + kw.toLowerCase(Locale.ROOT) + "%";
    params.add(like);
    params.add(like);
    if (customerId != null) {
      sql.append(" AND p.customer_id = ?");
      params.add(customerId);
    }
    sql.append(" ORDER BY p.id DESC");
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  public ProjectDto getProject(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String sql = """
        SELECT p.id, p.name, p.code, p.supplier_name, p.owner, p.status, p.description,
               p.created_at, p.updated_at, p.customer_id, c.name AS customer_name
        FROM project p
        LEFT JOIN customer c ON c.id = p.customer_id
        WHERE p.id = ? AND p.tenant_id = ?
        """ + (sessionCustomerId == null ? "" : " AND p.customer_id = ?");
    List<Object> params = new ArrayList<>(List.of(id, tenantId));
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject(sql, mapper(), params.toArray());
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + id);
    }
  }

  public ProjectDto createProject(ProjectController.CreateProjectRequest request) {
    String code = normalizeCode(request.code(), request.name());
    // 归属：新项目必须落在当前用户的租户下（不再硬编码 default 租户）；
    // 客户归属可选：创建时指定则校验客户归属当前租户（多客户隔离，2026-11）
    Long tenantId = tenantScope.requireTenantId();
    Long workspaceId = workspaceIdForTenant(tenantId);
    Long customerId = customerScope.requireOwnedCustomer(request.customerId());
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO project (tenant_id, workspace_id, name, code, supplier_name, owner, description, customer_id, status)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'DRAFT')
          """,
          new String[] {"id"});
      ps.setObject(1, tenantId);
      ps.setObject(2, workspaceId);
      ps.setString(3, request.name());
      ps.setString(4, code);
      ps.setString(5, blankToEmpty(request.supplierName()));
      ps.setString(6, blankToEmpty(request.owner()));
      ps.setString(7, blankToEmpty(request.description()));
      ps.setObject(8, customerId);
      return ps;
    }, keyHolder);
    long projectId = keyHolder.getKey().longValue();
    auditService.record("system", "CREATE_PROJECT", "project", String.valueOf(projectId),
        Map.of("name", request.name(), "code", code));
    instantiateStagesQuietly(projectId);
    return getProject(projectId);
  }

  /**
   * 建项目后自动实例化七阶段（P0 编排骨架，2026-12-18）。
   *
   * <p>为什么吞掉异常而不让建项目失败：阶段编排是「过程增强」，不是项目存在的准入条件；
   * 阶段表不可用（迁移未跑、DB 抖动）不应把用户挡在项目创建之外。失败只记 warn——
   * 存量项目在阶段列表端点会经 {@link ProjectStageService#ensureStages} 惰性补齐，
   * 所以这里失败的后果只是新项目暂时看不到阶段时间线，不是数据缺口。
   */
  private void instantiateStagesQuietly(long projectId) {
    if (projectStageService == null) {
      return;
    }
    try {
      projectStageService.ensureStages(projectId);
    } catch (RuntimeException ex) {
      log.warn("建项目后实例化七阶段失败（项目仍创建成功，阶段可经列表端点惰性补齐）: projectId={}",
          projectId, ex);
    }
  }

  /**
   * 取当前租户下可用的工作区 ID；若该租户还没有工作区，则为其创建一个默认工作区。
   *
   * @param tenantId 租户 ID
   * @return 工作区 ID
   */
  private Long workspaceIdForTenant(Long tenantId) {
    List<Long> ids = jdbcTemplate.queryForList(
        "SELECT id FROM workspace WHERE tenant_id = ? ORDER BY id ASC LIMIT 1", Long.class, tenantId);
    if (!ids.isEmpty()) {
      return ids.get(0);
    }
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          "INSERT INTO workspace (tenant_id, name, code) VALUES (?, ?, ?)", new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setString(2, "默认工作区");
      // code 全局唯一，因此按租户拼接，避免多租户下重复
      ps.setString(3, "default-" + tenantId);
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  /**
   * 项目状态六态流转（P1，2026-12-18）。
   *
   * <p>六态：{@code DRAFT(草稿)} / {@code ACTIVE(进行中)} / {@code PENDING_FIX(待整改)} /
   * {@code PENDING_VERIFY(待验证)} / {@code CLOSED_LOOP(已闭环)} / {@code ARCHIVED(已归档)}。
   *
   * <p><b>流转矩阵</b>（javadoc 即契约，非法跃迁一律 409 并列出允许目标）：
   * <pre>
   *   DRAFT          → ACTIVE（激活；DRAFT 是新项目创建态，不直接进整改/验证）
   *   ACTIVE         → PENDING_FIX（发现高危未处置风险，进入整改）
   *   ACTIVE         → PENDING_VERIFY（整改完成后提交验证）
   *   PENDING_FIX    → ACTIVE（整改打回/风险处置完毕，回到进行中）
   *   PENDING_FIX    → PENDING_VERIFY（整改后待验证）
   *   PENDING_VERIFY → CLOSED_LOOP（验证通过，闭环）
   *   CLOSED_LOOP    → ARCHIVED（归档）
   *   ARCHIVED       → ACTIVE（归档恢复/重新立项）
   * </pre>
   * 其余组合均非法。存量项目（V38 之前建的）行值保持 ACTIVE，本方法只对显式调用负责；
   * 新项目由 {@link #createProject} 写 status='DRAFT'，前端创建后调本方法激活。
   *
   * <p>权限与审计：控制器挂 {@code project:edit}；每次合法推进写审计
   * {@code PROJECT_STATUS_CHANGED}（from/to/reason）。非法状态名 400（前置校验，不查库）。
   *
   * @param request 目标状态 + 可选原因（审计留痕）
   * @return {@code {projectId, from, to, reason}}
   * @throws NotFoundException 项目不存在或不属于当前租户（跨租户按不存在 404）
   * @throws StateConflictException 非法跃迁（409，文案列出允许目标）
   * @throws IllegalArgumentException 非法状态名（400）
   */
  public Map<String, Object> changeProjectStatus(long projectId,
      ProjectController.ProjectStatusChangeRequest request) {
    String target = normalizeProjectStatus(request.status());
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();

    // 归属校验 + 当前状态读取：一条查询，跨租户/跨客户按不存在 404
    List<String> currentRows = jdbcTemplate.query(
        "SELECT status FROM project WHERE id = ? AND tenant_id = ?"
            + (sessionCustomerId == null ? "" : " AND customer_id = ?"),
        (rs, rowNum) -> rs.getString("status"),
        sessionCustomerId == null
            ? new Object[] {projectId, tenantId}
            : new Object[] {projectId, tenantId, sessionCustomerId});
    if (currentRows.isEmpty()) {
      throw new NotFoundException("项目不存在或不属于当前租户: " + projectId);
    }
    String from = currentRows.get(0) == null
        ? "ACTIVE" : currentRows.get(0).trim().toUpperCase(Locale.ROOT);
    if (!PROJECT_STATUSES.contains(from)) {
      // 历史脏值按非法状态冲突处理，不静默放行
      throw new StateConflictException("项目当前状态不合法: " + from);
    }

    List<String> allowed = List.copyOf(
        PROJECT_TRANSITIONS.getOrDefault(from, Map.of()).keySet());
    if (!allowed.contains(target)) {
      throw new StateConflictException(
          "项目状态不允许从 " + from + " 变更为 " + target + "（允许: " + String.join("/", allowed) + "）");
    }

    jdbcTemplate.update(
        "UPDATE project SET status = ? WHERE id = ? AND tenant_id = ?",
        target, projectId, tenantId);

    String reason = request.reason() == null ? "" : request.reason().trim();
    Map<String, Object> detail = new java.util.LinkedHashMap<>();
    detail.put("projectId", projectId);
    detail.put("from", from);
    detail.put("to", target);
    detail.put("reason", reason);
    auditService.record(tenantScope.currentUsername(), ACTION_PROJECT_STATUS_CHANGED,
        "project", String.valueOf(projectId), detail);

    Map<String, Object> result = new java.util.LinkedHashMap<>();
    result.put("projectId", projectId);
    result.put("from", from);
    result.put("to", target);
    result.put("reason", reason);
    return result;
  }

  /** 六态合法值（大小写不敏感，统一上浮）。 */
  public static final Set<String> PROJECT_STATUSES = Set.of(
      "DRAFT", "ACTIVE", "PENDING_FIX", "PENDING_VERIFY", "CLOSED_LOOP", "ARCHIVED");

  /** 流转矩阵：from → (to → 允许)。与方法 javadoc 的矩阵一一对应，改这里必须同步改注释。 */
  private static final Map<String, Map<String, String>> PROJECT_TRANSITIONS = Map.of(
      "DRAFT", Map.of("ACTIVE", "激活项目"),
      "ACTIVE", Map.of("PENDING_FIX", "进入整改", "PENDING_VERIFY", "整改完成待验证"),
      "PENDING_FIX", Map.of("ACTIVE", "回到进行中", "PENDING_VERIFY", "整改后待验证"),
      "PENDING_VERIFY", Map.of("CLOSED_LOOP", "验证通过闭环"),
      "CLOSED_LOOP", Map.of("ARCHIVED", "归档"),
      "ARCHIVED", Map.of("ACTIVE", "归档恢复"));

  /** 审计动作：项目状态六态流转（P1）。 */
  public static final String ACTION_PROJECT_STATUS_CHANGED = "PROJECT_STATUS_CHANGED";

  private static String normalizeProjectStatus(String raw) {
    String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
    if (!PROJECT_STATUSES.contains(value)) {
      throw new IllegalArgumentException(
          "项目状态不合法: " + raw
              + "（允许值: DRAFT/ACTIVE/PENDING_FIX/PENDING_VERIFY/CLOSED_LOOP/ARCHIVED）");
    }
    return value;
  }

  private String normalizeCode(String code, String name) {
    String raw = (code == null || code.isBlank()) ? name : code;
    String normalized = raw.toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9_-]+", "-")
        .replaceAll("^-+|-+$", "");
    if (normalized.isBlank()) {
      normalized = "project-" + System.currentTimeMillis();
    }
    return normalized;
  }

  private String blankToEmpty(String value) {
    return value == null ? "" : value;
  }

  private RowMapper<ProjectDto> mapper() {
    return (rs, rowNum) -> new ProjectDto(
        rs.getLong("id"),
        rs.getString("name"),
        rs.getString("code"),
        rs.getString("supplier_name"),
        rs.getString("owner"),
        rs.getString("status"),
        rs.getString("description"),
        instant(rs, "created_at"),
        instant(rs, "updated_at"),
        rs.getObject("customer_id") == null ? null : rs.getLong("customer_id"),
        rs.getString("customer_name"));
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}