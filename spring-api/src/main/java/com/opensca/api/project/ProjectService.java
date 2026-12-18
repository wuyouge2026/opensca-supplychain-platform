package com.opensca.api.project;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
    customerScope.requireOwnedCustomer(customerId);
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
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT p.id, p.name, p.code, p.supplier_name, p.owner, p.status, p.description,
                 p.created_at, p.updated_at, p.customer_id, c.name AS customer_name
          FROM project p
          LEFT JOIN customer c ON c.id = p.customer_id
          WHERE p.id = ? AND p.tenant_id = ?
          """,
          mapper(),
          id,
          tenantId);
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
          INSERT INTO project (tenant_id, workspace_id, name, code, supplier_name, owner, description, customer_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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