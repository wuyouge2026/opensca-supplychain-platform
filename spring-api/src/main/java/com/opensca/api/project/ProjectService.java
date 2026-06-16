package com.opensca.api.project;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.audit.AuditService;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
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
  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public ProjectService(JdbcTemplate jdbcTemplate, AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  public List<ProjectDto> listProjects() {
    return jdbcTemplate.query(
        """
        SELECT id, name, code, supplier_name, owner, status, description, created_at, updated_at
        FROM project
        ORDER BY id DESC
        """,
        mapper());
  }

  public ProjectDto getProject(long id) {
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, name, code, supplier_name, owner, status, description, created_at, updated_at
          FROM project
          WHERE id = ?
          """,
          mapper(),
          id);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + id);
    }
  }

  public ProjectDto createProject(ProjectController.CreateProjectRequest request) {
    String code = normalizeCode(request.code(), request.name());
    Long tenantId = jdbcTemplate.queryForObject("SELECT id FROM tenant WHERE code = 'default'", Long.class);
    Long workspaceId = jdbcTemplate.queryForObject("SELECT id FROM workspace WHERE code = 'default'", Long.class);
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO project (tenant_id, workspace_id, name, code, supplier_name, owner, description)
          VALUES (?, ?, ?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setObject(1, tenantId);
      ps.setObject(2, workspaceId);
      ps.setString(3, request.name());
      ps.setString(4, code);
      ps.setString(5, blankToEmpty(request.supplierName()));
      ps.setString(6, blankToEmpty(request.owner()));
      ps.setString(7, blankToEmpty(request.description()));
      return ps;
    }, keyHolder);
    long projectId = keyHolder.getKey().longValue();
    auditService.record("system", "CREATE_PROJECT", "project", String.valueOf(projectId),
        Map.of("name", request.name(), "code", code));
    return getProject(projectId);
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
        instant(rs, "updated_at"));
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}
