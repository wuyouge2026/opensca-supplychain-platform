package com.opensca.api.asset;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AssetService {
  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;

  public AssetService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
  }

  public List<AssetDto> listAssets() {
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query("""
        SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name) AS vulns,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name AND f.severity IN ('critical','CRITICAL')) AS critical,
               a.created_at, a.updated_at
        FROM asset a
        WHERE a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
        ORDER BY a.name ASC
        """, assetMapper(), tenantId);
  }

  public AssetDto getAsset(long id) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject("""
          SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
                 (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name) AS vulns,
                 (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name AND f.severity IN ('critical','CRITICAL')) AS critical,
                 a.created_at, a.updated_at
          FROM asset a
          WHERE a.id = ? AND a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
          """, assetMapper(), id, tenantId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("资产不存在: " + id);
    }
  }

  /**
   * 校验目标项目属于当前租户（防止把资产挂到其他租户的项目下）。
   *
   * @throws ForbiddenException 项目不属于当前租户
   */
  private void assertProjectInTenant(Long projectId) {
    if (projectId == null) {
      return;
    }
    Long tenantId = tenantScope.requireTenantId();
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?", Integer.class, projectId, tenantId);
    if (count == null || count == 0) {
      throw new ForbiddenException("项目不属于当前租户，拒绝操作: " + projectId);
    }
  }

  @Transactional
  public AssetDto createAsset(AssetController.UpsertAssetRequest request) {
    assertProjectInTenant(request.projectId());
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO asset (project_id, name, version, ecosystem, purl, license)
          VALUES (?, ?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      if (request.projectId() != null) {
        ps.setLong(1, request.projectId());
      } else {
        ps.setNull(1, java.sql.Types.BIGINT);
      }
      ps.setString(2, request.name());
      ps.setString(3, blankToEmpty(request.version()));
      ps.setString(4, blankToEmpty(request.ecosystem()));
      ps.setString(5, blankToEmpty(request.purl()));
      ps.setString(6, blankToEmpty(request.license()));
      return ps;
    }, keyHolder);
    long id = keyHolder.getKey().longValue();
    auditService.record("system", "CREATE_ASSET", "asset", String.valueOf(id),
        auditDetail(request.name(), request.projectId()));
    return getAsset(id);
  }

  @Transactional
  public AssetDto updateAsset(long id, AssetController.UpsertAssetRequest request) {
    getAsset(id);
    assertProjectInTenant(request.projectId());
    jdbcTemplate.update("""
        UPDATE asset
        SET project_id = ?, name = ?, version = ?, ecosystem = ?, purl = ?, license = ?
        WHERE id = ?
        """,
        request.projectId(),
        request.name(),
        blankToEmpty(request.version()),
        blankToEmpty(request.ecosystem()),
        blankToEmpty(request.purl()),
        blankToEmpty(request.license()),
        id);
    auditService.record("system", "UPDATE_ASSET", "asset", String.valueOf(id),
        auditDetail(request.name(), request.projectId()));
    return getAsset(id);
  }

  @Transactional
  public void deleteAsset(long id) {
    AssetDto asset = getAsset(id);
    jdbcTemplate.update("DELETE FROM asset WHERE id = ?", id);
    auditService.record("system", "DELETE_ASSET", "asset", String.valueOf(id),
        auditDetail(asset.name(), asset.projectId()));
  }

  private RowMapper<AssetDto> assetMapper() {
    return (rs, rowNum) -> {
      int vulns = rs.getInt("vulns");
      int critical = rs.getInt("critical");
      int score = computeScore(vulns, critical);
      return new AssetDto(
          rs.getLong("id"),
          nullableLong(rs, "project_id"),
          rs.getString("name"),
          rs.getString("version"),
          rs.getString("ecosystem"),
          rs.getString("purl"),
          rs.getString("license"),
          vulns,
          critical,
          score,
          instant(rs, "created_at"),
          instant(rs, "updated_at"));
    };
  }

  private int computeScore(int vulns, int critical) {
    if (vulns == 0) return 0;
    return Math.min(100, (int) Math.round((critical * 35.0 + vulns * 10.0) / Math.max(1, vulns)));
  }

  private String blankToEmpty(String value) {
    return value == null ? "" : value;
  }

  private Map<String, Object> auditDetail(String name, Long projectId) {
    Map<String, Object> detail = new HashMap<>();
    detail.put("name", name);
    detail.put("projectId", projectId);
    return detail;
  }

  private Long nullableLong(ResultSet rs, String column) throws java.sql.SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}