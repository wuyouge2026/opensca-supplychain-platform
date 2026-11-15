package com.opensca.api.asset;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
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
  private final CustomerScope customerScope;

  public AssetService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
  }

  public List<AssetDto> listAssets(Long customerId) {
    customerScope.requireOwnedCustomer(customerId);
    var filter = customerScope.projectFilter(customerId, "a.project_id");
    // 资产行本身已按 project 归属过滤；但两个**相关子查询**按 component_name 关联，
    // 必须各自再带一次租户谓词，否则会把其它租户同名组件的漏洞计入计数
    // （A-08 残留项：只泄露数量、不泄露明细，但仍是跨租户信息）。
    Long tenantId = tenantScope.requireTenantId();
    var sql = """
        SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
               (SELECT COUNT(*) FROM finding f
                 WHERE f.component_name = a.name
                   AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS vulns,
               (SELECT COUNT(*) FROM finding f
                 WHERE f.component_name = a.name
                   AND f.severity IN ('critical','CRITICAL')
                   AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS critical,
               a.created_at, a.updated_at
        FROM asset a
        WHERE %s
        ORDER BY a.name ASC
        """.formatted(filter.sql());
    // 参数顺序必须与 SQL 里 ? 的出现顺序一致：SELECT 列表里的两个子查询在前，
    // WHERE（projectFilter 片段）在后 —— 顺序错了 MySQL 不会报错，只会安静地比错。
    var params = new ArrayList<>();
    params.add(tenantId);
    params.add(tenantId);
    params.addAll(filter.params());
    return jdbcTemplate.query(sql, assetMapper(), params.toArray());
  }

  public AssetDto getAsset(long id) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      return jdbcTemplate.queryForObject("""
          SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
                 (SELECT COUNT(*) FROM finding f
                   WHERE f.component_name = a.name
                     AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS vulns,
                 (SELECT COUNT(*) FROM finding f
                   WHERE f.component_name = a.name
                     AND f.severity IN ('critical','CRITICAL')
                     AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS critical,
                 a.created_at, a.updated_at
          FROM asset a
          WHERE a.id = ? AND a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
          """, assetMapper(), tenantId, tenantId, id, tenantId);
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

  /**
   * 把扫描出的组件同步到资产清单（扫描回调调用）。
   *
   * <p>为什么需要：组件枚举完成后如果只进报告/SBOM，资产中心永远是空的。
   * 这里按 {@code (项目, 名称, 版本)} 落库：已存在则只补齐空白字段，
   * 重复扫描不会产生重复行，也不会覆盖人工维护过的非空字段。
   *
   * @param projectId 所属项目；为空则跳过（资产必须挂在项目下才能做租户隔离）
   * @param components 组件列表（扫描明细 JSON 的 components 数组）
   * @return 实际处理的组件条数
   */
  @Transactional
  public int syncComponentsFromScan(Long projectId, List<Map<String, Object>> components) {
    if (projectId == null || components == null || components.isEmpty()) {
      return 0;
    }
    int synced = 0;
    for (Map<String, Object> component : components) {
      String name = stringOr(component.get("name"));
      if (name.isBlank()) {
        continue;
      }
      String version = stringOr(component.get("version"));
      // language 是扫描侧的叫法，ecosystem 是资产侧的叫法，两者取先有值的
      String ecosystem = firstNonBlank(stringOr(component.get("language")), stringOr(component.get("ecosystem")));
      String purl = stringOr(component.get("purl"));
      String license = firstNonBlank(
          stringOr(component.get("license_spdx_id")), stringOr(component.get("license_name")));

      List<Long> existing = jdbcTemplate.queryForList(
          "SELECT id FROM asset WHERE project_id = ? AND name = ? AND version = ?",
          Long.class, projectId, name, version);
      if (existing.isEmpty()) {
        jdbcTemplate.update("""
            INSERT INTO asset (project_id, name, version, ecosystem, purl, license)
            VALUES (?, ?, ?, ?, ?, ?)
            """, projectId, name, version, ecosystem, purl, license);
      } else {
        jdbcTemplate.update("""
            UPDATE asset SET
              ecosystem = IF(ecosystem = '', ?, ecosystem),
              purl = IF(purl = '', ?, purl),
              license = IF(license = '', ?, license)
            WHERE id = ?
            """, ecosystem, purl, license, existing.get(0));
      }
      synced++;
    }
    return synced;
  }

  private String stringOr(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  private String firstNonBlank(String first, String second) {
    return first == null || first.isBlank() ? (second == null ? "" : second) : first;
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