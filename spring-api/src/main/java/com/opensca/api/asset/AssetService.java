package com.opensca.api.asset;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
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

@Service
public class AssetService {
  /** 资产类型合法集合；与前端下拉及 V31 迁移注释保持一致。 */
  private static final Set<String> ASSET_TYPES =
      Set.of("COMPONENT", "SYSTEM", "APPLICATION", "SERVICE", "OTHER");

  /** 资产重要性合法集合。 */
  private static final Set<String> CRITICALITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW");

  private static final String DEFAULT_ASSET_TYPE = "COMPONENT";
  private static final String DEFAULT_CRITICALITY = "MEDIUM";
  private static final int OWNER_MAX_LENGTH = 120;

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
    customerId = customerScope.requireOwnedCustomer(customerId);
    var filter = customerScope.projectFilter(customerId, "a.project_id");
    // 资产行本身已按 project 归属过滤；相关子查询必须先按资产归属圈定 finding：
    //   - 主谓词 f.asset_id = a.id：组件级发现入库时已显式关联（V26）；
    //   - legacy 回退：只对尚未关联的发现按 (project_id, component_name) 归属，
    //     不能只按 component_name 跨项目聚合（会把同租户其它项目的同名漏洞也算进来）；
    //   - 租户谓词继续保留作纵深防御。
    // 文件级发现（semgrep/code-clone/secret 等）asset_id 合法为 NULL 且没有组件名，不应被归到资产。
    Long tenantId = tenantScope.requireTenantId();
    var sql = """
        SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
               a.asset_type, a.criticality, a.owner,
               (SELECT COUNT(*) FROM finding f
                 WHERE (f.asset_id = a.id
                        OR (f.asset_id IS NULL
                            AND f.project_id = a.project_id
                            AND f.component_name = a.name\n                            AND COALESCE(f.component_version, '') = COALESCE(a.version, '')))
                   AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS vulns,
               (SELECT COUNT(*) FROM finding f
                 WHERE (f.asset_id = a.id
                        OR (f.asset_id IS NULL
                            AND f.project_id = a.project_id
                            AND f.component_name = a.name\n                            AND COALESCE(f.component_version, '') = COALESCE(a.version, '')))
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
    Long sessionCustomerId = TenantContext.customerId();
    String ownership = sessionCustomerId == null
        ? "a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)"
        : "a.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)";
    var params = new ArrayList<Object>();
    params.add(tenantId);
    params.add(tenantId);
    params.add(id);
    params.add(tenantId);
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject("""
          SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
                 a.asset_type, a.criticality, a.owner,
                 (SELECT COUNT(*) FROM finding f
                   WHERE (f.asset_id = a.id
                          OR (f.asset_id IS NULL
                              AND f.project_id = a.project_id
                              AND f.component_name = a.name\n                            AND COALESCE(f.component_version, '') = COALESCE(a.version, '')))
                     AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS vulns,
                 (SELECT COUNT(*) FROM finding f
                   WHERE (f.asset_id = a.id
                          OR (f.asset_id IS NULL
                              AND f.project_id = a.project_id
                              AND f.component_name = a.name\n                            AND COALESCE(f.component_version, '') = COALESCE(a.version, '')))
                     AND f.severity IN ('critical','CRITICAL')
                     AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS critical,
                 a.created_at, a.updated_at
          FROM asset a
          WHERE a.id = ? AND %s
          """.formatted(ownership), assetMapper(), params.toArray());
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
    Long sessionCustomerId = TenantContext.customerId();
    if (projectId == null) {
      if (sessionCustomerId != null) {
        throw new ForbiddenException("当前客户视角下资产必须归属项目");
      }
      return;
    }
    Long tenantId = tenantScope.requireTenantId();
    Integer count;
    if (sessionCustomerId == null) {
      count = jdbcTemplate.queryForObject(
          "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?", Integer.class, projectId, tenantId);
    } else {
      count = jdbcTemplate.queryForObject(
          "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
          Integer.class, projectId, tenantId, sessionCustomerId);
    }
    if (count == null || count == 0) {
      throw new ForbiddenException("项目不属于当前租户/客户，拒绝操作: " + projectId);
    }
  }

  @Transactional
  public AssetDto createAsset(AssetController.UpsertAssetRequest request) {
    String assetType = normalizeAssetType(request.assetType());
    String criticality = normalizeCriticality(request.criticality());
    String owner = normalizeOwner(request.owner());
    assertProjectInTenant(request.projectId());
    // tenant_id 只从当前租户作用域派生（项目归属已在上一步校验），请求体不参与。
    Long tenantId = tenantScope.requireTenantId();
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO asset (project_id, tenant_id, name, version, ecosystem, purl, license,
                             asset_type, criticality, owner)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      if (request.projectId() != null) {
        ps.setLong(1, request.projectId());
      } else {
        ps.setNull(1, java.sql.Types.BIGINT);
      }
      ps.setLong(2, tenantId);
      ps.setString(3, request.name());
      ps.setString(4, blankToEmpty(request.version()));
      ps.setString(5, blankToEmpty(request.ecosystem()));
      ps.setString(6, blankToEmpty(request.purl()));
      ps.setString(7, blankToEmpty(request.license()));
      ps.setString(8, assetType);
      ps.setString(9, criticality);
      if (owner == null) {
        ps.setNull(10, java.sql.Types.VARCHAR);
      } else {
        ps.setString(10, owner);
      }
      return ps;
    }, keyHolder);
    long id = keyHolder.getKey().longValue();
    auditService.record("system", "CREATE_ASSET", "asset", String.valueOf(id),
        auditDetail(request.name(), request.projectId()));
    return getAsset(id);
  }

  @Transactional
  public AssetDto updateAsset(long id, AssetController.UpsertAssetRequest request) {
    String assetType = normalizeAssetType(request.assetType());
    String criticality = normalizeCriticality(request.criticality());
    String owner = normalizeOwner(request.owner());
    getAsset(id);
    assertProjectInTenant(request.projectId());
    Long tenantId = tenantScope.requireTenantId();
    jdbcTemplate.update("""
        UPDATE asset
        SET project_id = ?, tenant_id = ?, name = ?, version = ?, ecosystem = ?, purl = ?,
            license = ?, asset_type = ?, criticality = ?, owner = ?
        WHERE id = ?
        """,
        request.projectId(),
        tenantId,
        request.name(),
        blankToEmpty(request.version()),
        blankToEmpty(request.ecosystem()),
        blankToEmpty(request.purl()),
        blankToEmpty(request.license()),
        assetType,
        criticality,
        owner,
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
        // tenant_id 由 owning project 派生（NOT NULL 且不接受任何外部输入）
        jdbcTemplate.update("""
            INSERT INTO asset (project_id, tenant_id, name, version, ecosystem, purl, license)
            VALUES (?, (SELECT tenant_id FROM project WHERE id = ?), ?, ?, ?, ?, ?)
            """, projectId, projectId, name, version, ecosystem, purl, license);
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

  /**
   * 规范化资产类型：空值回落默认 COMPONENT，大小写/首尾空白容忍，非法值抛可读 400 文案。
   *
   * @throws IllegalArgumentException 非法枚举值（由 {@code ApiExceptionHandler} 映射为 400）
   */
  static String normalizeAssetType(String raw) {
    if (raw == null || raw.isBlank()) {
      return DEFAULT_ASSET_TYPE;
    }
    String value = raw.trim().toUpperCase(Locale.ROOT);
    if (!ASSET_TYPES.contains(value)) {
      throw new IllegalArgumentException(
          "资产类型不合法: " + raw + "（允许值: COMPONENT/SYSTEM/APPLICATION/SERVICE/OTHER）");
    }
    return value;
  }

  /**
   * 规范化重要性：空值回落默认 MEDIUM，大小写/首尾空白容忍，非法值抛可读 400 文案。
   *
   * @throws IllegalArgumentException 非法枚举值（由 {@code ApiExceptionHandler} 映射为 400）
   */
  static String normalizeCriticality(String raw) {
    if (raw == null || raw.isBlank()) {
      return DEFAULT_CRITICALITY;
    }
    String value = raw.trim().toUpperCase(Locale.ROOT);
    if (!CRITICALITIES.contains(value)) {
      throw new IllegalArgumentException(
          "资产重要性不合法: " + raw + "（允许值: CRITICAL/HIGH/MEDIUM/LOW）");
    }
    return value;
  }

  /**
   * 规范化负责人：空串视为未填写（NULL），超过列宽抛可读 400 文案。
   *
   * @throws IllegalArgumentException 负责人超过 120 字符
   */
  static String normalizeOwner(String raw) {
    if (raw == null) {
      return null;
    }
    String value = raw.trim();
    if (value.isEmpty()) {
      return null;
    }
    if (value.length() > OWNER_MAX_LENGTH) {
      throw new IllegalArgumentException(
          "资产负责人长度不能超过 " + OWNER_MAX_LENGTH + " 个字符");
    }
    return value;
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
          rs.getString("asset_type"),
          rs.getString("criticality"),
          rs.getString("owner"),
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