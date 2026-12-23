package com.opensca.api.supplier;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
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
import org.springframework.transaction.annotation.Transactional;

@Service
public class SupplierService {
  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;
  private final CustomerScope customerScope;

  public SupplierService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
  }

  public List<SupplierDto> listSuppliers(Long customerId) {
    customerId = customerScope.requireOwnedCustomer(customerId);
    // 客户过滤：供应商与客户是两个方向（提供方/被评估方），仅按"该客户软件的供应商名称集合"限定；
    // project.supplier_name 为文本弱关联（设计文档 §6），强外键化列入后续迭代
    String customerClause = customerId == null ? ""
        : " AND s.name IN (SELECT p.supplier_name FROM project p "
            + "WHERE p.tenant_id = ? AND p.customer_id = ? AND p.supplier_name IS NOT NULL)";
    var sql = """
        SELECT s.id, s.name, s.code, s.contact, s.status,
               (SELECT COUNT(*) FROM asset a
                JOIN project p ON p.id = a.project_id
                WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id) AS packages,
               (SELECT COUNT(*) FROM finding f
                JOIN project p ON p.id = f.project_id
                WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id) AS risks,
               (SELECT COUNT(*) FROM finding f
                JOIN project p ON p.id = f.project_id
                WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id AND f.severity IN ('critical','CRITICAL')) AS critical,
               s.created_at, s.updated_at
        FROM supplier s
        WHERE s.tenant_id = ?%s
        ORDER BY s.name ASC
        """.formatted(customerClause);
    if (customerId == null) {
      return jdbcTemplate.query(sql, supplierMapper(), tenantScope.requireTenantId());
    }
    // 占位符按 SQL 出现顺序：外层 s.tenant_id → 子查询 p.tenant_id → p.customer_id
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query(sql, supplierMapper(), tenantId, tenantId, customerId);
  }

  public SupplierDto getSupplier(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String customerClause = sessionCustomerId == null ? ""
        : " AND (s.name IN (SELECT p.supplier_name FROM project p"
            + " WHERE p.tenant_id = ? AND p.customer_id = ? AND p.supplier_name IS NOT NULL)"
            + " OR NOT EXISTS (SELECT 1 FROM project p"
            + " WHERE p.tenant_id = s.tenant_id AND p.supplier_name = s.name))";
    String sql = """
          SELECT s.id, s.name, s.code, s.contact, s.status,
                 (SELECT COUNT(*) FROM asset a
                  JOIN project p ON p.id = a.project_id
                  WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id) AS packages,
                 (SELECT COUNT(*) FROM finding f
                  JOIN project p ON p.id = f.project_id
                  WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id) AS risks,
                 (SELECT COUNT(*) FROM finding f
                  JOIN project p ON p.id = f.project_id
                  WHERE p.supplier_name = s.name AND p.tenant_id = s.tenant_id AND f.severity IN ('critical','CRITICAL')) AS critical,
                 s.created_at, s.updated_at
          FROM supplier s
          WHERE s.id = ? AND s.tenant_id = ?
          """ + customerClause;
    List<Object> params = new java.util.ArrayList<>(List.of(id, tenantId));
    if (sessionCustomerId != null) {
      params.add(tenantId);
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject(sql, supplierMapper(), params.toArray());
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("供应商不存在: " + id);
    }
  }

  public boolean exists(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM supplier WHERE id = ? AND tenant_id = ?", Integer.class, id, tenantId);
    return count != null && count > 0;
  }

  @Transactional
  public SupplierDto createSupplier(SupplierController.UpsertSupplierRequest request) {
    String code = normalizeCode(request.code(), request.name());
    Long tenantId = tenantScope.requireTenantId();
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO supplier (name, code, contact, status, tenant_id)
          VALUES (?, ?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setString(1, request.name());
      ps.setString(2, code);
      ps.setString(3, blankToEmpty(request.contact()));
      ps.setString(4, normalizeStatus(request.status()));
      ps.setLong(5, tenantId);
      return ps;
    }, keyHolder);
    long id = keyHolder.getKey().longValue();
    auditService.record("system", "CREATE_SUPPLIER", "supplier", String.valueOf(id),
        Map.of("name", request.name(), "code", code));
    return getSupplier(id);
  }

  @Transactional
  public SupplierDto updateSupplier(long id, SupplierController.UpsertSupplierRequest request) {
    getSupplier(id);
    String code = normalizeCode(request.code(), request.name());
    jdbcTemplate.update("""
        UPDATE supplier
        SET name = ?, code = ?, contact = ?, status = ?
        WHERE id = ? AND tenant_id = ?
        """,
        request.name(),
        code,
        blankToEmpty(request.contact()),
        normalizeStatus(request.status()),
        id,
        tenantScope.requireTenantId());
    auditService.record("system", "UPDATE_SUPPLIER", "supplier", String.valueOf(id),
        Map.of("name", request.name(), "code", code));
    return getSupplier(id);
  }

  @Transactional
  public void deleteSupplier(long id) {
    SupplierDto supplier = getSupplier(id);
    jdbcTemplate.update("DELETE FROM supplier WHERE id = ? AND tenant_id = ?", id, tenantScope.requireTenantId());
    auditService.record("system", "DELETE_SUPPLIER", "supplier", String.valueOf(id),
        Map.of("name", supplier.name(), "code", supplier.code()));
  }

  private RowMapper<SupplierDto> supplierMapper() {
    return (rs, rowNum) -> {
      int packages = rs.getInt("packages");
      int risks = rs.getInt("risks");
      int critical = rs.getInt("critical");
      int score = computeScore(risks, critical);
      return new SupplierDto(
          rs.getLong("id"),
          rs.getString("name"),
          rs.getString("code"),
          rs.getString("contact"),
          rs.getString("status"),
          packages,
          risks,
          score,
          level(score),
          instant(rs, "created_at"),
          instant(rs, "updated_at"));
    };
  }

  private String normalizeCode(String code, String name) {
    String raw = (code == null || code.isBlank()) ? name : code;
    String normalized = raw.toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9_-]+", "-")
        .replaceAll("^-+|-+$", "");
    return normalized.isBlank() ? "supplier-" + System.currentTimeMillis() : normalized;
  }

  private String normalizeStatus(String status) {
    if (status == null || status.isBlank()) {
      return "ACTIVE";
    }
    return status.toUpperCase(Locale.ROOT);
  }

  private int computeScore(int risks, int critical) {
    if (risks <= 0) return 0;
    return Math.min(100, (int) Math.round((critical * 30.0 + risks * 8.0) / Math.max(1, risks)));
  }

  private String level(int score) {
    if (score >= 80) return "critical";
    if (score >= 60) return "high";
    if (score >= 30) return "medium";
    return "low";
  }

  private String blankToEmpty(String value) {
    return value == null ? "" : value;
  }

  private Instant instant(ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}