package com.opensca.api.customer;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 客户（被评估单位）管理：客户是业务维度的一级实体——
 * 一个客户下有多个软件（project）做技术评估；管理评估按客户只做一次；整体报告按客户出。
 *
 * <p>与供应商（supplier，软件提供方）是两个方向的关系，不合并（设计 D1）。
 */
@Service
public class CustomerService {

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final JsonSupport json;

  public CustomerService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
                         AuditService auditService, JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.json = json;
  }

  /** 创建客户。code 未提供时自动生成（CUST-yyyyMMdd-序号）。 */
  @Transactional
  /** 客户建档字段（2026-11-04 扩展：网络安全检查所需被评估单位信息）。 */
  public record CreatePayload(
      String name, String code, String contact, String industry, String description,
      String creditCode, String orgType, String contactPhone, String contactEmail,
      String address, String securityLevel) {}

  public Map<String, Object> create(String name, String code, String contact,
                                    String industry, String description) {
    // 兼容旧签名：委托全字段建档（新增网络安全检查字段为空，建档后可在客户中心补录）
    return create(new CreatePayload(name, code, contact, industry, description,
        null, null, null, null, null, null));
  }

  public Map<String, Object> create(CreatePayload payload) {
    String name = payload.name();
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("客户名称不能为空");
    }
    String code = payload.code();
    String contact = payload.contact();
    String industry = payload.industry();
    String description = payload.description();
    Long tenantId = tenantScope.requireTenantId();
    String resolvedCode = code == null || code.isBlank()
        ? "CUST-" + System.currentTimeMillis()
        : code;
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO customer (tenant_id, name, code, contact, industry, description,
                                credit_code, org_type, contact_phone, contact_email, address, security_level)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          """, new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setString(2, name.trim());
      ps.setString(3, resolvedCode.trim());
      ps.setString(4, contact == null ? "" : contact.trim());
      ps.setString(5, industry == null ? "" : industry.trim());
      ps.setString(6, description == null ? "" : description);
      ps.setString(7, payload.creditCode() == null ? "" : payload.creditCode().trim());
      ps.setString(8, payload.orgType() == null ? "" : payload.orgType().trim());
      ps.setString(9, payload.contactPhone() == null ? "" : payload.contactPhone().trim());
      ps.setString(10, payload.contactEmail() == null ? "" : payload.contactEmail().trim());
      ps.setString(11, payload.address() == null ? "" : payload.address().trim());
      ps.setString(12, payload.securityLevel() == null ? "" : payload.securityLevel().trim());
      return ps;
    }, keyHolder);
    long id = keyHolder.getKey().longValue();

    auditService.record(null, AuditService.ACTION_CUSTOMER_CREATE,
        "customer", String.valueOf(id), Map.of("name", name.trim(), "code", resolvedCode.trim()));
    return get(id);
  }

  public List<Map<String, Object>> list() {
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query(
        """
        SELECT c.id, c.name, c.code, c.contact, c.industry, c.status, c.description,
               c.credit_code, c.org_type, c.contact_phone, c.contact_email, c.address, c.security_level,
               c.created_at,
               (SELECT COUNT(*) FROM project p WHERE p.customer_id = c.id) AS software_count,
               (SELECT COUNT(*) FROM checklist_assessment ca WHERE ca.customer_id = c.id
                  AND ca.scope = 'CUSTOMER') AS assessment_count
        FROM customer c
        WHERE c.tenant_id = ?
        ORDER BY c.id DESC
        """,
        rowMapper(), tenantId);
  }

  /** 客户详情：基础信息 + 软件列表（含最新扫描状态）+ 客户级管理评估列表。 */
  public Map<String, Object> get(long id) {
    Long tenantId = tenantScope.requireTenantId();
    List<Map<String, Object>> rows = jdbcTemplate.query(
        """
        SELECT c.id, c.tenant_id, c.name, c.code, c.contact, c.industry, c.status,
               c.description, c.credit_code, c.org_type, c.contact_phone, c.contact_email,
               c.address, c.security_level, c.created_at, c.updated_at
        FROM customer c
        WHERE c.id = ? AND c.tenant_id = ?
        """,
        rowMapper(), id, tenantId);
    if (rows.isEmpty()) {
      throw new NotFoundException("客户不存在: " + id);
    }
    Map<String, Object> customer = rows.get(0);

    customer.put("softwares", jdbcTemplate.query(
        """
        SELECT p.id, p.name, p.code, p.supplier_name, p.status,
               (SELECT st.status FROM scan_task st
                 WHERE st.project_id = p.id ORDER BY st.id DESC LIMIT 1) AS last_scan_status,
               (SELECT st.progress FROM scan_task st
                 WHERE st.project_id = p.id ORDER BY st.id DESC LIMIT 1) AS last_scan_progress
        FROM project p
        WHERE p.customer_id = ? AND p.tenant_id = ?
        ORDER BY p.id DESC
        """,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", rs.getLong("id"));
          row.put("name", rs.getString("name"));
          row.put("code", rs.getString("code"));
          row.put("supplierName", rs.getString("supplier_name"));
          row.put("status", rs.getString("status"));
          row.put("lastScanStatus", rs.getString("last_scan_status"));
          row.put("lastScanProgress", rs.getInt("last_scan_progress"));
          return row;
        },
        id, tenantId));

    customer.put("assessments", jdbcTemplate.query(
        """
        SELECT ca.id, ca.name, ca.assessor_org, ca.status, ca.scope,
               (SELECT COUNT(*) FROM project p WHERE p.customer_id = ca.customer_id)
                 AS software_count
        FROM checklist_assessment ca
        WHERE ca.customer_id = ? AND ca.tenant_id = ? AND ca.scope = 'CUSTOMER'
        ORDER BY ca.id DESC
        """,
        (rs, rowNum) -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("assessmentId", rs.getLong("id"));
          row.put("name", rs.getString("name"));
          row.put("assessorOrg", rs.getString("assessor_org"));
          row.put("status", rs.getString("status"));
          row.put("scope", rs.getString("scope"));
          row.put("softwareCount", rs.getInt("software_count"));
          return row;
        },
        id, tenantId));
    return customer;
  }

  @Transactional
  public Map<String, Object> update(long id, Map<String, Object> patch) {
    Long tenantId = tenantScope.requireTenantId();
    requireCustomer(tenantId, id);
    List<String> sets = new java.util.ArrayList<>();
    List<Object> args = new java.util.ArrayList<>();
    for (String field : List.of("name", "contact", "industry", "description", "status",
        "credit_code", "org_type", "contact_phone", "contact_email", "address", "security_level")) {
      Object value = patch.get(field);
      if (value != null) {
        sets.add(field + " = ?");
        args.add(String.valueOf(value));
      }
    }
    if (!sets.isEmpty()) {
      args.add(id);
      jdbcTemplate.update("UPDATE customer SET " + String.join(", ", sets) + " WHERE id = ?",
          args.toArray());
      auditService.record(null, AuditService.ACTION_CUSTOMER_UPDATE,
          "customer", String.valueOf(id), Map.of("fields", sets));
    }
    return get(id);
  }

  /** 删除客户：有软件或管理评估引用时拒绝（先迁移/删除归属）。 */
  @Transactional
  public void delete(long id) {
    Long tenantId = tenantScope.requireTenantId();
    requireCustomer(tenantId, id);
    Integer softwareCount = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE customer_id = ?", Integer.class, id);
    Integer assessmentCount = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM checklist_assessment WHERE customer_id = ?", Integer.class, id);
    if (softwareCount != null && softwareCount > 0) {
      throw new IllegalArgumentException("客户下还有 " + softwareCount + " 个软件，请先迁移或删除");
    }
    if (assessmentCount != null && assessmentCount > 0) {
      throw new IllegalArgumentException("客户下还有 " + assessmentCount + " 份管理评估，请先处理");
    }
    jdbcTemplate.update("DELETE FROM customer WHERE id = ?", id);
    auditService.record(null, AuditService.ACTION_CUSTOMER_DELETE,
        "customer", String.valueOf(id), Map.of());
  }

  /**
   * 把已有软件挂到客户下（登记客户资产）。
   *
   * @return 更新后的客户详情
   */
  @Transactional
  public Map<String, Object> linkSoftware(long customerId, long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    requireCustomer(tenantId, customerId);
    Integer projectOwned = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
        Integer.class, projectId, tenantId);
    if (projectOwned == null || projectOwned == 0) {
      throw new NotFoundException("软件不存在: " + projectId);
    }
    jdbcTemplate.update("UPDATE project SET customer_id = ? WHERE id = ?", customerId, projectId);
    auditService.record(null, AuditService.ACTION_CUSTOMER_UPDATE,
        "customer", String.valueOf(customerId), Map.of("linkedProjectId", projectId));
    return get(customerId);
  }

  /** 校验客户存在且属于当前租户；不存在与越权同一错误（越权不泄露存在性）。 */
  void requireCustomer(Long tenantId, long id) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?", Integer.class, id, tenantId);
    if (count == null || count == 0) {
      throw new NotFoundException("客户不存在: " + id);
    }
  }

  private org.springframework.jdbc.core.RowMapper<Map<String, Object>> rowMapper() {
    return (rs, rowNum) -> {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("id", rs.getLong("id"));
      row.put("name", rs.getString("name"));
      row.put("code", rs.getString("code"));
      row.put("contact", rs.getString("contact"));
      row.put("industry", rs.getString("industry"));
      row.put("status", rs.getString("status"));
      row.put("description", rs.getString("description"));
      // 网络安全检查字段（V22）：整体传给报告服务 → python cust.* 概况章
      row.put("creditCode", rs.getString("credit_code"));
      row.put("orgType", rs.getString("org_type"));
      row.put("contactPhone", rs.getString("contact_phone"));
      row.put("contactEmail", rs.getString("contact_email"));
      row.put("address", rs.getString("address"));
      row.put("securityLevel", rs.getString("security_level"));
      row.put("createdAt", rs.getTimestamp("created_at") == null
          ? null : rs.getTimestamp("created_at").toInstant().toString());
      if (hasColumn(rs, "software_count")) {
        row.put("softwareCount", rs.getInt("software_count"));
      }
      if (hasColumn(rs, "assessment_count")) {
        row.put("assessmentCount", rs.getInt("assessment_count"));
      }
      return row;
    };
  }

  private boolean hasColumn(java.sql.ResultSet rs, String column) {
    try {
      rs.findColumn(column);
      return true;
    } catch (java.sql.SQLException ex) {
      return false;
    }
  }
}
