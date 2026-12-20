package com.opensca.api.customer;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import io.minio.RemoveObjectArgs;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

  private static final Logger log = LoggerFactory.getLogger(CustomerService.class);

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final JsonSupport json;
  /** 级联删除时清理检查表证据对象用（与 {@code ChecklistAssessmentService#deleteEvidence} 同款模式）。 */
  private final MinioClient minioClient;
  private final AppProperties properties;

  public CustomerService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
                         AuditService auditService, JsonSupport json,
                         MinioClient minioClient, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.json = json;
    this.minioClient = minioClient;
    this.properties = properties;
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

  /**
   * 删除客户（两模式删除契约）。
   *
   * <p><b>严格模式（默认）</b>：客户名下有软件（project）或管理评估（checklist_assessment）时
   * 拒绝并抛出可读 {@link IllegalArgumentException}（先迁移/删除挂接数据）——这是普通 UI 路径
   * 的安全缺省；零引用客户直接删除。
   *
   * <p><b>级联模式（{@code cascade=true}，前端二次确认后调用）</b>：按真实 FK 图的逆序
   * 单事务清除全部挂接数据，顺序与谓词见 {@link #delete(long, boolean)}；报告与审计日志保留。
   *
   * @param id 客户 ID（必须属于当前租户，跨租户/不存在同报 404）
   * @throws ForbiddenException 未登录或非管理员（AdminGuard 服务层判定，先于一切取数）
   */
  @Transactional
  public Map<String, Object> delete(long id) {
    return delete(id, false);
  }

  /**
   * 删除客户：严格模式（默认）见 {@link #delete(long)}；{@code cascade=true} 时按 FK 图逆序级联清除。
   *
   * <p>级联顺序（docs/superpowers/specs/2026-12-17-customer-cascade-delete.md，源自迁移文件
   * FK 图 + 5 轮真实库清理的实证顺序）：
   * {@code report → finding_retest/review → finding → checklist_assessment_scan/response/
   * evidence/manual_fact/summary → checklist_assessment → sbom_record/scan_result →
   * component_node/edge → asset → project_risk_score → remediation_plan → scan_task →
   * project → sys_user(解绑) → customer}。
   *
   * <p>顺序依据（每条都有迁移文件依据，不是拍脑袋）：
   * <ul>
   *   <li>{@code report.scan_task_id} 是 RESTRICT 外键（V1），报告必须先于 scan_task 删除——
   *       级联模式下报告是客户数据的交付物，随客户一起删（与单作业删除"报告刻意保留"不同：
   *       那里作业没了客户还在，这里客户都没了，保留悬挂报告只会指向已删除的扫描）；</li>
   *   <li>{@code finding_retest/finding_review.finding_id}（V1 RESTRICT）先于 finding；</li>
   *   <li>{@code finding.asset_id} 是 ON DELETE SET NULL（V26），asset 删除时 DB 自动置空，
   *       但我们本来就先删 finding；</li>
   *   <li>checklist 子表（scan/response/evidence/manual_fact/summary）多为 ON DELETE CASCADE
   *       （V12/V14），仍显式逐张删——与 {@code ChecklistAssessmentService#deleteAssessment}
   *       同款 belt-and-braces，不为省语句依赖隐式级联；</li>
   *   <li>{@code sbom_record/scan_result/asset/checklist_assessment_scan} 挂 project 或
   *       scan_task（V1/V12 RESTRICT），必须在两者之前删；</li>
   *   <li>{@code component_node/component_edge}（V9/V10）无 FK，挂 project_id/scan_task_id，
   *       属项目数据，随客户清除；</li>
   *   <li>{@code project_risk_score}（V29）/ {@code remediation_plan}（V32）无 FK（刻意保留
   *       历史的设计在那两张表里被推翻：客户都删了，这些快照/计划已无归属语境，随客户清除）；</li>
   *   <li>{@code sys_user.customer_id} 是 ON DELETE SET NULL（V28），用户行本来就不会挡删除；
   *       我们仍显式 UPDATE 置空以拿到解绑计数进审计（用户存活——门户账号不随客户消失）；</li>
   *   <li>audit_log 追加写、永不删除（V1 无外键），级联不触碰。</li>
   * </ul>
   *
   * <p>租户/客户谓词：子表没有 {@code tenant_id} 列的走父表子查询（同
   * {@code ChecklistAssessmentService#deleteAssessment} 的 belt-and-braces 风格）；
   * {@code finding} 无租户列，按"project 归属 + scan_task 归属"双路谓词覆盖未归属发现的场景
   * （V17 数据修复明确允许 {@code scan_task} 独立挂租户、{@code finding.project_id} 可空）。
   *
   * <p>MinIO 证据清理是<b>尽力而为</b>：DB 删除前收集 {@code checklist_evidence.object_key}
   * （行删了就查不到了），事务内逐个 {@code removeObject}，失败只 WARN 不回滚——与
   * {@code deleteAssessment} 同款模式；残留对象可按前缀离线清理。审计追加写不受影响。
   *
   * @param id 客户 ID（必须属于当前租户，跨租户/不存在同报 404）
   * @param cascade true=级联清除全部挂接数据（破坏性，前端需二次确认）；false=严格模式
   * @return 严格模式 {@code {deleted:true, cascade:false}}；级联模式附带计数
   *         {@code projects/findings/assessments/reports/usersUnbound/evidenceObjects}
   * @throws NotFoundException 客户不存在或不属于当前租户（越权不泄露存在性）
   * @throws IllegalArgumentException 严格模式下客户名下仍有软件或管理评估
   */
  @Transactional
  public Map<String, Object> delete(long id, boolean cascade) {
    // 管理员准入放最前（与 AuditController 的服务层第二道门同款）：拒绝发生在任何取数之前。
    // 为什么放服务层而不是控制器注解：@RequirePermission 表达不了「严格/级联两模式」的差异，
    // 挂动作权限码还会把"USER 拿到对应码就能删客户"合法化——ADMIN 判定对两模式一刀切生效，
    // 对直接调用服务的代码（Copilot 动作、未来内部入口）同样兜底。
    AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    requireCustomer(tenantId, id);
    if (!cascade) {
      return deleteStrict(id, tenantId);
    }
    return deleteCascade(id, tenantId);
  }

  /** 严格模式：有挂接数据时拒绝（可读 400），零引用时仅删客户行。 */
  private Map<String, Object> deleteStrict(long id, Long tenantId) {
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
    jdbcTemplate.update("DELETE FROM customer WHERE id = ? AND tenant_id = ?", id, tenantId);
    auditService.record(null, AuditService.ACTION_CUSTOMER_DELETE,
        "customer", String.valueOf(id), Map.of());
    return Map.of("deleted", true, "cascade", false);
  }

  /**
   * 级联模式：单事务按 FK 图逆序清除。顺序即上方 Javadoc；每条语句的谓词保证
   * 只触到本租户、本客户名下的行（跨租户隔离由 requireCustomer + 谓词双重兜底）。
   *
   * <p>谓词片段刻意不带表别名（与测试断言共享同一文本）：无别名时内层子查询的无限定列名
   * 按"最内层作用域优先"解析到父表自己的列，语义不变、可读性更好。
   */
  private Map<String, Object> deleteCascade(long id, Long tenantId) {
    // ── 0. 客户名（审计用；客户行删了就查不到） ──
    String customerName = jdbcTemplate.queryForObject(
        "SELECT name FROM customer WHERE id = ? AND tenant_id = ?", String.class, id, tenantId);

    // ── 1. 客户名下评估作业：客户级挂 customer_id；项目级作业 customer_id=NULL、project_id 挂项目 ——
    //    只按 customer_id 收集会漏掉项目级作业，其 project_id 上的 RESTRICT 外键会阻止删除 project/scan_task。 ──
    List<Long> assessmentIds = jdbcTemplate.query(
        "SELECT id FROM checklist_assessment WHERE tenant_id = ?"
            + " AND (customer_id = ? OR project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))",
        (rs, rowNum) -> rs.getLong("id"), tenantId, id, tenantId, id);

    // ── 2. 证据对象键必须在 DB 删除前收集（行删了就再也查不到了） ──
    List<String> evidenceObjectKeys = List.of();
    if (!assessmentIds.isEmpty()) {
      String placeholders = String.join(",", java.util.Collections.nCopies(assessmentIds.size(), "?"));
      evidenceObjectKeys = jdbcTemplate.query(
          "SELECT object_key FROM checklist_evidence WHERE assessment_id IN (" + placeholders + ")",
          (rs, rowNum) -> rs.getString(1), assessmentIds.toArray());
    }

    // ── 3. FK 图逆序删除（顺序依据见方法 Javadoc） ──
    // 租户/客户谓词片段：project/scan_task/checklist_assessment 都有 tenant_id + 归属列，
    // 子表（无 tenant_id 列）一律走父表子查询（belt-and-braces，与 deleteAssessment 同款）
    String projectIn = "project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)";
    String scanIn =
        "scan_task_id IN (SELECT id FROM scan_task WHERE tenant_id = ?"
            + " AND project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))";
    String findingIn = projectIn + " OR " + scanIn;
    String assessmentIn =
        "assessment_id IN (SELECT id FROM checklist_assessment WHERE tenant_id = ?"
            + " AND (customer_id = ? OR project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)))";

    // (1) report：customer_id / assessment / scan_task 三路谓词。report 没有 tenant_id 列
    //     （V1+V21），三路谓词各自已收窄到本客户；FK report→scan_task 为 RESTRICT（V1），
    //     交付物随客户走，必须先于 scan_task 删除
    int reportCount = jdbcTemplate.update(
        "DELETE FROM report WHERE customer_id = ? OR " + assessmentIn + " OR " + scanIn,
        id, tenantId, id, tenantId, id, tenantId, tenantId, id);

    // (2) finding_retest / finding_review：finding 的子表（V1 RESTRICT），先于 finding；
    //     经 finding 中转（finding 无租户列，谓词走 project/scan_task 双路）
    jdbcTemplate.update(
        "DELETE FROM finding_retest WHERE finding_id IN (SELECT id FROM finding WHERE " + findingIn + ")",
        tenantId, id, tenantId, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM finding_review WHERE finding_id IN (SELECT id FROM finding WHERE " + findingIn + ")",
        tenantId, id, tenantId, tenantId, id);

    // (3) finding：project 归属 + scan_task 归属双路谓词（finding 无租户列；V17 允许
    //     project_id 为空但 scan_task 挂租户的行，双路覆盖）
    int findingCount = jdbcTemplate.update(
        "DELETE FROM finding WHERE " + findingIn, tenantId, id, tenantId, tenantId, id);

    // (4) checklist 子表（V12/V14 多为 ON DELETE CASCADE，仍显式删——不依赖隐式级联）+ 头行
    jdbcTemplate.update(
        "DELETE FROM checklist_assessment_scan WHERE " + assessmentIn, tenantId, id, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM checklist_response WHERE " + assessmentIn, tenantId, id, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM checklist_evidence WHERE " + assessmentIn, tenantId, id, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM checklist_manual_fact WHERE " + assessmentIn, tenantId, id, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM checklist_assessment_summary WHERE " + assessmentIn, tenantId, id, tenantId, id);
    int assessmentCount = jdbcTemplate.update(
        "DELETE FROM checklist_assessment WHERE tenant_id = ?"
            + " AND (customer_id = ? OR project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?))",
        tenantId, id, tenantId, id);

    // (5) sbom_record（project + scan_task 双挂，V1）、scan_result（scan_task，V1）
    jdbcTemplate.update(
        "DELETE FROM sbom_record WHERE " + scanIn + " OR " + projectIn,
        tenantId, tenantId, id, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM scan_result WHERE " + scanIn, tenantId, tenantId, id);

    // (6) 拓扑与资产、项目快照与整改计划（component_node/edge 无 FK 仅挂列；asset 的
    //     finding.asset_id 引用已在第 3 步清空，ON DELETE SET NULL（V26）兜底）
    jdbcTemplate.update(
        "DELETE FROM component_node WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM component_edge WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM asset WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM project_risk_score WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);
    jdbcTemplate.update(
        "DELETE FROM remediation_plan WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);

    // (7) scan_task：子表清空后才能删（V1 各 RESTRICT 外键的父行）
    int scanTaskCount = jdbcTemplate.update(
        "DELETE FROM scan_task WHERE tenant_id = ? AND " + projectIn, tenantId, tenantId, id);

    // (8) project：customer_id 挂接（V20 fk_project_customer）
    int projectDeleted = jdbcTemplate.update(
        "DELETE FROM project WHERE tenant_id = ? AND customer_id = ?", tenantId, id);

    // (9) sys_user 解绑：ON DELETE SET NULL（V28）本来就不会挡删除，显式 UPDATE
    //     为拿解绑计数；用户行存活——门户账号不随客户消失（实证清理里同样只解绑不删用户）
    int usersUnbound = jdbcTemplate.update(
        "UPDATE sys_user SET customer_id = NULL WHERE customer_id = ? AND tenant_id = ?", id, tenantId);

    // (10) customer 本体
    int customerDeleted = jdbcTemplate.update(
        "DELETE FROM customer WHERE id = ? AND tenant_id = ?", id, tenantId);
    if (customerDeleted == 0) {
      // 并发删除兜底：头行没了就让整个事务回滚，不留半删状态
      throw new IllegalStateException("客户已被并发删除，级联回滚: " + id);
    }

    // ── 4. MinIO 证据对象尽力清理（失败只 WARN，不回滚已提交的 DB 删除） ──
    int removedObjects = 0;
    for (String objectKey : evidenceObjectKeys) {
      if (objectKey == null || objectKey.isBlank()) {
        continue;
      }
      try {
        minioClient.removeObject(RemoveObjectArgs.builder()
            .bucket(properties.getMinio().getBucket())
            .object(objectKey)
            .build());
        removedObjects++;
      } catch (Exception ex) {
        log.warn("客户级联删除证据对象失败（数据库行已删除）：customerId={} objectKey={} err={}",
            id, objectKey, ex.getMessage());
      }
    }

    // ── 5. 审计：CUSTOMER_DELETED_CASCADE + 计数（audit_log 追加写，级联不触碰） ──
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("cascade", true);
    detail.put("customerId", id);
    detail.put("name", customerName);
    detail.put("projects", projectDeleted);
    detail.put("findings", findingCount);
    detail.put("assessments", assessmentCount);
    detail.put("reports", reportCount);
    detail.put("scanTasks", scanTaskCount);
    detail.put("usersUnbound", usersUnbound);
    detail.put("evidenceObjects", removedObjects);
    auditService.record(tenantScope.currentUsername(), AuditService.ACTION_CUSTOMER_DELETE_CASCADE,
        "customer", String.valueOf(id), detail);

    log.info("客户级联删除完成：customer={} name={} projects={} findings={} assessments={} "
            + "reports={} scanTasks={} usersUnbound={} evidenceRemoved={}",
        id, customerName, projectDeleted, findingCount, assessmentCount,
        reportCount, scanTaskCount, usersUnbound, removedObjects);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("deleted", true);
    result.put("cascade", true);
    result.put("projects", projectDeleted);
    result.put("findings", findingCount);
    result.put("assessments", assessmentCount);
    result.put("reports", reportCount);
    return result;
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
