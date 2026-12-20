package com.opensca.api.customer;

import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.checklist.ChecklistEngineClient;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.ByteArrayInputStream;
import java.time.LocalDate;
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
 * 客户整体报告（《客户供应链安全评估整体报告》）编排：N 软件技术评估 + 1 管理评估。
 *
 * <p>职责切分（CON-1 延续）：口径（技术评分/管理计分/渲染）在扫描服务
 * {@code core/report/customer}；本类只做取数、编排、落对象存储、登记与审计。
 * 报告行 business_task_id = {@code cust:{customerId}}。
 */
@Service
public class CustomerReportService {

  private static final Logger log = LoggerFactory.getLogger(CustomerReportService.class);

  static final String BUSINESS_TASK_PREFIX = "cust:";
  static final int MAX_FINDING_ROWS = 5000;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final CustomerService customerService;
  private final ChecklistAssessmentService assessmentService;
  private final ChecklistEngineClient engineClient;
  private final JsonSupport json;
  private final MinioClient minioClient;
  private final AppProperties properties;

  public CustomerReportService(
      JdbcTemplate jdbcTemplate, TenantScope tenantScope, AuditService auditService,
      CustomerService customerService, ChecklistAssessmentService assessmentService,
      ChecklistEngineClient engineClient, JsonSupport json,
      MinioClient minioClient, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.customerService = customerService;
    this.assessmentService = assessmentService;
    this.engineClient = engineClient;
    this.json = json;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  /**
   * 生成客户整体报告。
   *
   * @param customerId 客户 ID（当前租户）
   * @param assessmentId 客户级管理评估作业 ID（可空：未开展时报告降级为纯技术汇总）
   * @param params 报告参数（缺省自动生成编号与评估日期）
   * @return {@code {reportId, objectKey, sizeBytes}}
   */
  @Transactional
  public Map<String, Object> generate(long customerId, Long assessmentId,
                                      Map<String, Object> params) {
    Long tenantId = tenantScope.requireTenantId();
    Map<String, Object> customer = customerService.get(customerId);
    Map<String, Object> mergedParams = withDefaultParams(params, customerId);

    // 软件与各自发现行（评分在扫描服务侧重构，Java 不重算）
    List<Map<String, Object>> projectRows = jdbcTemplate.query(
        "SELECT id, name FROM project WHERE customer_id = ? AND tenant_id = ? ORDER BY id",
        (rs, rowNum) -> Map.of("id", (Object) rs.getLong("id"), "name", rs.getString("name")),
        customerId, tenantId);
    List<Map<String, Object>> softwares = new ArrayList<>();
    for (Map<String, Object> project : projectRows) {
      long pid = ((Number) project.get("id")).longValue();
      softwares.add(Map.of(
          "projectId", pid,
          "name", String.valueOf(project.get("name")),
          "findings", loadFindings(pid, null)));
    }

    // 客户级管理评估装配（items/facts/blocks；未开展时 items 为空 → 引擎降级）
    List<Map<String, Object>> items = List.of();
    Object facts = Map.of();
    Map<String, Object> blocks = Map.of();
    Long linkedAssessmentId = assessmentId != null ? assessmentId : latestCustomerAssessment(customerId);
    if (linkedAssessmentId != null) {
      // 归属校验：只接受本客户名下、CUSTOMER 级的评估作业。assembleEnginePayload 只校租户，
      // 否则传同租户另一个客户的 assessmentId 会把对方评估数据写进本客户报告。
      Integer ownedAssessment = jdbcTemplate.queryForObject(
          "SELECT COUNT(*) FROM checklist_assessment WHERE id = ? AND tenant_id = ? AND customer_id = ? AND scope = 'CUSTOMER'",
          Integer.class, linkedAssessmentId, tenantId, customerId);
      if (ownedAssessment == null || ownedAssessment == 0) {
        throw new IllegalArgumentException(
            "评估作业不属于当前客户（必须为该客户的客户级作业）: " + linkedAssessmentId);
      }
      ChecklistAssessmentService.EnginePayload payload =
          assessmentService.assembleEnginePayload(linkedAssessmentId, null, mergedParams);
      items = payload.items();
      facts = payload.facts();
      blocks = payload.blocks();
    }

    byte[] docx = engineClient.renderCustomer(customer, softwares, items, facts, blocks,
        mergedParams);

    String objectKey = "customer-reports/" + tenantId + "/" + customerId + "/"
        + System.currentTimeMillis() + ".docx";
    putObject(objectKey, docx);

    String name = "客户供应链安全评估整体报告-" + customerId + ".docx";
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO report (scan_task_id, business_task_id, name, format, object_key, assessment_id, customer_id, tenant_id)
          VALUES (?, ?, ?, 'docx', ?, ?, ?, ?)
          """, new String[] {"id"});
      ps.setNull(1, java.sql.Types.BIGINT);
      ps.setString(2, BUSINESS_TASK_PREFIX + customerId);
      ps.setString(3, name);
      ps.setString(4, objectKey);
      if (linkedAssessmentId == null) {
        ps.setNull(5, java.sql.Types.BIGINT);
      } else {
        ps.setLong(5, linkedAssessmentId);
      }
      ps.setLong(6, customerId);
      // V41：report.tenant_id 是查询侧租户过滤列（ReportService.REPORT_SELECT WHERE r.tenant_id = ?），
      // 漏写会使新报告在列表/下载/门户中全部不可见。
      ps.setLong(7, tenantId);
      return ps;
    }, keyHolder);
    long reportId = keyHolder.getKey().longValue();

    auditService.record(null, AuditService.ACTION_CUSTOMER_REPORT_EXPORT,
        "customer", String.valueOf(customerId),
        Map.of("reportId", reportId, "objectKey", objectKey, "sizeBytes", docx.length,
            "softwares", softwares.size(), "assessmentId", String.valueOf(linkedAssessmentId)));
    log.info("客户整体报告已生成：customer={} report={} softwares={} {} 字节",
        customerId, reportId, softwares.size(), docx.length);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("reportId", reportId);
    body.put("objectKey", objectKey);
    body.put("sizeBytes", docx.length);
    return body;
  }

  /** 客户最新一份 scope=CUSTOMER 的管理评估作业（未指定 assessmentId 时的默认锚点）。 */
  private Long latestCustomerAssessment(long customerId) {
    List<Long> ids = jdbcTemplate.query(
        "SELECT id FROM checklist_assessment WHERE customer_id = ? AND scope = 'CUSTOMER' "
            + "ORDER BY id DESC LIMIT 1",
        (rs, rowNum) -> rs.getLong(1), customerId);
    return ids.isEmpty() ? null : ids.get(0);
  }

  /** 参数缺省补齐：编号 CSR-日期-客户、评估日期。 */
  private Map<String, Object> withDefaultParams(Map<String, Object> params, long customerId) {
    Map<String, Object> merged = new LinkedHashMap<>();
    if (params != null) {
      merged.putAll(params);
    }
    String today = LocalDate.now().toString();
    merged.putIfAbsent("报告编号", "CSR-" + today.replace("-", "") + "-" + customerId);
    merged.putIfAbsent("评估日期", today);
    return merged;
  }

  /** 单项目发现行（精简投影，与 Finding 字段一一对应；评分在扫描服务侧重构）。 */
  private List<Map<String, Object>> loadFindings(long projectId, Long scanTaskId) {
    List<String> raws = jdbcTemplate.query(
        """
        SELECT JSON_OBJECT(
                 'rule_id', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.rule_id')),
                 'rule_name', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.rule_name')),
                 'category', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.category')),
                 'severity', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.severity')),
                 'description', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.description')),
                 'recommendation', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.recommendation')),
                 'component_name', JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.component_name')),
                 'extra_data', JSON_EXTRACT(raw_json, '$.extra_data')
               ) AS row_json
        FROM finding
        WHERE project_id = ?
          AND (? IS NULL OR scan_task_id = ?)
        ORDER BY id
        LIMIT ?
        """,
        (rs, rowNum) -> rs.getString(1), projectId, scanTaskId, scanTaskId, MAX_FINDING_ROWS);
    List<Map<String, Object>> rows = new ArrayList<>(raws.size());
    for (String raw : raws) {
      if (raw != null && !raw.isBlank()) {
        rows.add(json.readMap(raw));
      }
    }
    return rows;
  }

  private void putObject(String objectKey, byte[] content) {
    try {
      String bucket = properties.getMinio().getBucket();
      if (!minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build())) {
        minioClient.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
      }
      minioClient.putObject(PutObjectArgs.builder()
          .bucket(bucket)
          .object(objectKey)
          .stream(new ByteArrayInputStream(content), content.length, -1)
          .contentType("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
          .build());
    } catch (Exception ex) {
      throw new IllegalStateException("客户整体报告写入对象存储失败：" + ex.getMessage(), ex);
    }
  }
}
