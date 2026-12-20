package com.opensca.api.report;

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
 * 综合报告（《软件供应链安全风险评估报告（综合）》）生成作业：编排、落对象存储、登记、审计。
 *
 * <p>职责切分（plan.md 任务 7 / CON-1）：<b>口径</b>（技术评分、检测表计分、docx 渲染）
 * 全在扫描服务（{@code core/scoring} + {@code core/checklist} + {@code core/report/composite}），
 * 本类只做"取数 → 调引擎 → 落对象存储 → 登记 → 审计"，不重算任何分数。
 *
 * <p>数据来源：
 * <ul>
 *   <li><b>检测表侧</b>：复用 {@link ChecklistAssessmentService#assembleEnginePayload}
 *       （条款/事实/章节装配与检测表报告同一条链）；</li>
 *   <li><b>技术侧</b>：只透传 {@code finding} 表原始行，评分由扫描服务按
 *       {@code core/scoring} 重构（Java 不碰评分公式）。</li>
 * </ul>
 */
@Service
public class ReportCompositeService {

  private static final Logger log = LoggerFactory.getLogger(ReportCompositeService.class);

  /** 综合报告业务标识前缀（report.business_task_id），与检测表报告的 {@code chk:} 同约定。 */
  static final String BUSINESS_TASK_PREFIX = "composite:";

  /** 单份综合报告透传的技术发现行上限（防负载爆炸；全量清单在技术检测报告附录）。 */
  static final int MAX_FINDING_ROWS = 5000;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final ChecklistAssessmentService assessmentService;
  private final ChecklistEngineClient engineClient;
  private final JsonSupport json;
  private final MinioClient minioClient;
  private final AppProperties properties;

  public ReportCompositeService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      ChecklistAssessmentService assessmentService,
      ChecklistEngineClient engineClient,
      JsonSupport json,
      MinioClient minioClient,
      AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.assessmentService = assessmentService;
    this.engineClient = engineClient;
    this.json = json;
    this.minioClient = minioClient;
    this.properties = properties;
  }

  /**
   * 生成综合报告。
   *
   * @param projectId 项目 ID（URL 语义，必须与作业归属一致）
   * @param assessmentId 检测表评估作业 ID（综合报告以作业为锚点；作业未建时传 {@code null}
   *                     走纯技术降级路径——暂不支持，一期作业必选）
   * @param params 报告参数（编号/密级/日期等）；缺省自动生成编号与评估日期
   * @return {@code {reportId, objectKey, sizeBytes}}
   * @throws NotFoundException 作业不存在、不属于当前租户、或不属于该项目
   * @throws IllegalArgumentException 渲染校验未通过（引擎 4xx，列出缺哪些根键）
   * @throws IllegalStateException 凭据未配置、对象存储失败或扫描服务不可用
   */
  @Transactional
  public Map<String, Object> generate(long projectId, long assessmentId,
                                      Map<String, Object> params) {
    Long tenantId = tenantScope.requireTenantId();
    Map<String, Object> mergedParams = withDefaultParams(params, assessmentId);

    ChecklistAssessmentService.EnginePayload payload =
        assessmentService.assembleEnginePayload(assessmentId, null, mergedParams);
    // payload.projectId() 可空（客户级管理评估没有项目）：先判空/比 Long 再走，
    // 绝不写 `payload.projectId() != projectId`——那会拆箱 NPE（2026-12-15 P0-1 同型）。
    // 客户级作业本来就不属于任何项目，返回与"项目不符"同一个 404，而不是 500。
    if (!Long.valueOf(projectId).equals(payload.projectId())) {
      throw new NotFoundException("作业不属于当前项目: " + projectId);
    }

    List<Map<String, Object>> findings = loadFindings(payload.projectId(), payload.scanTaskId());
    byte[] docx = engineClient.renderComposite(findings, payload.items(), payload.facts(),
        payload.blocks(), mergedParams);

    String objectKey = "composite-reports/" + tenantId + "/" + assessmentId + "/"
        + System.currentTimeMillis() + ".docx";
    putObject(objectKey, docx);

    String name = "软件供应链安全风险评估报告-综合-" + assessmentId + ".docx";
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO report (scan_task_id, business_task_id, name, format, object_key, assessment_id, tenant_id)
          VALUES (?, ?, ?, 'docx', ?, ?, ?)
          """, new String[] {"id"});
      if (payload.scanTaskId() == null) {
        ps.setNull(1, java.sql.Types.BIGINT);
      } else {
        ps.setLong(1, payload.scanTaskId());
      }
      ps.setString(2, BUSINESS_TASK_PREFIX + assessmentId);
      ps.setString(3, name);
      ps.setString(4, objectKey);
      ps.setLong(5, assessmentId);
      // V41：不写 tenant_id 会被 ReportService 的 WHERE r.tenant_id = ? 过滤掉（生成即不可见/404）。
      ps.setLong(6, tenantId);
      return ps;
    }, keyHolder);
    long reportId = keyHolder.getKey().longValue();

    auditService.record(null, AuditService.ACTION_COMPOSITE_REPORT_EXPORT,
        "checklist_assessment", String.valueOf(assessmentId),
        Map.of("reportId", reportId, "objectKey", objectKey, "sizeBytes", docx.length,
            "projectId", projectId, "findingRows", findings.size()));
    log.info("综合报告已生成：assessment={} project={} report={} {} 字节",
        assessmentId, projectId, reportId, docx.length);

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("reportId", reportId);
    body.put("objectKey", objectKey);
    body.put("sizeBytes", docx.length);
    return body;
  }

  /** 参数缺省补齐：报告编号（SSR-日期-作业）、评估日期；调用方显式值优先。 */
  private Map<String, Object> withDefaultParams(Map<String, Object> params, long assessmentId) {
    Map<String, Object> merged = new LinkedHashMap<>();
    if (params != null) {
      merged.putAll(params);
    }
    String today = LocalDate.now().toString();
    merged.putIfAbsent("报告编号", "SSR-" + today.replace("-", "") + "-" + assessmentId);
    merged.putIfAbsent("评估日期", today);
    return merged;
  }

  /**
   * 取技术发现原始行（只投影交叉印证与评分重构所需字段，评分在扫描服务侧完成）。
   *
   * <p>行结构与 {@code Finding}（pydantic）字段一一对应：Java 不解析业务语义。
   */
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

  /** 报告 docx 落对象存储（与检测表报告同桶；键按租户/作业分层）。 */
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
      throw new IllegalStateException("综合报告写入对象存储失败：" + ex.getMessage(), ex);
    }
  }
}
