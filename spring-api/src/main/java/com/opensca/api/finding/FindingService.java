package com.opensca.api.finding;

import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class FindingService {

  private static final Logger log = LoggerFactory.getLogger(FindingService.class);

  private final JdbcTemplate jdbcTemplate;
  private final JsonSupport json;
  private final AuditService auditService;
  private final TenantScope tenantScope;
  private final CustomerScope customerScope;
  private final ObjectProvider<ScanService> scanService;

  /** 兼容既有调用方/单测（不发起自动复测派发时无需 ScanService）。 */
  public FindingService(JdbcTemplate jdbcTemplate, JsonSupport json, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope) {
    this(jdbcTemplate, json, auditService, tenantScope, customerScope, null);
  }

  @Autowired
  public FindingService(JdbcTemplate jdbcTemplate, JsonSupport json, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope, ObjectProvider<ScanService> scanService) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
    this.scanService = scanService;
  }

  /**
   * 口径 3（决定 7）：把“预览扫描”（CI 的 PR 分支）的发现排除在默认列表与统计之外。
   *
   * <p>只看某次扫描时（传 scanTaskId）不做该过滤 —— 用户点进去就是要看它的全部结果。
   */
  private static final String PREVIEW_EXCLUDE_SQL =
      " AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT("
          + "(SELECT s.dispatch_json FROM scan_task s WHERE s.id = f.scan_task_id), '$.preview')), 'false') <> 'true'";

  /** finding 定长列的 SELECT 片段；列表与分页搜索共用同一形状，避免两处漂移。 */
  private static final String FINDING_SELECT_SQL = """
      SELECT f.id, f.scan_task_id, f.project_id, f.asset_id, f.title, f.severity, f.component_name,
             f.component_version, f.status,
             f.vex_status, f.vex_justification, f.vex_source, f.vex_updated_by, f.vex_updated_at,
             f.raw_json, f.created_at, f.updated_at
      """;

  /** 风险分页搜索的默认每页条数。 */
  static final int DEFAULT_PAGE_SIZE = 20;

  /** 风险分页搜索的每页条数上限：超出按此值夹取（契约见 {@link FindingSearchDto}）。 */
  static final int MAX_PAGE_SIZE = 200;

  /**
   * 已解决状态：不进统计的 open / bySeverity 口径（与统一评分一致，大小写不敏感）。
   *
   * <p>公开给仪表板等聚合口径复用，作为“已关闭 = FIXED/FALSE_POSITIVE/WONT_FIX”的
   * 单一事实来源；CONFIRMED（已确认漏洞）是开放风险，不在此集合内。
   */
  public static final Set<String> RESOLVED_STATUSES = Set.of("FIXED", "FALSE_POSITIVE", "WONT_FIX");

  /**
   * 列表与分页搜索共用的 WHERE 构建器：租户/客户范围、任务鉴权锚点、各过滤维度与
   * 预览排除都在这里，两条查询（列表 / search / summary / COUNT）不可能漂移出两套口径。
   */
  private FindingWhere buildFindingWhere(Long projectId, Long scanTaskId, Long customerId,
      Long assetId, String severity, String status, String keyword) {
    customerId = customerScope.requireOwnedCustomer(customerId);
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      if (customerId != null && !sessionCustomerId.equals(customerId)) {
        throw new ForbiddenException("请求客户与当前会话客户上下文不一致");
      }
      customerId = sessionCustomerId;
    }
    // 鉴权锚点二选一：
    //   按任务查（扫描详情页）→ 以 scan_task.tenant_id 鉴权。此时不能再叠加
    //   "project_id IN (SELECT id FROM project ...)"：临时扫描没有项目归属，
    //   该子句对 NULL 恒为假，会把本次任务刚入库的发现全部过滤掉（实测任务 107：
    //   日志"新增 14 条"但接口返回 0 条）。
    //   其余情况 → 沿用项目归属过滤（多租户隔离不放松）。
    // P3（2026-12-19）：租户谓词统一切到落库列 f.tenant_id = ?（NULL fail-closed；
    // V41 已回填 + 新写入带值）。客户过滤仍走 project 归属链。
    Long tenantId = tenantScope.requireTenantId();
    List<Object> params = new ArrayList<>();
    var sql = new StringBuilder("f.tenant_id = ?");
    params.add(tenantId);
    if (scanTaskId != null) {
      assertTaskInTenant(scanTaskId);
    } else if (customerId != null) {
      var filter = customerScope.projectFilter(customerId, "f.project_id");
      sql.append(" AND ").append(filter.sql());
      params.addAll(filter.params());
    }
    if (projectId != null) {
      sql.append(" AND f.project_id = ?");
      params.add(projectId);
    }
    if (scanTaskId != null) {
      sql.append(" AND f.scan_task_id = ?");
      params.add(scanTaskId);
    }
    if (assetId != null) {
      // 不做 project 归属校验：asset_id 指到的资产本身已由 (project_id, ...) 取值决定，
      // 而 whereClause 上面的项目/任务口径已经限定了可见范围；反过来，临时扫描（无项目）
      // 的发现也可能关联到资产，凭 project 子句再筛一次会把它们挡掉。
      sql.append(" AND f.asset_id = ?");
      params.add(assetId);
    }
    if (severity != null && !severity.isBlank()) {
      sql.append(" AND f.severity = ?");
      params.add(severity);
    }
    if (status != null && !status.isBlank()) {
      sql.append(" AND f.status = ?");
      params.add(status);
    }
    if (keyword != null && !keyword.isBlank()) {
      // 关键词对标题/组件名做大小写不敏感匹配（LOWER + LIKE，参数化，无拼接注入面）
      sql.append(" AND (LOWER(f.title) LIKE ? OR LOWER(f.component_name) LIKE ?)");
      String like = "%" + keyword.trim().toLowerCase(Locale.ROOT) + "%";
      params.add(like);
      params.add(like);
    }
    if (scanTaskId == null) {
      sql.append(PREVIEW_EXCLUDE_SQL);
    }
    return new FindingWhere(sql.toString(), params);
  }

  public List<FindingDto> listFindings(Long projectId, String severity, String status) {
    return listFindings(projectId, severity, status, null);
  }

  /**
   * 同上，并可按**扫描任务**过滤。
   *
   * <p>为什么要这一维：扫描结果页要按"本次扫描"分块展示各检测组件的产出，
   * 只按项目过滤会把同一项目其他次扫描的发现也拉进来（分块计数就错了）。
   *
   * @param scanTaskId 扫描任务 ID（可空）
   */
  public List<FindingDto> listFindings(Long projectId, String severity, String status,
                                       Long scanTaskId) {
    return listFindings(projectId, severity, status, scanTaskId, null);
  }

  public List<FindingDto> listFindings(Long projectId, String severity, String status,
                                       Long scanTaskId, Long customerId) {
    return listFindings(projectId, severity, status, scanTaskId, customerId, null);
  }

  /**
   * 同上，并可按**资产**过滤（V26）。
   *
   * <p>为什么要这一维：资产详情页要回答"这个资产有哪些风险"。此前前端只能拉全量风险再按
   * {@code componentName} 字符串比对——名字写法一变就漏，而且是把全库风险拉到浏览器里过滤。
   * 现在按 {@code finding.asset_id} 精确取（由扫描入库/回填写入，规则见 V26 与
   * {@link #resolveAssetId}）。
   *
   * @param assetId 资产 ID（可空；为空表示不按资产过滤）
   */
  public List<FindingDto> listFindings(Long projectId, String severity, String status,
                                       Long scanTaskId, Long customerId, Long assetId) {
    FindingWhere where = buildFindingWhere(projectId, scanTaskId, customerId, assetId, severity, status, null);
    var sql = new StringBuilder(FINDING_SELECT_SQL)
        .append(" FROM finding f WHERE ")
        .append(where.where())
        .append(" ORDER BY f.created_at DESC");

    List<FindingDto> findings = jdbcTemplate.query(sql.toString(), findingMapper(), where.params().toArray());
    List<FindingDto> attached = new ArrayList<>(findings.size());
    for (FindingDto finding : findings) {
      attached.add(attachReviewsAndRetests(finding));
    }
    return attached;
  }

  /**
   * 风险中心服务端分页搜索（GET /api/findings/search）。
   *
   * <p>与 {@link #listFindings} 共用同一套 WHERE 构建（{@link #buildFindingWhere}）——
   * 租户/客户范围、scanTaskId 分支与预览排除逐字一致；在此之上提供 COUNT 共享、
   * {@code id DESC} 排序与 LIMIT/OFFSET 分页。分页参数的归一化契约见 {@link FindingSearchDto}。
   *
   * <p>为什么超页短路而不是照常发查询：count 已经拿到了真实总数，offset 越过末页时
   * SQL 必然返回 0 行，再发一次取数查询只是浪费；直接返回空列表，语义相同。
   */
  public FindingSearchDto searchFindings(Long projectId, String severity, String status,
      Long scanTaskId, Long customerId, Long assetId, String keyword, Integer page, Integer pageSize) {
    FindingWhere where = buildFindingWhere(projectId, scanTaskId, customerId, assetId, severity, status, keyword);
    Long total = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM finding f WHERE " + where.where(),
        Long.class,
        where.params().toArray());
    long safeTotal = total == null ? 0 : total;
    int safePage = page == null || page < 1 ? 1 : page;
    int safeSize = pageSize == null || pageSize < 1
        ? DEFAULT_PAGE_SIZE
        : Math.min(pageSize, MAX_PAGE_SIZE);
    int offset = (safePage - 1) * safeSize;
    if (safeTotal == 0 || offset >= safeTotal) {
      return new FindingSearchDto(List.of(), safeTotal, safePage, safeSize);
    }
    List<Object> params = new ArrayList<>(where.params());
    params.add(safeSize);
    params.add(offset);
    List<FindingDto> items = jdbcTemplate.query(
        FINDING_SELECT_SQL + " FROM finding f WHERE " + where.where()
            + " ORDER BY f.id DESC LIMIT ? OFFSET ?",
        findingMapper(),
        params.toArray());
    List<FindingDto> attached = new ArrayList<>(items.size());
    for (FindingDto finding : items) {
      attached.add(attachReviewsAndRetests(finding));
    }
    return new FindingSearchDto(attached, safeTotal, safePage, safeSize);
  }

  /**
   * 风险统计（GET /api/findings/summary）：一条 GROUP BY (severity, status) 查询取回计数，
   * 分桶在服务层完成——纯 JUnit 可测（大小写归一、unknown 桶、已解决剔除都在代码里，
   * 不藏在 SQL 方言里），也与统一评分服务的防御性归类同一风格。
   *
   * <p>过滤范围与列表一致：projectId / customerId（租户过滤恒在，预览扫描排除恒在）。
   */
  public FindingSummaryDto findingSummary(Long projectId, Long customerId) {
    FindingWhere where = buildFindingWhere(projectId, null, customerId, null, null, null, null);
    List<SummaryRow> rows = jdbcTemplate.query(
        "SELECT f.severity, f.status, COUNT(*) AS cnt FROM finding f WHERE "
            + where.where() + " GROUP BY f.severity, f.status",
        (rs, rowNum) -> new SummaryRow(rs.getString("severity"), rs.getString("status"), rs.getLong("cnt")),
        where.params().toArray());
    return summarize(rows);
  }

  /** 统计分桶（包内可见，纯 JUnit 直接构造行测试口径）。 */
  static FindingSummaryDto summarize(List<SummaryRow> rows) {
    Map<String, Long> bySeverity = new LinkedHashMap<>();
    for (String bucket : List.of("critical", "high", "medium", "low", "info", "unknown")) {
      bySeverity.put(bucket, 0L);
    }
    Map<String, Long> byStatus = new LinkedHashMap<>();
    long total = 0;
    long open = 0;
    for (SummaryRow row : rows) {
      total += row.count();
      String status = row.status() == null ? "" : row.status().trim().toUpperCase(Locale.ROOT);
      byStatus.merge(status.isEmpty() ? "UNKNOWN" : status, row.count(), Long::sum);
      // NULL/空状态不在已解决集合内：按未解决计入（fail-closed，与统一评分口径一致）
      if (RESOLVED_STATUSES.contains(status)) {
        continue;
      }
      open += row.count();
      String severity = row.severity() == null ? "" : row.severity().trim().toUpperCase(Locale.ROOT);
      String bucket = switch (severity) {
        case "CRITICAL" -> "critical";
        case "HIGH" -> "high";
        case "MEDIUM" -> "medium";
        case "LOW" -> "low";
        case "INFO" -> "info";
        default -> "unknown";
      };
      bySeverity.merge(bucket, row.count(), Long::sum);
    }
    return new FindingSummaryDto(total, open, bySeverity, byStatus);
  }

  /** 共享 WHERE 片段与其按位参数（列表 / search / summary 三处复用）。 */
  private record FindingWhere(String where, List<Object> params) {}

  /** 统计源行：(severity, status) 组合计数（包内可见，便于纯 JUnit 构造）。 */
  record SummaryRow(String severity, String status, long count) {}

  public FindingDto getFinding(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String sql = """
        SELECT f.id, f.scan_task_id, f.project_id, f.asset_id, f.title, f.severity, f.component_name,
               f.component_version, f.status,
               f.vex_status, f.vex_justification, f.vex_source, f.vex_updated_by, f.vex_updated_at,
               f.raw_json, f.created_at, f.updated_at
        FROM finding f
        WHERE f.id = ? AND f.tenant_id = ?
        """ + (sessionCustomerId == null ? ""
            : " AND (f.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)"
                + " OR f.scan_task_id IN (SELECT id FROM scan_task WHERE tenant_id = ? AND customer_id = ?))");
    List<Object> params = new ArrayList<>(List.of(id, tenantId));
    if (sessionCustomerId != null) {
      params.add(tenantId);
      params.add(sessionCustomerId);
      params.add(tenantId);
      params.add(sessionCustomerId);
    }
    try {
      FindingDto finding = jdbcTemplate.queryForObject(sql, findingMapper(), params.toArray());
      return attachReviewsAndRetests(finding);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("风险发现不存在: " + id);
    }
  }

  private FindingDto attachReviewsAndRetests(FindingDto finding) {
    List<FindingDto.ReviewDto> reviews = jdbcTemplate.query(
        """
        SELECT id, finding_id, reviewer, status, comment, created_at
        FROM finding_review
        WHERE finding_id = ?
        ORDER BY created_at DESC
        """,
        reviewMapper(),
        finding.id());
    List<FindingDto.RetestDto> retests = jdbcTemplate.query(
        """
        SELECT id, finding_id, scan_task_id, status, result, comment, created_at
        FROM finding_retest
        WHERE finding_id = ?
        ORDER BY created_at DESC
        """,
        retestMapper(),
        finding.id());
    return new FindingDto(
        finding.id(), finding.scanTaskId(), finding.projectId(), finding.assetId(), finding.title(),
        finding.severity(), finding.componentName(), finding.componentVersion(),
        finding.status(),
        finding.vexStatus(), finding.vexJustification(), finding.vexSource(),
        finding.vexUpdatedBy(), finding.vexUpdatedAt(),
        finding.rawJson(), reviews, retests,
        finding.createdAt(), finding.updatedAt());
  }

  @Transactional
  public FindingDto submitReview(long findingId, String reviewer, String reviewStatus, String comment) {
    FindingDto finding = getFinding(findingId);
    if (reviewStatus == null || reviewStatus.isBlank()) {
      throw new IllegalArgumentException("reviewStatus 不能为空");
    }
    String normalizedReviewStatus = reviewStatus.trim().toUpperCase(Locale.ROOT);
    if (!Set.of("CONFIRMED", "FALSE_POSITIVE", "FIXED", "WONT_FIX").contains(normalizedReviewStatus)) {
      throw new IllegalArgumentException("reviewStatus 必须为 CONFIRMED / FALSE_POSITIVE / FIXED / WONT_FIX");
    }
    var actorContext = com.opensca.api.security.TenantContext.get();
    String effectiveReviewer = actorContext != null && actorContext.username() != null && !actorContext.username().isBlank()
        ? actorContext.username() : (reviewer == null ? "" : reviewer);

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO finding_review (finding_id, reviewer, status, comment)
          VALUES (?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, findingId);
      ps.setString(2, effectiveReviewer);
      ps.setString(3, normalizedReviewStatus);
      ps.setString(4, comment);
      return ps;
    }, keyHolder);

    // Update finding status based on review
    String newStatus = switch (normalizedReviewStatus) {
      case "CONFIRMED" -> "CONFIRMED";
      case "FALSE_POSITIVE" -> "FALSE_POSITIVE";
      case "FIXED" -> "FIXED";
      case "WONT_FIX" -> "WONT_FIX";
      default -> finding.status();
    };
    jdbcTemplate.update("UPDATE finding SET status = ? WHERE id = ?", newStatus, findingId);

    auditService.record(effectiveReviewer != null && !effectiveReviewer.isBlank() ? effectiveReviewer : "system",
        AuditService.ACTION_REVIEW_FINDING, "finding", String.valueOf(findingId),
        Map.of("reviewStatus", normalizedReviewStatus, "newStatus", newStatus, "comment", comment != null ? comment : ""));

    return getFinding(findingId);
  }

  /**
   * 发起复测。
   *
   * <p>复测不是“写一条记录就完了”：登记完立即复用原扫描任务的引擎配置重新派发一次扫描，
   * 等它跑完由 {@link #resolveRetestsForScan(long)} 自动与基线比对并回写状态
   * （未再检出 → FIXED；仍检出 → 还原人工判定）。
   *
   * <p>基线任务取 {@code scanTaskId}（未传时用该 finding 自己所属的扫描任务）。
   * 拿不到基线（历史脏数据）或基线还在跑时不做自动重扫，只登记人工复测请求并在备注里说明，
   * 不让按钮变成一个什么都不做的黑盒。
   */
  @Transactional
  public FindingDto submitRetest(long findingId, Long scanTaskId, String comment) {
    FindingDto finding = getFinding(findingId);
    rejectIfRetestInFlight(findingId);
    // 归属校验：复测基线只能是这条发现所属的扫描任务；传入其他任务（同租户其他项目）
    // 会把比对结果挂到错误基线上并误判 FIXED。
    if (scanTaskId != null && !scanTaskId.equals(finding.scanTaskId())) {
      throw new IllegalArgumentException("复测基线必须为该发现所属的扫描任务");
    }
    Long baselineTaskId = scanTaskId != null ? scanTaskId : finding.scanTaskId();
    String previousStatus = finding.status();
    String note = comment != null ? comment : "";

    // 1) 先落记录：即使后续派发失败，也不能“点了没反应”
    long retestId = insertRetestRow(findingId, previousStatus, note);

    // 2) 派发重扫（复用原任务引擎配置），把结果写回这条记录
    String nextStatus = "CREATED";
    Long retestTaskId = null;
    boolean configRecorded = false;
    if (baselineTaskId == null) {
      note = note.isBlank() ? "未关联扫描任务，需人工复测" : note + "（未关联扫描任务，需人工复测）";
    } else {
      try {
        ScanService service = scanService == null ? null : scanService.getObject();
        if (service == null) {
          throw new IllegalStateException("复测派发器不可用");
        }
        ScanService.RetestDispatch dispatch = service.createRetestTask(baselineTaskId);
        retestTaskId = dispatch.task().id();
        configRecorded = dispatch.configRecorded();
        if ("FAILED".equals(dispatch.task().status())) {
          nextStatus = "FAILED";
          note = "复测任务 #" + retestTaskId + " 派发失败：" + nvl(dispatch.task().errorMessage());
        } else {
          nextStatus = "RUNNING";
          note = "复测任务 #" + retestTaskId
              + (configRecorded ? "（复用任务 #" + baselineTaskId + " 的引擎配置）" : "（原任务未记录引擎开关，按全部检测器重扫）")
              + "，扫描完成后自动比对";
        }
      } catch (Exception ex) {
        nextStatus = "FAILED";
        note = "复测任务派发失败：" + nvl(ex.getMessage());
      }
    }

    jdbcTemplate.update(
        "UPDATE finding_retest SET scan_task_id = ?, status = ?, comment = ? WHERE id = ?",
        retestTaskId, nextStatus, note, retestId);

    // 3) finding 状态：只有“真的排上了一次重扫”才进复测中；否则还原原状态，
    //    避免把风险错停在『复测中』（那正是本轮要修的语义缺失）。
    String findingStatus = "RUNNING".equals(nextStatus) ? "RETESTING" : previousStatus;
    jdbcTemplate.update("UPDATE finding SET status = ? WHERE id = ?", findingStatus, findingId);

    auditService.record("system", "RETEST_FINDING", "finding", String.valueOf(findingId),
        retestDetail(retestTaskId, baselineTaskId, nextStatus, note));

    return getFinding(findingId);
  }

  /** 审计明细：用允许 null 的 map（Map.of 拒 null，曾经把复测接口抛成 500）。 */
  private Map<String, Object> retestDetail(
      Long retestTaskId, Long baselineTaskId, String status, String note) {
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("scanTaskId", retestTaskId);
    detail.put("baselineScanTaskId", baselineTaskId);
    detail.put("status", status);
    detail.put("comment", note != null ? note : "");
    return detail;
  }

  /**
   * 拒绝重复发起：复测会真的派一次全量扫描，双击/重复提交不能变成两次扫描。
   */
  private void rejectIfRetestInFlight(long findingId) {
    List<Long> inFlight = jdbcTemplate.query(
        """
        SELECT scan_task_id FROM finding_retest
        WHERE finding_id = ? AND status IN ('CREATED', 'RUNNING')
        LIMIT 1
        """,
        (rs, rowNum) -> nullableLong(rs, "scan_task_id"),
        findingId);
    if (!inFlight.isEmpty()) {
      Long taskId = inFlight.get(0);
      throw new IllegalArgumentException(
          "该风险已有进行中的复测" + (taskId == null ? "" : "（任务 #" + taskId + "）") + "，请等它结束后再发起");
    }
  }

  private long insertRetestRow(long findingId, String previousStatus, String comment) {
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO finding_retest (finding_id, scan_task_id, status, comment, previous_status)
          VALUES (?, NULL, 'CREATED', ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, findingId);
      ps.setString(2, comment);
      ps.setString(3, previousStatus);
      return ps;
    }, keyHolder);
    return keyHolder.getKey().longValue();
  }

  private static String nvl(String value) {
    return value == null || value.isBlank() ? "未知原因" : value;
  }

  /**
   * 复测收口：一个扫描任务完成后，把它对应的待处理复测逐条与基线比对并回写状态。
   *
   * <p>判定口径（“这条问题还在不在”）：同组件名（忽略大小写），且命中同一条规则/漏洞——
   * 两边 rule_id 都非空时比 rule_id，否则退回标题相等。
   *
   * <p>为什么不把版本算进身份：升级后组件版本变了，同一个漏洞仍可能命中（例：3.3.12 → 4.0.0
   * 仍落在受影响区间），把版本当身份的一部分会把这种情况误判为“已修复”。
   *
   * @return 实际得出结转的复测条数
   */
  @Transactional
  public int resolveRetestsForScan(long scanTaskId) {
    List<PendingRetest> pending = pendingRetests(scanTaskId);
    if (pending.isEmpty()) {
      return 0;
    }
    List<FindingRow> current = findingsOfScan(scanTaskId);
    // 复测任务的引擎覆盖（P0-3）：null = 根本没有上报 engine_coverage（老扫描器/任务未回报），
    // 与“上报了但为空/缺某阶段”同样 fail-closed。
    Map<String, EngineCoverage> coverage = engineCoverageOfScan(scanTaskId);
    int resolved = 0;
    for (PendingRetest retest : pending) {
      FindingRow baseline = baselineOf(retest.findingId());
      if (baseline == null) {
        continue; // finding 已被删除：保留记录等人工处理，不当成“已修复”
      }
      boolean stillPresent = current.stream().anyMatch(row -> sameIssue(row, baseline));
      String result;
      String findingStatus;
      String note;
      GateDecision gate = null;
      if (stillPresent) {
        // 仍然检出是确定性结论：无论复测覆盖如何都还原人工判定（与旧行为一致）
        result = "STILL_PRESENT";
        findingStatus = restoredStatus(retest.previousStatus());
        note = "复测完成：任务 #" + scanTaskId
            + " 仍检出该问题，状态还原为 " + findingStatus;
      } else {
        // 只有“基线 finding 的引擎确实在复测里运行且无异常”才允许判 FIXED。
        // 否则引擎跳过导致 finding 消失会被误读成“已修复”（复测最危险的假阴性）。
        Set<String> stages = stagesForBaseline(baseline);
        gate = evaluateGate(stages, coverage, baseline);
        if (gate.covered()) {
          result = "FIXED";
          findingStatus = "FIXED";
          note = "复测完成：任务 #" + scanTaskId + " 未再检出该问题，已标记为已修复";
        } else {
          result = "INCONCLUSIVE";
          findingStatus = restoredStatus(retest.previousStatus());
          note = "复测未覆盖：任务 #" + scanTaskId + " " + gate.reason()
              + "，无法判定已修复，状态还原为 " + findingStatus;
        }
      }

      jdbcTemplate.update("UPDATE finding SET status = ? WHERE id = ?", findingStatus, retest.findingId());
      jdbcTemplate.update(
          """
          UPDATE finding_retest
          SET status = 'DONE', result = ?, finished_at = CURRENT_TIMESTAMP, comment = ?
          WHERE id = ?
          """,
          result, note, retest.id());

      Map<String, Object> detail = new LinkedHashMap<>();
      detail.put("scanTaskId", scanTaskId);
      detail.put("result", result);
      if ("INCONCLUSIVE".equals(result)) {
        detail.put("engine", gate.engine());
        detail.put("reason", gate.reason());
        auditService.record(
            "system", "RETEST_INCONCLUSIVE", "finding", String.valueOf(retest.findingId()), detail);
      } else {
        detail.put("newStatus", findingStatus);
        auditService.record(
            "system", "RETEST_RESOLVED", "finding", String.valueOf(retest.findingId()), detail);
      }
      resolved++;
    }
    return resolved;
  }

  /** 复测扫描自己失败/被取消：标记复测失败并还原人工判定，不让 finding 永远停在「复测中」。 */
  @Transactional
  public int failRetestsForScan(long scanTaskId, String reason) {
    List<PendingRetest> pending = pendingRetests(scanTaskId);
    int failed = 0;
    for (PendingRetest retest : pending) {
      String findingStatus = restoredStatus(retest.previousStatus());
      String note = "复测任务 #" + scanTaskId + " 未完成：" + nvl(reason);
      jdbcTemplate.update("UPDATE finding SET status = ? WHERE id = ?", findingStatus, retest.findingId());
      jdbcTemplate.update(
          """
          UPDATE finding_retest
          SET status = 'FAILED', finished_at = CURRENT_TIMESTAMP, comment = ?
          WHERE id = ?
          """,
          note, retest.id());

      Map<String, Object> detail = new LinkedHashMap<>();
      detail.put("scanTaskId", scanTaskId);
      detail.put("reason", reason != null ? reason : "");
      detail.put("newStatus", findingStatus);
      auditService.record("system", "RETEST_FAILED", "finding", String.valueOf(retest.findingId()), detail);
      failed++;
    }
    return failed;
  }

  /**
   * 把「本次扫描」直接登记为这些发现的复测结果（**不派发新扫描**）。
   *
   * <p>为什么不能复用 {@link #submitRetest}：它会再派发一次重扫——而 CI/PR 触发的仓库扫描
   * 本身就是“改动后的新一次扫描”，再派发会形成自我循环（扫描 → 复测 → 再扫描 → …）。
   * 这里只落“复测记录 + 绑定本次扫描 + 置 RETESTING”，随后由
   * {@link #resolveRetestsForScan} 统一比对收口（同一套判定口径：同组件 + 同 rule_id）。
   *
   * <p>previous_status 用 INSERT ... SELECT 直接从 finding 取，避免多一次查询与竞态。
   *
   * @param findingIds 基线发现（上一次同仓库同分支扫描里的未关闭项）
   * @param scanTaskId 本次扫描（作为复测扫描）
   * @param comment 复测备注（会出现在风险详情的时间线里）
   * @return 实际登记的条数
   */
  public int bindRetestsToScan(List<Long> findingIds, long scanTaskId, String comment) {
    if (findingIds == null || findingIds.isEmpty()) {
      return 0;
    }
    int bound = 0;
    for (Long findingId : findingIds) {
      if (findingId == null) {
        continue;
      }
      jdbcTemplate.update(
          """
          INSERT INTO finding_retest (finding_id, scan_task_id, status, comment, previous_status)
          SELECT id, ?, 'RUNNING', ?, status FROM finding WHERE id = ?
          """,
          scanTaskId, comment, findingId);
      jdbcTemplate.update("UPDATE finding SET status = 'RETESTING' WHERE id = ?", findingId);
      bound++;
    }
    return bound;
  }

  private List<PendingRetest> pendingRetests(long scanTaskId) {
    return jdbcTemplate.query(
        """
        SELECT id, finding_id, previous_status
        FROM finding_retest
        WHERE scan_task_id = ? AND status IN ('CREATED', 'RUNNING')
        """,
        (rs, rowNum) -> new PendingRetest(
            rs.getLong("id"), rs.getLong("finding_id"), rs.getString("previous_status")),
        scanTaskId);
  }

  private List<FindingRow> findingsOfScan(long scanTaskId) {
    return jdbcTemplate.query(
        "SELECT component_name, COALESCE(NULLIF(rule_id, ''), raw_json ->> '$.rule_id', '') AS rule_id, title,"
            + " source FROM finding WHERE scan_task_id = ?",
        (rs, rowNum) -> new FindingRow(
            rs.getString("component_name"), rs.getString("rule_id"),
            rs.getString("title"), rs.getString("source")),
        scanTaskId);
  }

  private FindingRow baselineOf(long findingId) {
    // source 是 finding 上的生成列（raw_json.extra_data.source），用于把基线发现归属到引擎阶段
    List<FindingRow> rows = jdbcTemplate.query(
        "SELECT component_name, COALESCE(NULLIF(rule_id, ''), raw_json ->> '$.rule_id', '') AS rule_id, title,"
            + " source FROM finding WHERE id = ?",
        (rs, rowNum) -> new FindingRow(
            rs.getString("component_name"), rs.getString("rule_id"),
            rs.getString("title"), rs.getString("source")),
        findingId);
    return rows.isEmpty() ? null : rows.get(0);
  }

  /**
   * 读取复测扫描的引擎覆盖（scan_task.summary_json.engine_coverage）。
   *
   * <p>系统回调路径，不做租户过滤（与 pendingRetests / findingsOfScan 同风格）：
   * scanTaskId 是服务端内部 bigint，不由用户输入。
   *
   * @return stage → 覆盖项；summary_json 缺失或没有 engine_coverage 字段时返回 null
   *     （区别于“上报了但为空”，供 fail-closed 文案说明未上报）
   */
  private Map<String, EngineCoverage> engineCoverageOfScan(long scanTaskId) {
    List<String> rows = jdbcTemplate.query(
        "SELECT summary_json FROM scan_task WHERE id = ?",
        (rs, rowNum) -> rs.getString("summary_json"),
        scanTaskId);
    if (rows.isEmpty() || rows.get(0) == null || rows.get(0).isBlank()) {
      return null;
    }
    Map<String, Object> summary = json.readMap(rows.get(0));
    if (summary == null) {
      return null;
    }
    Object rawCoverage = summary.get("engine_coverage");
    if (!(rawCoverage instanceof List<?> items)) {
      return null;
    }
    Map<String, EngineCoverage> coverage = new LinkedHashMap<>();
    for (Object item : items) {
      if (!(item instanceof Map<?, ?> map)) {
        continue;
      }
      Object stageValue = map.get("stage");
      if (stageValue == null) {
        continue;
      }
      String stage = String.valueOf(stageValue).trim().toLowerCase(Locale.ROOT);
      if (stage.isEmpty()) {
        continue;
      }
      Object ranValue = map.get("ran");
      boolean ran = Boolean.TRUE.equals(ranValue)
          || "true".equalsIgnoreCase(String.valueOf(ranValue));
      Object errorValue = map.get("error");
      if (errorValue == null) {
        errorValue = map.get("reason");
      }
      String error = errorValue == null ? "" : String.valueOf(errorValue);
      coverage.put(stage, new EngineCoverage(ran, error));
    }
    return coverage;
  }

  /**
   * 复测判定闸门：finding 未再现时，只有基线发现归属的 stage 全部“已运行且无异常”
   * 才允许 FIXED；否则 INCONCLUSIVE（fail-closed）。
   *
   * <p>组合来源（如 {@code osv-scanner+trivy}）要求每个来源引擎都覆盖到——只要有一个没跑，
   * 就无法排除“它本来会再次检出这条问题”。source 缺失时才按 rule_id 前缀回退；
   * source 明确但未识别（规则引擎/黑名单来源）或规则前缀也认不出 → 不可归属。
   */
  private GateDecision evaluateGate(
      Set<String> stages, Map<String, EngineCoverage> coverage, FindingRow baseline) {
    String engine = stages.isEmpty() ? UNATTRIBUTED_ENGINE : String.join("+", stages);
    if (coverage == null) {
      return new GateDecision(
          false, engine,
          "未上报引擎覆盖（engine_coverage），无法确认基线引擎「" + engine + "」本次是否运行");
    }
    if (stages.isEmpty()) {
      return new GateDecision(
          false, UNATTRIBUTED_ENGINE,
          "无法从基线发现归属引擎（source=" + nullToEmpty(baseline.source())
              + ", ruleId=" + nullToEmpty(baseline.ruleId()) + "）");
    }
    for (String stage : stages) {
      EngineCoverage entry = coverage.get(stage);
      if (entry == null) {
        return new GateDecision(
            false, engine, "引擎「" + stage + "」本次未报告运行状态（engine_coverage 缺该阶段）");
      }
      if (!entry.ran()) {
        String reason = entry.error() == null || entry.error().isBlank()
            ? "未运行" : entry.error();
        return new GateDecision(
            false, engine, "引擎「" + stage + "」本次未运行（原因：" + reason + "）");
      }
      if (entry.error() != null && !entry.error().isBlank()) {
        return new GateDecision(
            false, engine, "引擎「" + stage + "」本次运行异常（原因：" + entry.error() + "）");
      }
    }
    return new GateDecision(true, engine, "");
  }

  /**
   * 把 finding.source（generated column）映射为产出它的扫描器 stage 集合。
   *
   * <p>映射来源为扫描器各 stage 的 merge 代码与引擎输出（见
   * docs/superpowers/specs/2026-12-15-p0-3-retest-gate.md）。source 允许是去重合并出的
   * 组合（如 {@code osv-scanner+trivy}）；拆分后任一部分不认识就整体返回空集
   * （不可归属，复测宁可 INCONCLUSIVE 也不猜）。
   */
  static Set<String> stagesForSource(String source) {
    if (source == null || source.isBlank()) {
      return Set.of();
    }
    Set<String> stages = new LinkedHashSet<>();
    for (String part : source.split("\\+")) {
      String normalized = part.trim().toLowerCase(Locale.ROOT);
      if (normalized.isEmpty()) {
        continue;
      }
      String stage = SOURCE_TO_STAGE.get(normalized);
      if (stage == null) {
        return Set.of();
      }
      stages.add(stage);
    }
    return stages;
  }

  /**
   * source 为空时的 rule_id 前缀回退（只覆盖扫描器各引擎固定的默认规则前缀）；
   * CVE/GHSA/规则引擎编号等无法区分引擎的前缀返回 null → 不可归属。
   */
  static String stageForRuleId(String ruleId) {
    if (ruleId == null || ruleId.isBlank()) {
      return null;
    }
    String upper = ruleId.trim().toUpperCase(Locale.ROOT);
    for (Map.Entry<String, String> entry : RULE_PREFIX_TO_STAGE.entrySet()) {
      if (upper.startsWith(entry.getKey())) {
        return entry.getValue();
      }
    }
    return null;
  }

  private static Set<String> stagesForBaseline(FindingRow baseline) {
    Set<String> bySource = stagesForSource(baseline.source());
    if (!bySource.isEmpty()) {
      return bySource;
    }
    // 仅在 source 缺失时才回落 rule_id 前缀；source 明确但未识别（如 ai_malicious /
    // OSV-MALICIOUS 这类规则引擎/黑名单来源）不得猜成某个 stage 引擎。
    if (baseline.source() == null || baseline.source().isBlank()) {
      String byRule = stageForRuleId(baseline.ruleId());
      if (byRule != null) {
        return Set.of(byRule);
      }
    }
    return Set.of();
  }

  /**
   * 两条发现是否指向同一个问题：同组件名（忽略大小写），且命中同一条规则/漏洞——
   * 两边 rule_id 都非空时比 rule_id，否则退回标题相等。
   *
   * <p>为什么优先 rule_id：Semgrep 这类引擎的标题尾部带**容器内临时路径**
   * （`/tmp/opensca-scan-XXXX/project/.../Dockerfile:19`），随机段每轮都变。
   * 只比标题会把「同一个问题仍然存在」判成「已修复」——现场实测已抓到该假结论：
   * finding 547 与复测任务的 finding 891 是同组件、同 rule_id，仅标题尾部的临时路径不同。
   *
   * <p>为什么不比版本：升级后版本变了但同一漏洞仍可能命中（3.3.12 → 4.0.0 仍在受影响区间），
   * 把版本算进身份会把「仍存在」误判成「已修复」。
   */
  static boolean sameIssue(FindingRow candidate, FindingRow baseline) {
    if (!equalsIgnoreCase(candidate.componentName(), baseline.componentName())) {
      return false;
    }
    String leftRule = blankToNull(candidate.ruleId());
    String rightRule = blankToNull(baseline.ruleId());
    if (leftRule != null && rightRule != null) {
      return leftRule.equals(rightRule);
    }
    String leftTitle = blankToNull(candidate.title());
    return leftTitle != null && leftTitle.equals(blankToNull(baseline.title()));
  }

  private static boolean equalsIgnoreCase(String left, String right) {
    return left != null && left.equalsIgnoreCase(right == null ? "" : right);
  }

  private static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value;
  }

  private static String nullToEmpty(String value) {
    return value == null ? "" : value;
  }

  /** 「仍然存在」时把状态还原给人工判定；没有留存记录（V16 之前的历史行）时回到待处理。 */
  static String restoredStatus(String previousStatus) {
    return previousStatus == null || previousStatus.isBlank() || "RETESTING".equals(previousStatus)
        ? "OPEN"
        : previousStatus;
  }

  /** finding.source（raw_json.extra_data.source）→ 扫描器 stage 名（engine_coverage.stage）。 */
  private static final Map<String, String> SOURCE_TO_STAGE = Map.ofEntries(
      Map.entry("trivy", "trivy"),
      Map.entry("trivy-config", "misconfig"),
      Map.entry("semgrep", "semgrep"),
      Map.entry("depreach", "depreach"),
      Map.entry("osv-scanner", "osvscanner"),
      Map.entry("jelly", "jelly"),
      Map.entry("dast", "dast"),
      Map.entry("nuclei", "dast"),
      Map.entry("zap", "dast"),
      Map.entry("iast", "iast"),
      Map.entry("iast-heuristic", "iast"),
      Map.entry("fuzzing", "fuzzing"),
      Map.entry("fuzzing-heuristic", "fuzzing"),
      Map.entry("code-clone", "code_clone"),
      Map.entry("secret", "secret"),
      Map.entry("secret-builtin", "secret"),
      Map.entry("provenance", "provenance"),
      Map.entry("zizmor", "zizmor"));

  /** source 缺失时的 rule_id 前缀回退（各 merge_* 的默认规则前缀 + 引擎固定规则名前缀）。 */
  private static final Map<String, String> RULE_PREFIX_TO_STAGE = Map.ofEntries(
      Map.entry("CODE_CLONE_", "code_clone"),
      Map.entry("DAST_", "dast"),
      Map.entry("IAST_", "iast"),
      Map.entry("FUZZ_", "fuzzing"),
      Map.entry("SECRET_", "secret"),
      Map.entry("SECRET-", "secret"),
      Map.entry("PROVENANCE_", "provenance"),
      Map.entry("PROVENANCE-", "provenance"),
      Map.entry("CICD_", "zizmor"),
      Map.entry("TRIVY_", "trivy"),
      Map.entry("SEMGREP_", "semgrep"),
      Map.entry("DEPREACH_", "depreach"),
      Map.entry("OSVSCANNER_", "osvscanner"),
      Map.entry("JELLY_", "jelly"));

  private static final String UNATTRIBUTED_ENGINE = "unattributed";

  record PendingRetest(long id, long findingId, String previousStatus) {}

  record FindingRow(String componentName, String ruleId, String title, String source) {
    FindingRow(String componentName, String ruleId, String title) {
      this(componentName, ruleId, title, null);
    }
  }

  record EngineCoverage(boolean ran, String error) {}

  record GateDecision(boolean covered, String engine, String reason) {}

  /**
   * 写入 VEX（漏洞可利用性）声明（**仅管理员**）。
   *
   * <p>为什么只允许管理员：VEX 是「声明该漏洞在本产品中不可利用」的对外结论，等于一条合法豁免通道。
   * 放开给业务用户，风险就从技术转移到合规（谁批的、凭什么批，事后说不清）。
   *
   * <p>为什么每次都要写审计：必须能区分「评估过」与「随手标的」——审计里同时记录
   * 从什么状态改成什么状态、理由、来源与责任人。
   *
   * @param findingId 风险发现 ID（越权或不存在时由 getFinding 抛 404）
   * @param status VEX 状态（词表见 {@link FindingVex.Status}）
   * @param justification 判定理由（仅 NOT_AFFECTED 必填）
   * @return 更新后的风险发现
   */
  @Transactional
  public FindingDto submitVex(long findingId, String status, String justification) {
    var actor = AdminGuard.requireAdmin();
    FindingVex.Status newStatus = FindingVex.parseStatus(status);
    FindingVex.Justification newJustification = FindingVex.parseJustification(justification);
    FindingVex.validate(newStatus, newJustification);

    FindingDto current = getFinding(findingId);
    String fromStatus =
        current.vexStatus() == null || current.vexStatus().isBlank()
            ? FindingVex.Status.NOT_STARTED.name()
            : current.vexStatus();

    jdbcTemplate.update(
        """
        UPDATE finding
        SET vex_status = ?, vex_justification = ?, vex_source = 'MANUAL',
            vex_updated_by = ?, vex_updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        newStatus.name(),
        newJustification == null ? null : newJustification.name(),
        actor.username(),
        findingId);

    auditService.record(
        actor.username(),
        "VEX_FINDING",
        "finding",
        String.valueOf(findingId),
        Map.of(
            "from",
            fromStatus,
            "to",
            newStatus.name(),
            "justification",
            newJustification == null ? "" : newJustification.name(),
            "source",
            "MANUAL"));

    return getFinding(findingId);
  }

  // --- Scanner callback: batch insert findings from scanner result ---

  /**
   * finding 表定长列的宽度（见 V1__init_core_schema.sql），入库前用于夹取。
   *
   * <p>为什么必须夹：这些值直接来自扫描结果（外部输入），Semgrep 的规则描述可达 500+ 字符，
   * 而 title 列是 VARCHAR(500)。一旦超长，MySQL 抛 Data truncation，异常会把这个
   * {@code @Transactional} 批次标记为 rollback-only，**连同扫描回调事务一起回滚**——
   * 结果是该项目一条漏洞都入不了库、scan_task 永远停在 QUEUED（自评扫描实测：53 条全被回滚）。
   * 完整原文仍保留在 raw_json，这里只是把列表页的显示字段收到列宽内。
   */
  private static final int TITLE_MAX = 500;

  private static final int SEVERITY_MAX = 32;
  private static final int COMPONENT_NAME_MAX = 200;
  private static final int COMPONENT_VERSION_MAX = 120;
  /** finding.rule_id 列宽；此前入库完全没写这一列（87/1433 行为空），列表无法按规则筛。 */
  private static final int RULE_ID_MAX = 191;

  @Transactional
  public int ingestFindings(long scanTaskId, Long projectId, Map<String, Object> resultJson) {
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> findings = (List<Map<String, Object>>) resultJson.get("findings");
    if (findings == null) {
      return 0;
    }
    int inserted = 0;
    int relinked = 0;
    int skipped = 0;
    int clamped = 0;
    for (Map<String, Object> f : findings) {
      String title = normalizeTitle(stringOr(f.get("description"), f.get("title"), ""));
      String severity = stringOr(f.get("severity"), f.get("severity"), "medium");
      String compName = stringOr(f.get("component_name"), f.get("componentName"), "");
      String compVersion = stringOr(f.get("component_version"), f.get("componentVersion"), "");
      String ruleId = stringOr(f.get("rule_id"), f.get("ruleId"), "");
      String titleCol = clamp(title, TITLE_MAX);
      String severityCol = clamp(severity, SEVERITY_MAX);
      String compNameCol = clamp(compName, COMPONENT_NAME_MAX);
      String compVersionCol = clamp(compVersion, COMPONENT_VERSION_MAX);
      String ruleIdCol = clamp(ruleId, RULE_ID_MAX);
      if (!titleCol.equals(title)
          || !severityCol.equals(severity)
          || !compNameCol.equals(compName)
          || !compVersionCol.equals(compVersion)) {
        clamped++;
      }
      // 去重语义（2026-12-08 修正）：
      //   有项目 → 同一项目内 (组件, 版本, 标题) 视为同一条风险，不重复计数；
      //   无项目（临时扫描）→ **按本任务**去重。原实现用 `project_id <=> ?`，
      //     而临时扫描 project_id 全是 NULL，`<=> NULL` 会命中其它任务的历史风险，
      //     导致新任务的全部发现被判"重复"跳过（实测任务 103 报告 59 条、库内 0 条）。
      //     scan_task_id 是服务端解析出的内部 bigint（回调按 business_task_id 取、
      //     重放按 getTask 取，均非用户可枚举），作为作用域等价于 business_task_id。
      Long existingId = null;
      String scopeSql = projectId != null
          ? "SELECT id FROM finding WHERE project_id = ? AND component_name = ?"
              + " AND component_version = ? AND title = ? ORDER BY id LIMIT 1"
          : "SELECT id FROM finding WHERE scan_task_id = ? AND component_name = ?"
              + " AND component_version = ? AND title = ? ORDER BY id LIMIT 1";
      Object scopeKey = projectId != null ? projectId : scanTaskId;
      List<Long> ids = jdbcTemplate.queryForList(
          scopeSql, Long.class, scopeKey, compNameCol, compVersionCol, titleCol);
      existingId = ids.isEmpty() ? null : ids.get(0);
      String raw = json.write(f);
      if (existingId != null) {
        // 复扫确认到同一条风险：把该行改挂到本次任务，并重新打开 —— 此前只改挂不改状态，
        // FIXED/FALSE_POSITIVE/WONT_FIX 的风险复现后仍被计为已解决，且 raw_json 不更新。
        jdbcTemplate.update(
            "UPDATE finding SET scan_task_id = ?, rule_id = ?, severity = ?, status = 'OPEN', raw_json = CAST(? AS JSON), updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            scanTaskId, ruleIdCol.isBlank() ? null : ruleIdCol, severityCol, raw, existingId);
        relinked++;
        continue;
      }

      jdbcTemplate.update(
          """
          INSERT INTO finding (scan_task_id, project_id, asset_id, rule_id, title, severity, component_name, component_version, status, raw_json, tenant_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', CAST(? AS JSON), ?)
          """,
          scanTaskId, projectId, resolveAssetId(projectId, compNameCol, compVersionCol),
          ruleIdCol.isBlank() ? null : ruleIdCol,
          titleCol, severityCol, compNameCol, compVersionCol, raw,
          scanTaskTenantId(scanTaskId));
      inserted++;
    }
    // 不做静默丢弃：跳过多少条、夹取了多少条都要能看到，便于核对口径
    if (skipped > 0 || inserted > 0 || relinked > 0 || clamped > 0) {
      log.info(
          "风险入库：新增 {} 条，复扫改挂 {} 条，去重跳过 {} 条，字段超长按列宽截断 {} 条（projectId={}，原文保留在 raw_json）",
          inserted, relinked, skipped, clamped, projectId);
    }
    return inserted + relinked;
  }

  /**
   * 扫描任务的租户 ID（P2-c：finding 落库即带客户隔离标识，供未来直查/导出）。
   *
   * <p>归属链与 V41 回填同源（scan_task_id → scan_task.tenant_id）；任务行缺失或
   * tenant_id 为 NULL 时如实返回 null（列可空，fail-closed：NULL 对租户查询不可见），
   * 绝不猜、不归哨兵租户。每次入库点查一次——发现入库是低频批量（每任务一次回调），
   * 单次点查可忽略；不做调用方缓存，避免跨任务串号。
   *
   * <p>查询失败只 WARN 并返回 null：P3 起租户查询已切到直查 {@code f.tenant_id = ?}
   * （NULL fail-closed，该发现对租户查询不可见），而写入本身是 {@code @Transactional}
   * 批次的一部分；异常上抛会把这个批次标记为 rollback-only，整批发现一起回滚
   * （与 {@link #resolveAssetId} 同一口径）。
   */
  private Long scanTaskTenantId(long scanTaskId) {
    try {
      List<Long> tenantIds = jdbcTemplate.query(
          "SELECT tenant_id FROM scan_task WHERE id = ?",
          (rs, rowNum) -> rs.getObject(1) == null ? null : rs.getLong(1), scanTaskId);
      return tenantIds.isEmpty() ? null : tenantIds.get(0);
    } catch (RuntimeException ex) {
      log.warn("扫描任务租户 ID 读取失败（finding.tenant_id 留 NULL）: scanTaskId={}",
          scanTaskId, ex);
      return null;
    }
  }

  /**
   * 把一条风险解析到资产（V26；规则与迁移脚本的回填**逐条等价**，两处改动必须同步）。
   *
   * <p>规则（只在唯一命中时返回 id，其余一律 NULL）：
   * <ol>
   *   <li>finding 带 version：{@code asset(project_id, name, version)} 全等，且**恰好 1 条**；</li>
   *   <li>finding 缺 version：同项目内同名资产**恰好 1 条**；</li>
   *   <li>其余 → NULL（0 条 = 文件/配置级发现；多条 = 歧义）。</li>
   * </ol>
   *
   * <p>为什么歧义必须返回 NULL：{@code (project_id, name, version)} 在库里没有唯一约束
   * （当前数据干净，不代表永远干净）。按"取第一条"处理会把风险挂到一个可能不相干的资产上，
   * 资产风险画像因此出现假数据，且用户无从分辨。留空至少是诚实的：它表示"说不清"。
   *
   * <p>为什么查询失败只 WARN：调用方是扫描回调的入库循环，异常上抛会把这个 {@code @Transactional}
   * 批次标记为 rollback-only，整批发现一起回滚（历史事故见 {@link #TITLE_MAX} 的注释）。
   * 关联是"附加信息"，绝不能因为它丢风险——写入 NULL 只是这条发现暂时没有资产归属，
   * 回填脚本（V26 幂等）之后还能补上。
   *
   * <p>为什么 {@code LIMIT 2}：只需要区分"0 / 1 / 多条"，多出来的行拉回来也没用。
   */
  private Long resolveAssetId(Long projectId, String componentName, String componentVersion) {
    if (projectId == null || componentName == null || componentName.isBlank()) {
      // 临时扫描没有项目归属，资产无从圈定；没有组件名的发现是文件/配置级，同样不该猜。
      return null;
    }
    try {
      boolean hasVersion = componentVersion != null && !componentVersion.isBlank();
      List<Long> matches = hasVersion
          ? jdbcTemplate.queryForList(
              "SELECT id FROM asset WHERE project_id = ? AND name = ? AND version = ?"
                  + " ORDER BY id LIMIT 2",
              Long.class, projectId, componentName, componentVersion)
          : jdbcTemplate.queryForList(
              "SELECT id FROM asset WHERE project_id = ? AND name = ? ORDER BY id LIMIT 2",
              Long.class, projectId, componentName);
      return matches.size() == 1 ? matches.get(0) : null;
    } catch (DataAccessException ex) {
      log.warn(
          "资产关联解析失败，本条风险按 asset_id=NULL 入库（不丢发现）：projectId={}，component={}，version={}",
          projectId, componentName, componentVersion, ex);
      return null;
    }
  }

  /**
   * 把 finding 的展示标题收敛成"一行"。
   *
   * <p>为什么需要：扫描器常把整段描述当标题（OSV-Scanner 尤其明显），内容是多行
   * Markdown——`### Impact`、空行、正文混在一起。列表页会渲染成一大段乱码般的文本，
   * 用户无法扫读。这里取首个非空行、去掉行首 Markdown 记号、压缩空白；
   * 完整原文仍在 raw_json 里，不丢证据。
   */
  static String normalizeTitle(String raw) {
    if (raw == null) {
      return "";
    }
    for (String line : raw.split("\\R")) {
      String trimmed = line.strip();
      if (trimmed.isEmpty()) {
        continue;
      }
      // 去掉行首的 Markdown 记号（# 标题、- / * 列表、> 引用）
      trimmed = trimmed.replaceFirst("^[#>*\\-\\s]+", "").strip();
      if (trimmed.isEmpty()) {
        continue;
      }
      return trimmed.replaceAll("\\s+", " ");
    }
    return "";
  }

  // --- helpers ---

  /** 按列宽截断；未超长时原样返回。 */
  private static String clamp(String value, int maxLength) {
    if (value == null || value.length() <= maxLength) {
      return value;
    }
    return value.substring(0, maxLength);
  }

  private String stringOr(Object first, Object second, String fallback) {
    if (first != null && !String.valueOf(first).isBlank()) return String.valueOf(first);
    if (second != null && !String.valueOf(second).isBlank()) return String.valueOf(second);
    return fallback;
  }

  /**
   * 校验扫描任务属于当前租户（按任务查风险时的鉴权锚点）。
   *
   * <p>不校验就会让任意租户凭任务 ID 读到别人的风险清单。
   */
  private void assertTaskInTenant(long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    List<Long> ids = sessionCustomerId == null
        ? jdbcTemplate.queryForList(
            "SELECT id FROM scan_task WHERE id = ? AND tenant_id = ?", Long.class, scanTaskId, tenantId)
        : jdbcTemplate.queryForList(
            "SELECT id FROM scan_task WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            Long.class, scanTaskId, tenantId, sessionCustomerId);
    if (ids.isEmpty()) {
      throw new NotFoundException("扫描任务不存在: " + scanTaskId);
    }
  }

  private RowMapper<FindingDto> findingMapper() {
    return (rs, rowNum) -> {
      long id = rs.getLong("id");
      return new FindingDto(
          id,
          nullableLong(rs, "scan_task_id"),
          nullableLong(rs, "project_id"),
          nullableLong(rs, "asset_id"),
          rs.getString("title"),
          rs.getString("severity"),
          rs.getString("component_name"),
          rs.getString("component_version"),
          rs.getString("status"),
          rs.getString("vex_status"),
          rs.getString("vex_justification"),
          rs.getString("vex_source"),
          rs.getString("vex_updated_by"),
          instant(rs, "vex_updated_at"),
          json.readMap(rs.getString("raw_json")),
          List.of(),
          List.of(),
          instant(rs, "created_at"),
          instant(rs, "updated_at"));
    };
  }

  private RowMapper<FindingDto.ReviewDto> reviewMapper() {
    return (rs, rowNum) -> new FindingDto.ReviewDto(
        rs.getLong("id"),
        rs.getLong("finding_id"),
        rs.getString("reviewer"),
        rs.getString("status"),
        rs.getString("comment"),
        instant(rs, "created_at"));
  }

  private RowMapper<FindingDto.RetestDto> retestMapper() {
    return (rs, rowNum) -> new FindingDto.RetestDto(
        rs.getLong("id"),
        rs.getLong("finding_id"),
        nullableLong(rs, "scan_task_id"),
        rs.getString("status"),
        rs.getString("result"),
        rs.getString("comment"),
        instant(rs, "created_at"));
  }

  private Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}