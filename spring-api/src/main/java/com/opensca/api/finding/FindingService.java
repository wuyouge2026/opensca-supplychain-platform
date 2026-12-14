package com.opensca.api.finding;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

  public FindingService(JdbcTemplate jdbcTemplate, JsonSupport json, AuditService auditService, TenantScope tenantScope,
      CustomerScope customerScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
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
    customerScope.requireOwnedCustomer(customerId);
    // 鉴权锚点二选一：
    //   按任务查（扫描详情页）→ 以 scan_task.tenant_id 鉴权。此时不能再叠加
    //   "project_id IN (SELECT id FROM project ...)"：临时扫描没有项目归属，
    //   该子句对 NULL 恒为假，会把本次任务刚入库的发现全部过滤掉（实测任务 107：
    //   日志"新增 14 条"但接口返回 0 条）。
    //   其余情况 → 沿用项目归属过滤（多租户隔离不放松）。
    List<Object> params = new ArrayList<>();
    String whereClause;
    if (scanTaskId != null) {
      assertTaskInTenant(scanTaskId);
      whereClause = "1 = 1";
    } else {
      var filter = customerScope.projectFilter(customerId, "f.project_id");
      whereClause = filter.sql();
      params.addAll(filter.params());
    }
    var sql = new StringBuilder(("""
        SELECT f.id, f.scan_task_id, f.project_id, f.asset_id, f.title, f.severity, f.component_name,
               f.component_version, f.status,
               f.vex_status, f.vex_justification, f.vex_source, f.vex_updated_by, f.vex_updated_at,
               f.raw_json, f.created_at, f.updated_at
         FROM finding f
         WHERE %s
        """).formatted(whereClause));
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
    sql.append(" ORDER BY f.created_at DESC");

    List<FindingDto> findings = jdbcTemplate.query(sql.toString(), findingMapper(), params.toArray());
    for (FindingDto finding : findings) {
      finding = attachReviewsAndRetests(finding);
    }
    return findings;
  }

  public FindingDto getFinding(long id) {
    Long tenantId = tenantScope.requireTenantId();
    try {
      FindingDto finding = jdbcTemplate.queryForObject(
          """
          SELECT f.id, f.scan_task_id, f.project_id, f.asset_id, f.title, f.severity, f.component_name,
                 f.component_version, f.status,
                 f.vex_status, f.vex_justification, f.vex_source, f.vex_updated_by, f.vex_updated_at,
                 f.raw_json, f.created_at, f.updated_at
          FROM finding f
          WHERE f.id = ? AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
          """,
          findingMapper(),
          id,
          tenantId);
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
        SELECT id, finding_id, scan_task_id, status, comment, created_at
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

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO finding_review (finding_id, reviewer, status, comment)
          VALUES (?, ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, findingId);
      ps.setString(2, reviewer != null ? reviewer : "");
      ps.setString(3, reviewStatus);
      ps.setString(4, comment);
      return ps;
    }, keyHolder);

    // Update finding status based on review
    String newStatus = switch (reviewStatus.toUpperCase()) {
      case "CONFIRMED" -> "CONFIRMED";
      case "FALSE_POSITIVE" -> "FALSE_POSITIVE";
      case "FIXED" -> "FIXED";
      case "WONT_FIX" -> "WONT_FIX";
      default -> finding.status();
    };
    jdbcTemplate.update("UPDATE finding SET status = ? WHERE id = ?", newStatus, findingId);

    auditService.record(reviewer != null && !reviewer.isBlank() ? reviewer : "system",
        AuditService.ACTION_REVIEW_FINDING, "finding", String.valueOf(findingId),
        Map.of("reviewStatus", reviewStatus, "newStatus", newStatus, "comment", comment != null ? comment : ""));

    return getFinding(findingId);
  }

  @Transactional
  public FindingDto submitRetest(long findingId, Long scanTaskId, String comment) {
    getFinding(findingId); // ensure exists

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO finding_retest (finding_id, scan_task_id, status, comment)
          VALUES (?, ?, 'CREATED', ?)
          """,
          new String[] {"id"});
      ps.setLong(1, findingId);
      if (scanTaskId != null) {
        ps.setLong(2, scanTaskId);
      } else {
        ps.setNull(2, java.sql.Types.BIGINT);
      }
      ps.setString(3, comment);
      return ps;
    }, keyHolder);

    jdbcTemplate.update("UPDATE finding SET status = 'RETESTING' WHERE id = ?", findingId);

    auditService.record("system", "RETEST_FINDING", "finding", String.valueOf(findingId),
        Map.of("scanTaskId", scanTaskId, "comment", comment != null ? comment : ""));

    return getFinding(findingId);
  }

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
        // 复扫确认到同一条风险：把该行改挂到本次任务，任务页才有数据可看，
        // 风险中心仍然只有一条（不重复计数）。改挂而不是跳过，是这两者唯一的兼顾方式。
        jdbcTemplate.update(
            "UPDATE finding SET scan_task_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            scanTaskId,
            existingId);
        relinked++;
        continue;
      }

      jdbcTemplate.update(
          """
          INSERT INTO finding (scan_task_id, project_id, asset_id, rule_id, title, severity, component_name, component_version, status, raw_json)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', CAST(? AS JSON))
          """,
          scanTaskId, projectId, resolveAssetId(projectId, compNameCol, compVersionCol),
          ruleIdCol.isBlank() ? null : ruleIdCol,
          titleCol, severityCol, compNameCol, compVersionCol, raw);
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
    List<Long> ids = jdbcTemplate.queryForList(
        "SELECT id FROM scan_task WHERE id = ? AND tenant_id = ?", Long.class, scanTaskId, tenantId);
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