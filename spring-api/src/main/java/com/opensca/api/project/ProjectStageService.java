package com.opensca.api.project;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 项目七阶段编排层（P0 骨架，2026-12-18）。
 *
 * <p>把路线图（docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §二）的
 * 七阶段显式实例化到每个项目：建项目自动写入 7 行（阶段 1 自动开始），存量项目经
 * {@link #ensureStages} 惰性补齐。职责切分：
 * <ul>
 *   <li><b>实例化</b>：7 行一条参数化批量 INSERT，幂等键 {@code uk_stage(project_id, stage_no)}
 *       + 先 COUNT 兜底；审计 {@code PROJECT_STAGE_INSTANTIATED}。</li>
 *   <li><b>读取</b>：{@link #listStages} 租户隔离（跨租户按不存在 404），每阶段带防御式
 *       {@code dataSummary}（取数失败/缺数据 → null 字段或 null 摘要，绝不 500）。</li>
 *   <li><b>状态推进</b>（P0 最小集）：PENDING→IN_PROGRESS→COMPLETED 主路径，任意（非终态）
 *       →BLOCKED，BLOCKED→IN_PROGRESS 打回；COMPLETED 为终态；COMPLETED 还要求此前所有
 *       阶段已 COMPLETED（顺序门禁的骨架——数据驱动的准入/准出判定是 P1）。
 *       每次推进审计 {@code PROJECT_STAGE_STATUS_CHANGED}（from/to/stageNo）。</li>
 * </ul>
 *
 * <p>不在此处表达的 P1 内容：阶段门禁自动判定（用扫描/可达性/SBOM/整改数据判准入准出）、
 * 项目状态六态流转、门禁结论字段。
 */
@Service
public class ProjectStageService {

  private static final Logger log = LoggerFactory.getLogger(ProjectStageService.class);

  /** 七阶段固定键（1..7，顺序即推进顺序）。 */
  public static final String[] STAGE_KEYS = {
      "asset_intake", "auto_scan", "dep_governance", "sbom_transparency",
      "risk_grading", "closed_loop", "trusted_verify"};

  /** 七阶段中文名（实例化时写入 stage_name，不依赖前端翻译）。 */
  public static final String[] STAGE_NAMES = {
      "资产接入", "自动化检测", "依赖治理", "SBOM 透明化",
      "风险定级", "闭环处置", "可信验证"};

  /** P0 四态；六态流转与门禁结论是 P1，不在此表达。 */
  public static final String STATUS_PENDING = "PENDING";
  public static final String STATUS_IN_PROGRESS = "IN_PROGRESS";
  public static final String STATUS_COMPLETED = "COMPLETED";
  public static final String STATUS_BLOCKED = "BLOCKED";

  private static final Set<String> STATUSES =
      Set.of(STATUS_PENDING, STATUS_IN_PROGRESS, STATUS_COMPLETED, STATUS_BLOCKED);

  /** 审计动作：实例化。 */
  public static final String ACTION_STAGE_INSTANTIATED = "PROJECT_STAGE_INSTANTIATED";
  /** 审计动作：状态推进（detail 记 from/to/stageNo）。 */
  public static final String ACTION_STAGE_STATUS_CHANGED = "PROJECT_STAGE_STATUS_CHANGED";

  /** 阶段行投影（列表与推进共用同一 SELECT，保证口径一致）。 */
  public record StageRow(int stageNo, String stageKey, String stageName, String status,
      String owner, String note, Instant startedAt, Instant completedAt) {}

  private static final String STAGE_COLUMNS =
      "stage_no, stage_key, stage_name, status, owner, note, started_at, completed_at";

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;

  public ProjectStageService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
  }

  // ── 实例化 ───────────────────────────────────────────────

  /**
   * 幂等实例化七阶段：无行时补齐（阶段 1 自动开始），已有行时什么都不做。
   *
   * <p>建项目时由 {@link ProjectService#createProject} 调用；存量项目由列表端点在
   * 0 行时惰性调用。并发创建撞 {@code uk_stage} 时以已存在行为准（幂等语义），不重试。
   *
   * @param projectId 项目 ID（调用方已保证租户归属）
   */
  public void ensureStages(long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    Integer existing = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM project_stage WHERE project_id = ? AND tenant_id = ?",
        Integer.class, projectId, tenantId);
    if (existing != null && existing > 0) {
      return;
    }

    // 7 行一条参数化批量 INSERT；阶段 1 自动开始（IN_PROGRESS + started_at）
    StringBuilder sql = new StringBuilder(
        "INSERT INTO project_stage (project_id, tenant_id, stage_no, stage_key, stage_name, status, started_at) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?)");
    for (int i = 1; i < STAGE_KEYS.length; i++) {
      sql.append(", (?, ?, ?, ?, ?, ?, ?)");
    }
    List<Object> args = new ArrayList<>(STAGE_KEYS.length * 7);
    for (int i = 0; i < STAGE_KEYS.length; i++) {
      boolean first = i == 0;
      args.add(projectId);
      args.add(tenantId);
      args.add(i + 1);
      args.add(STAGE_KEYS[i]);
      args.add(STAGE_NAMES[i]);
      args.add(first ? STATUS_IN_PROGRESS : STATUS_PENDING);
      args.add(first ? Timestamp.from(Instant.now()) : null);
    }
    jdbcTemplate.update(sql.toString(), args.toArray());

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("projectId", projectId);
    detail.put("stageCount", STAGE_KEYS.length);
    detail.put("firstStageStarted", true);
    auditService.record(tenantScope.currentUsername(), ACTION_STAGE_INSTANTIATED,
        "project", String.valueOf(projectId), detail);
  }

  // ── 读取 ─────────────────────────────────────────────────

  /**
   * 七阶段列表 + 项目名 + 每阶段 dataSummary。
   *
   * <p>存量项目 0 行时先 {@link #ensureStages} 补齐再读回。dataSummary 逐阶段独立取数，
   * 单个阶段取数失败只把该阶段的摘要落 null，不影响列表与其余阶段。
   *
   * @throws NotFoundException 项目不存在或不属于当前租户（跨租户 404）
   */
  @Transactional
  public Map<String, Object> listStages(long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    String projectName = requireProjectName(tenantId, projectId);

    List<StageRow> rows = jdbcTemplate.query(
        "SELECT " + STAGE_COLUMNS + " FROM project_stage WHERE project_id = ? AND tenant_id = ? "
            + "ORDER BY stage_no ASC",
        stageRowMapper(), projectId, tenantId);
    if (rows.isEmpty()) {
      // 存量项目（V37 之前建的）：首次查看阶段时补齐
      ensureStages(projectId);
      rows = jdbcTemplate.query(
          "SELECT " + STAGE_COLUMNS + " FROM project_stage WHERE project_id = ? AND tenant_id = ? "
              + "ORDER BY stage_no ASC",
          stageRowMapper(), projectId, tenantId);
    }

    Map<Integer, Map<String, Object>> summaries = new HashMap<>();
    for (StageRow row : rows) {
      summaries.put(row.stageNo(), summarizeStage(row.stageNo(), projectId));
    }

    List<Map<String, Object>> items = new ArrayList<>(rows.size());
    for (StageRow row : rows) {
      items.add(toItem(row, summaries.get(row.stageNo())));
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("projectId", projectId);
    result.put("projectName", projectName);
    result.put("items", items);
    return result;
  }

  private Map<String, Object> toItem(StageRow row, Map<String, Object> dataSummary) {
    Map<String, Object> item = new LinkedHashMap<>();
    item.put("stageNo", row.stageNo());
    item.put("stageKey", row.stageKey());
    item.put("stageName", row.stageName());
    item.put("status", row.status());
    item.put("owner", row.owner());
    item.put("note", row.note());
    item.put("startedAt", row.startedAt());
    item.put("completedAt", row.completedAt());
    item.put("dataSummary", dataSummary);
    return item;
  }

  // ── 状态推进 ─────────────────────────────────────────────

  /**
   * 推进阶段状态（P0 最小状态机）。
   *
   * <p>允许：PENDING→IN_PROGRESS、IN_PROGRESS→COMPLETED、任意非终态→BLOCKED、
   * BLOCKED→IN_PROGRESS；COMPLETED 为终态；不允许回 PENDING。COMPLETED 还要求前序
   * 阶段全部 COMPLETED（顺序门禁骨架）。非法跃迁/顺序不满足 →
   * {@link StateConflictException}（409）；非法状态名 → {@link IllegalArgumentException}（400）。
   *
   * <p>时间戳口径：started_at 只在首次进入 IN_PROGRESS 时写（BLOCKED→IN_PROGRESS 且从未
   * 开始过也计首次）；completed_at 只在进入 COMPLETED 时写。owner/note 传值则覆盖，
   * 不传（null/空白）保留原值。每次推进写审计。
   */
  @Transactional
  public Map<String, Object> changeStatus(long projectId, int stageNo,
      ProjectStageController.StatusChangeRequest request) {
    // 廉价校验前置：非法状态名不查库直接 400
    String target = normalizeStatus(request.status());
    Long tenantId = tenantScope.requireTenantId();
    requireProjectName(tenantId, projectId);

    List<StageRow> found = jdbcTemplate.query(
        "SELECT " + STAGE_COLUMNS + " FROM project_stage "
            + "WHERE project_id = ? AND stage_no = ? AND tenant_id = ?",
        stageRowMapper(), projectId, stageNo, tenantId);
    if (found.isEmpty()) {
      throw new NotFoundException("阶段不存在: project " + projectId + " stageNo " + stageNo);
    }
    StageRow row = found.get(0);
    String current = normalizeExistingStatus(row.status());

    validateTransition(current, target, stageNo, projectId);

    Instant now = Instant.now();
    Instant startedAt = row.startedAt() != null
        ? row.startedAt()
        : (STATUS_IN_PROGRESS.equals(target) ? now : null);
    Instant completedAt = STATUS_COMPLETED.equals(target) ? now : null;
    String owner = request.owner() != null && !request.owner().isBlank()
        ? normalizeOwner(request.owner())
        : row.owner();
    String note = request.note() != null && !request.note().isBlank()
        ? normalizeNote(request.note())
        : row.note();

    jdbcTemplate.update(
        """
        UPDATE project_stage
           SET status = ?, owner = ?, note = ?, started_at = ?, completed_at = ?
         WHERE project_id = ? AND stage_no = ? AND tenant_id = ?
        """,
        target, owner, note,
        startedAt == null ? null : Timestamp.from(startedAt),
        completedAt == null ? null : Timestamp.from(completedAt),
        projectId, stageNo, tenantId);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("projectId", projectId);
    detail.put("stageNo", stageNo);
    detail.put("stageKey", row.stageKey());
    detail.put("stageName", row.stageName());
    detail.put("fromStatus", current);
    detail.put("toStatus", target);
    detail.put("owner", owner);
    detail.put("note", note);
    auditService.record(tenantScope.currentUsername(), ACTION_STAGE_STATUS_CHANGED,
        "project_stage", String.valueOf(projectId), detail);

    return toItem(new StageRow(stageNo, row.stageKey(), row.stageName(), target, owner, note,
        startedAt, completedAt), null);
  }

  /**
   * 跃迁合法性（P0）。顺序门禁只检查「前序是否全部 COMPLETED」——是否满足数据驱动的
   * 准出条件（扫描完成、可达性明确等）由 P1 的阶段门禁判定补上。
   */
  private void validateTransition(String current, String target, int stageNo, long projectId) {
    if (current.equals(target)) {
      throw new StateConflictException(
          "阶段 " + stageNo + " 已是 " + current + "，无需重复推进");
    }
    if (STATUS_COMPLETED.equals(current)) {
      throw new StateConflictException(
          "阶段 " + stageNo + " 已 COMPLETED（终态），不能再变更为 " + target);
    }
    if (STATUS_PENDING.equals(target)) {
      throw new StateConflictException(
          "阶段状态不允许从 " + current + " 回退到 PENDING（P0 不提供回退）");
    }
    if (STATUS_COMPLETED.equals(target)) {
      if (!STATUS_IN_PROGRESS.equals(current)) {
        throw new StateConflictException(
            "阶段状态不允许从 " + current + " 直接 COMPLETED（主路径 " + STATUS_PENDING
                + "→" + STATUS_IN_PROGRESS + "→" + STATUS_COMPLETED + "）");
      }
      int completedBefore = jdbcTemplate.queryForObject(
          "SELECT COUNT(*) FROM project_stage "
              + "WHERE project_id = ? AND tenant_id = ? AND stage_no < ? AND status = 'COMPLETED'",
          Integer.class, projectId, tenantScope.requireTenantId(), stageNo);
      if (completedBefore < stageNo - 1) {
        throw new StateConflictException("阶段 " + stageNo + " 不能 COMPLETED：前序阶段未全部 "
            + "COMPLETED（" + (stageNo - 1) + " 个前序中仅 " + completedBefore + " 个已完成）。"
            + "按顺序推进；数据驱动的门禁判定将在 P1 加入");
      }
    }
    // target=IN_PROGRESS：来自 PENDING/BLOCKED 均允许；target=BLOCKED：任意非终态允许
  }

  // ── dataSummary（防御式取数，一次一查） ──────────────────

  /**
   * 按阶段号取数摘要。七个查询彼此独立、每阶段一条；任何失败（表缺列、空数据、异常）
   * 都折叠为 null——时间线的价值在于「永远能打开」，不在于某个计数必须非空。
   */
  private Map<String, Object> summarizeStage(int stageNo, long projectId) {
    try {
      return switch (stageNo) {
        case 1 -> summarizeAssetIntake(projectId);
        case 2 -> summarizeAutoScan(projectId);
        case 3 -> summarizeDepGovernance(projectId);
        case 4 -> summarizeSbomTransparency(projectId);
        case 5 -> summarizeRiskGrading(projectId);
        case 6 -> summarizeClosedLoop(projectId);
        case 7 -> summarizeTrustedVerify();
        default -> null;
      };
    } catch (RuntimeException ex) {
      // 防御口径：摘要取数绝不拖垮列表。记录日志便于排障，但对外只表现为「暂无数据」。
      log.warn("阶段 dataSummary 取数失败（降级为 null）: projectId={} stageNo={}",
          projectId, stageNo, ex);
      return null;
    }
  }

  /** 阶段 1 资产接入：资产数。 */
  private Map<String, Object> summarizeAssetIntake(long projectId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM asset WHERE project_id = ?", Integer.class, projectId);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("assetCount", count == null ? 0 : count);
    return summary;
  }

  /** 阶段 2 自动化检测：最近一次扫描任务状态 + 发现总数。 */
  private Map<String, Object> summarizeAutoScan(long projectId) {
    Map<String, Object> summary = new LinkedHashMap<>();
    try {
      Map<String, Object> scan = jdbcTemplate.queryForMap(
          "SELECT id, status FROM scan_task WHERE project_id = ? ORDER BY id DESC LIMIT 1",
          projectId);
      summary.put("latestScanTaskId", scan.get("id"));
      summary.put("latestScanStatus", scan.get("status"));
    } catch (EmptyResultDataAccessException noScan) {
      summary.put("latestScanTaskId", null);
      summary.put("latestScanStatus", null);
    }
    Integer findings = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM finding WHERE project_id = ?", Integer.class, projectId);
    summary.put("findingCount", findings == null ? 0 : findings);
    return summary;
  }

  /**
   * 阶段 3 依赖治理：可达性数据计数。
   *
   * <p>口径：finding.source 生成列（raw_json.extra_data.source，V18）——DepReach 引擎写
   * {@code source='depreach'}，OSV-Scanner 的 is_called 结论也落 reachability 但 source 归
   * osvscanner。P0 取 depreach 来源的发现数作为「可达性数据存在性」的轻量口径。
   */
  private Map<String, Object> summarizeDepGovernance(long projectId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM finding WHERE project_id = ? AND source = 'depreach'",
        Integer.class, projectId);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("reachabilityFindingCount", count == null ? 0 : count);
    return summary;
  }

  /** 阶段 4 SBOM 透明化：SBOM 记录数。 */
  private Map<String, Object> summarizeSbomTransparency(long projectId) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sbom_record WHERE project_id = ?", Integer.class, projectId);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("sbomCount", count == null ? 0 : count);
    return summary;
  }

  /** 阶段 5 风险定级：项目口径的最近报告 id + 报告数（报告经 scan_task 归属项目）。 */
  private Map<String, Object> summarizeRiskGrading(long projectId) {
    Map<String, Object> row = jdbcTemplate.queryForMap(
        """
        SELECT (SELECT r.id FROM report r
                 WHERE r.scan_task_id IN (SELECT st.id FROM scan_task st WHERE st.project_id = ?)
                 ORDER BY r.id DESC LIMIT 1) AS id,
               (SELECT COUNT(*) FROM report r2
                 WHERE r2.scan_task_id IN (SELECT st2.id FROM scan_task st2 WHERE st2.project_id = ?)) AS report_count
        """,
        projectId, projectId);
    Map<String, Object> summary = new LinkedHashMap<>();
    Object id = row.get("id");
    Object count = row.get("report_count");
    summary.put("latestReportId", id == null ? null : ((Number) id).longValue());
    summary.put("reportCount", count == null ? 0 : ((Number) count).intValue());
    return summary;
  }

  /** 阶段 6 闭环处置：整改计划 open/done 计数 + 复测次数。 */
  private Map<String, Object> summarizeClosedLoop(long projectId) {
    Map<String, Object> plans = jdbcTemplate.queryForMap(
        """
        SELECT COALESCE(SUM(CASE WHEN status IN ('OPEN', 'IN_PROGRESS') THEN 1 ELSE 0 END), 0) AS open_count,
               COALESCE(SUM(CASE WHEN status IN ('DONE', 'VERIFIED', 'CLOSED') THEN 1 ELSE 0 END), 0) AS done_count
        FROM remediation_plan WHERE project_id = ?
        """,
        projectId);
    Integer retests = jdbcTemplate.queryForObject(
        """
        SELECT COUNT(*) FROM finding_retest fr
          JOIN finding f ON f.id = fr.finding_id
         WHERE f.project_id = ?
        """,
        Integer.class, projectId);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("planOpenCount", intOf(plans.get("open_count")));
    summary.put("planDoneCount", intOf(plans.get("done_count")));
    summary.put("retestCount", retests == null ? 0 : retests);
    return summary;
  }

  /**
   * 阶段 7 可信验证：制品 SHA-256 哈希留档。
   *
   * <p><b>降级口径（路线图 §五）</b>：P0 时点平台还没有「上传制品 SHA-256 留档」的存储列
   * （checklist_evidence.checksum 是证据文件的，不是制品的）——这里如实返回
   * {@code artifactSha256=null, artifactSha256Available=false} 并注明，绝不伪造哈希。
   * 哈希计算与留档是后续切片的工作；密码学验签（cosign/SLSA L3）按路线图明确不做。
   */
  private Map<String, Object> summarizeTrustedVerify() {
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("artifactSha256", null);
    summary.put("artifactSha256Available", false);
    summary.put("note", "制品 SHA-256 哈希留档能力尚未上线（P0 不建哈希），如实标注为 null");
    return summary;
  }

  private static int intOf(Object value) {
    return value == null ? 0 : ((Number) value).intValue();
  }

  // ── 归属校验与映射 ───────────────────────────────────────

  /** 项目租户归属校验：跨租户按不存在 404（与 RemediationPlanService 同口径）。 */
  private String requireProjectName(Long tenantId, long projectId) {
    List<String> names = jdbcTemplate.query(
        "SELECT name FROM project WHERE id = ? AND tenant_id = ?",
        (rs, rowNum) -> rs.getString(1), projectId, tenantId);
    if (names.isEmpty()) {
      throw new NotFoundException("项目不存在或不属于当前租户: " + projectId);
    }
    return names.get(0);
  }

  static String normalizeStatus(String raw) {
    String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new IllegalArgumentException(
          "阶段状态不合法: " + raw + "（允许值: PENDING/IN_PROGRESS/COMPLETED/BLOCKED）");
    }
    return value;
  }

  private static String normalizeExistingStatus(String status) {
    String value = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
    if (!STATUSES.contains(value)) {
      throw new StateConflictException("阶段当前状态不合法: " + status);
    }
    return value;
  }

  private static String normalizeOwner(String raw) {
    String owner = raw.trim();
    if (owner.length() > 120) {
      throw new IllegalArgumentException("阶段负责人过长（上限 120 字符）");
    }
    return owner;
  }

  private static String normalizeNote(String raw) {
    String note = raw.trim();
    if (note.length() > 500) {
      throw new IllegalArgumentException("阶段备注过长（上限 500 字符）");
    }
    return note;
  }

  private RowMapper<StageRow> stageRowMapper() {
    return (rs, rowNum) -> new StageRow(
        rs.getInt("stage_no"),
        rs.getString("stage_key"),
        rs.getString("stage_name"),
        rs.getString("status"),
        rs.getString("owner"),
        rs.getString("note"),
        instant(rs, "started_at"),
        instant(rs, "completed_at"));
  }

  private Instant instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}
