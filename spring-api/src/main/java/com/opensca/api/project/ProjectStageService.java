package com.opensca.api.project;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.GateRejectedException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.TenantContext;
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
 * 项目七阶段编排层（P1：阶段门禁数据驱动判定 + 回环记录，2026-12-18）。
 *
 * <p>把路线图（docs/superpowers/specs/2026-12-18-roadmap-final-no-third-party.md §二）的
 * 七阶段显式实例化到每个项目：建项目自动写入 7 行（阶段 1 自动开始），存量项目经
 * {@link #ensureStages} 惰性补齐。职责切分：
 * <ul>
 *   <li><b>实例化</b>：7 行一条参数化批量 INSERT，幂等键 {@code uk_stage(project_id, stage_no)}
 *       + 先 COUNT 兜底；审计 {@code PROJECT_STAGE_INSTANTIATED}。</li>
 *   <li><b>读取</b>：{@link #listStages} 租户隔离（跨租户按不存在 404），每阶段带防御式
 *       {@code dataSummary}（取数失败/缺数据 → null 字段或 null 摘要，绝不 500）；
 *       P1 起对 COMPLETED 的阶段 2/3/4 派生只读 {@code reopened} 回环标记
 *       （关闭后有更新扫描任务 → true + reopenReason，不改落库状态）。</li>
 *   <li><b>状态推进</b>：PENDING→IN_PROGRESS→COMPLETED 主路径，任意（非终态）
 *       →BLOCKED，BLOCKED→IN_PROGRESS 打回；COMPLETED 为终态。两道门禁叠加：
 *       ① P0 顺序门禁（前序阶段全部 COMPLETED）；② P1 数据门禁——目标阶段自身的
 *       准出条件从真实数据判定（{@link #evaluateCompletionGate}），未满足抛
 *       {@code GateRejectedException}（409 + 全量失败规则列表，不只第一条）。
 *       每次推进审计 {@code PROJECT_STAGE_STATUS_CHANGED}；通过时门禁结论随 note
 *       留痕进审计 detail，拒绝时由控制器经 {@link #recordGateRejection} 补记
 *       （主事务已回滚，不能靠同一事务留痕）。</li>
 * </ul>
 *
 * <p>项目状态六态流转（草稿/进行中/待整改/待验证/已闭环/已归档）在 ProjectService，
 * 不在此处表达。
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
  /** 审计动作：门禁拒绝留痕（独立于推进审计——主事务已回滚，单独补记）。 */
  public static final String ACTION_STAGE_GATE_REJECTED = "PROJECT_STAGE_GATE_REJECTED";

  /** 阶段行投影（列表与推进共用同一 SELECT，保证口径一致）。 */
  public record StageRow(int stageNo, String stageKey, String stageName, String status,
      String owner, String note, Instant startedAt, Instant completedAt) {}

  private static final String STAGE_COLUMNS =
      "stage_no, stage_key, stage_name, status, owner, note, started_at, completed_at";

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  /** 制品哈希惰性补算（阶段 7 门禁专用）；P0 三参构造器传 null，门禁按缺失口径失败。 */
  private final ArtifactHashResolver artifactHashResolver;
  /** 跨阶段证据自动采集（P2-a）；P0/P1 双参构造器传 null，COMPLETED 转换不采证。 */
  private final ProjectStageEvidenceService evidenceService;

  /** P0 兼容构造：无哈希解析器、无证据自动采集。 */
  public ProjectStageService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService) {
    this(jdbcTemplate, tenantScope, auditService, null, null);
  }

  /** P1 兼容构造：有哈希解析器、无证据自动采集。 */
  public ProjectStageService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService, ArtifactHashResolver artifactHashResolver) {
    this(jdbcTemplate, tenantScope, auditService, artifactHashResolver, null);
  }

  /** P2 完整构造：装配制品哈希补算与证据自动采集（多构造器时显式 @Autowired）。 */
  @org.springframework.beans.factory.annotation.Autowired
  public ProjectStageService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
      AuditService auditService, ArtifactHashResolver artifactHashResolver,
      ProjectStageEvidenceService evidenceService) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.artifactHashResolver = artifactHashResolver;
    this.evidenceService = evidenceService;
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
      Map<String, Object> item = toItem(row, summaries.get(row.stageNo()));
      // 回环记录（P1，只读派生）：COMPLETED 阶段关闭后发生更新的扫描 → reopened 标记。
      // 不改落库状态（P0 的 COMPLETED 语义不变），flag 只是「回环发生了」的信息展示。
      item.put("reopened", deriveReopened(row, projectId));
      item.put("reopenReason", deriveReopenReason(row, projectId));
      items.add(item);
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

  // ── 回环记录（只读派生，P1） ─────────────────────────────

  /**
   * COMPLETED 阶段 2/3/4 关闭后是否有更新的扫描任务（created_at > completed_at）。
   *
   * <p>复测/重扫回环已经存在（finding_retest 即平台的重扫闭环）；本方法把回环在阶段层
   * 变为可见：阶段关了之后又跑了一次扫描，说明该阶段的「完成」建立在旧数据上。
   * 只做信息展示——不自动回写阶段状态（P0 语义不变），探测失败降级 false 不拖垮列表。
   *
   * <p>只针对阶段 2/3/4（自动化检测/依赖治理/SBOM）：它们的完成以扫描结果为依据，
   * 重扫才构成「数据比阶段结论新」；阶段 1/5/6/7 的完成依据不是扫描任务本身。
   */
  private boolean deriveReopened(StageRow row, long projectId) {
    if (!STATUS_COMPLETED.equals(row.status())
        || row.completedAt() == null
        || (row.stageNo() != 2 && row.stageNo() != 3 && row.stageNo() != 4)) {
      return false;
    }
    try {
      List<Long> newer = jdbcTemplate.query(
          """
          SELECT id FROM scan_task
          WHERE project_id = ? AND created_at > ?
          ORDER BY id DESC LIMIT 1
          """,
          (rs, rowNum) -> rs.getLong(1), projectId, Timestamp.from(row.completedAt()));
      return !newer.isEmpty();
    } catch (RuntimeException ex) {
      log.warn("回环探测失败（降级为未回环）: projectId={} stageNo={}", projectId, row.stageNo(), ex);
      return false;
    }
  }

  /**
   * 回环原因：能查到完成时点之后的 RETEST_RESOLVED 审计（该项目的 finding 复测收口）
   * 就归因复测回环；查不到但确有更新扫描时给通用文案。
   */
  private String deriveReopenReason(StageRow row, long projectId) {
    if (!deriveReopened(row, projectId)) {
      return null;
    }
    try {
      List<Long> audits = jdbcTemplate.query(
          """
          SELECT a.id FROM audit_log a
          WHERE a.action = 'RETEST_RESOLVED' AND a.created_at > ?
            AND a.target_id IN (SELECT CAST(id AS CHAR) FROM finding WHERE project_id = ?)
          LIMIT 1
          """,
          (rs, rowNum) -> rs.getLong(1), Timestamp.from(row.completedAt()), projectId);
      if (!audits.isEmpty()) {
        return "检测到复测回环（RETEST_RESOLVED）";
      }
    } catch (RuntimeException ex) {
      log.warn("回环原因归因失败（用通用文案）: projectId={} stageNo={}", projectId, row.stageNo(), ex);
    }
    return "检测到更新的扫描任务";
  }

  // ── 状态推进 ─────────────────────────────────────────────

  /**
   * 推进阶段状态（P0 最小状态机 + P1 数据门禁）。
   *
   * <p>允许：PENDING→IN_PROGRESS、IN_PROGRESS→COMPLETED、任意非终态→BLOCKED、
   * BLOCKED→IN_PROGRESS；COMPLETED 为终态；不允许回 PENDING。COMPLETED 要求两道门禁
   * 全过：① 前序阶段全部 COMPLETED（P0 顺序门禁骨架）；② 目标阶段自身的准出条件从
   * 真实数据判定（{@link #evaluateCompletionGate}）。任一不过 →
   * {@link StateConflictException} / {@code GateRejectedException}（409，可读文案；
   * 门禁 409 的 body 带全量失败规则列表）；非法状态名 →
   * {@link IllegalArgumentException}（400）。
   *
   * <p>时间戳口径：started_at 只在首次进入 IN_PROGRESS 时写（BLOCKED→IN_PROGRESS 且从未
   * 开始过也计首次）；completed_at 只在进入 COMPLETED 时写。owner/note 传值则覆盖，
   * 不传（null/空白）保留原值。COMPLETED 时门禁结论追加进 note 留痕（{@code 门禁通过
   * <UTC时间>}）；每次推进写审计（detail 带 gate 结论）。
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

    // P1 数据门禁：只在进入 COMPLETED 时判定（P0 顺序门禁已在 validateTransition 内）
    Map<String, Object> gate = null;
    if (STATUS_COMPLETED.equals(target)) {
      gate = evaluateCompletionGate(stageNo, projectId);
      if (!Boolean.TRUE.equals(gate.get("passed"))) {
        List<Map<String, Object>> failures = gateFailures(gate);
        throw new GateRejectedException(buildGateMessage(stageNo, failures), failures);
      }
    }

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
    // 门禁结论随 note 留痕（P1）：通过时追加「门禁通过 <UTC>」，同一事务写入，
    // 拒绝走不到这里（由控制器经 recordGateRejection 补记，见方法注释）。
    if (gate != null) {
      note = appendGateToNote(note, true, List.of(), now);
    }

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
    if (gate != null) {
      detail.put("gate", gate);
    }
    auditService.record(tenantScope.currentUsername(), ACTION_STAGE_STATUS_CHANGED,
        "project_stage", String.valueOf(projectId), detail);

    // P2-a 自动采证（best-effort）：阶段 COMPLETED 时把该阶段 dataSummary 对应的产物登记为
    // 证据（如阶段 2 完成 → 最近扫描的 result_object_key 登记 scan_result）。失败只记日志，
    // 绝不把已成功的推进变成 500（采证是附加信息，不在推进事务的关键路径上）。
    if (STATUS_COMPLETED.equals(target) && evidenceService != null) {
      try {
        evidenceService.collectAutoEvidence(projectId, stageNo);
      } catch (RuntimeException ex) {
        log.warn("阶段证据自动采集异常（不阻断推进）: projectId={} stageNo={}",
            projectId, stageNo, ex);
      }
    }

    return toItem(new StageRow(stageNo, row.stageKey(), row.stageName(), target, owner, note,
        startedAt, completedAt), null);
  }

  /**
   * 门禁拒绝留痕（独立调用，非主事务）：推进事务因 409 回滚，note 标记与审计在这里补记。
   *
   * <p>为什么不在 changeStatus 里写：同一事务里先抛异常后写留痕不可能——回滚会连带把
   * 留痕也吞掉。控制器 catch {@code GateRejectedException} 后调本方法；本方法自身
   * 吞掉方法体内抛出的异常（留痕失败只记 warn，一般不把可读的 409 变成 500；
   * commit 边界的窄例外见下方「异常口径如实化」）。
   *
   * <p><b>REQUIRES_NEW（Task 4 评审 C1，2026-12-19）：</b>留痕必须独立提交。调用方除了
   * 无事务的控制器端点，还有 CopilotActionService.confirm（{@code @Transactional}）——
   * stage.transition 执行器里的 {@code changeStatus} 以 REQUIRED 加入 confirm 的事务，
   * 门禁异常已把它标记 rollback-only；若留痕跟着这条事务走，confirm 整体回滚时
   * note 标记与 {@code PROJECT_STAGE_GATE_REJECTED} 审计会一起丢失。REQUIRES_NEW 挂起
   * 外层事务、把留痕放进自己的事务先提交；随后执行器再抛 StateConflictException 时
   * confirm 的事务照常回滚，留痕已落库。
   *
   * <p>异常口径如实化（Task 4 复审 R1，2026-12-19）：正常失败（留痕的 update 失败）被方法体
   * catch 吞掉、409 保持可读；极窄边界（audit 写失败）会在 commit 边界抛
   * {@code UnexpectedRollbackException} 冒泡——调用点若在 confirm 事务内，409 降级 500
   * （无数据损坏）。真库行为已于 2026-12-19 e2e 实证：阶段 4 SBOM 门禁拒绝后
   * PROJECT_STAGE_GATE_REJECTED 审计与 note 留痕落库、阶段状态未变、提案保持 PENDING；
   * 自动化集成用例见 StageGateRejectionIntegrationTest（真 MySQL + 真事务）。
   */
  @Transactional(propagation = org.springframework.transaction.annotation.Propagation.REQUIRES_NEW)
  public void recordGateRejection(long projectId, int stageNo,
      List<Map<String, Object>> failures) {
    try {
      jdbcTemplate.update(
          """
          UPDATE project_stage
             SET note = CONCAT(COALESCE(note, ''), ?)
           WHERE project_id = ? AND stage_no = ? AND tenant_id = ?
          """,
          appendGateToNote(null, false, failures, Instant.now()),
          projectId, stageNo, tenantScope.requireTenantId());
      Map<String, Object> detail = new LinkedHashMap<>();
      detail.put("projectId", projectId);
      detail.put("stageNo", stageNo);
      detail.put("failures", failures == null ? List.of() : failures);
      auditService.record(tenantScope.currentUsername(), ACTION_STAGE_GATE_REJECTED,
          "project_stage", String.valueOf(projectId), detail);
    } catch (RuntimeException ex) {
      log.warn("门禁拒绝留痕失败（不影响 409 响应）: projectId={} stageNo={}",
          projectId, stageNo, ex);
    }
  }

  /** note 留痕口径：通过/拒绝都带 UTC 时间戳，拒绝额外列出失败规则消息。 */
  private static String appendGateToNote(String base, boolean passed,
      List<Map<String, Object>> failures, Instant at) {
    StringBuilder sb = new StringBuilder(base == null || base.isBlank() ? "" : base.trim());
    sb.append(sb.isEmpty() ? "" : "；");
    sb.append(passed ? "门禁通过 " : "门禁未过 ").append(at.toString());
    if (!passed) {
      for (Map<String, Object> failure : failures) {
        sb.append("｜").append(failure.get("message"));
      }
    }
    return sb.toString();
  }

  private static String buildGateMessage(int stageNo, List<Map<String, Object>> failures) {
    StringBuilder sb = new StringBuilder("阶段 ").append(stageNo).append(" 准出条件未通过：");
    for (Map<String, Object> failure : failures) {
      sb.append("「").append(failure.get("message")).append("」");
    }
    return sb.toString();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> gateFailures(Map<String, Object> gate) {
    Object value = gate.get("failures");
    return value instanceof List ? (List<Map<String, Object>>) value : List.of();
  }

  /**
   * 阶段准出条件判定（P1，数据驱动）：按阶段号用现有数据回答「这个阶段能不能 COMPLETED」。
   *
   * <p>口径与 {@code dataSummary} 同源（同一批表，不引入新数据源）：
   * <ol>
   *   <li>1 资产接入：资产 ≥1 或扫描任务 ≥1（制品即资产来源）。</li>
   *   <li>2 自动化检测：存在至少一次 COMPLETED 扫描（0 发现也过——完成以「跑过且收口」为准）。</li>
   *   <li>3 依赖治理：存在 COMPLETED 扫描即可判定；<b>不强制</b> depreach 发现数
   *       （可达性仅 Java/JS/Python 引擎提供，其它语言无结论，如实口径）。</li>
   *   <li>4 SBOM 透明化：SBOM 记录 ≥1。</li>
   *   <li>5 风险定级：项目口径的报告 ≥1。</li>
   *   <li>6 闭环处置：无强制数据条件（整改计划可选）；有 OPEN 的 critical/high 发现且
   *       无对应处置计划才拦（规则口径：该类发现未进入整改闭环）。</li>
   *   <li>7 可信验证：最近上传制品任务的 SHA-256 已留档；缺失时先惰性补算
   *       （{@link ArtifactHashResolver}，单对象流式哈希），补不出给可读文案。</li>
   * </ol>
   *
   * @return {@code {passed: boolean, failures: [{rule, message}]}}——全部失败规则一次给出
   */
  public Map<String, Object> evaluateCompletionGate(int stageNo, long projectId) {
    List<Map<String, Object>> failures = new ArrayList<>();
    try {
      switch (stageNo) {
        case 1 -> gateAssetIntake(projectId, failures);
        case 2 -> gateAutoScan(projectId, failures);
        case 3 -> gateDepGovernance(projectId, failures);
        case 4 -> gateSbomTransparency(projectId, failures);
        case 5 -> gateRiskGrading(projectId, failures);
        case 6 -> gateClosedLoop(projectId, failures);
        case 7 -> gateTrustedVerify(projectId, failures);
        default -> { /* 未知阶段号：不设数据门禁（阶段号合法性由调用方先行校验） */ }
      }
    } catch (RuntimeException ex) {
      // fail-closed：门禁取数失败不能静默放行（那等于没有门禁）；
      // 折叠为统一失败规则，重试通常可恢复。
      log.warn("门禁取数失败（fail-closed）: projectId={} stageNo={}", projectId, stageNo, ex);
      failures.clear();
      failures.add(Map.of("rule", "gate_evaluation_failed",
          "message", "门禁数据评估失败，请稍后重试"));
    }
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("passed", failures.isEmpty());
    result.put("failures", failures);
    return result;
  }

  /** 阶段 1：资产 ≥1 或扫描 ≥1（制品即资产来源）。 */
  private void gateAssetIntake(long projectId, List<Map<String, Object>> failures) {
    Integer assetCount = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM asset WHERE project_id = ?", Integer.class, projectId);
    Integer scanCount = assetCount != null && assetCount > 0 ? 0 : jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM scan_task WHERE project_id = ?", Integer.class, projectId);
    if ((assetCount == null || assetCount == 0) && (scanCount == null || scanCount == 0)) {
      failures.add(Map.of("rule", "asset_intake_no_data",
          "message", "资产接入未完成：项目下无资产/扫描记录"));
    }
  }

  /** 阶段 2/3 共用：存在至少一次 COMPLETED 扫描（0 发现也过）。 */
  private void requireCompletedScan(long projectId, String rule, String message,
      List<Map<String, Object>> failures) {
    Integer completed = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM scan_task WHERE project_id = ? AND status = 'COMPLETED'",
        Integer.class, projectId);
    if (completed == null || completed == 0) {
      failures.add(Map.of("rule", rule, "message", message));
    }
  }

  /** 阶段 2：有 COMPLETED 扫描即过（0 发现也算完成）。 */
  private void gateAutoScan(long projectId, List<Map<String, Object>> failures) {
    requireCompletedScan(projectId, "auto_scan_no_completed_scan",
        "自动化检测未完成：尚无已完成的扫描任务", failures);
  }

  /**
   * 阶段 3：有 COMPLETED 扫描即过——不强制 depreach 发现数（可达性结论只有
   * Java/JS/Python 引擎产出，其它语言无结论，如实口径不伪造）。
   */
  private void gateDepGovernance(long projectId, List<Map<String, Object>> failures) {
    requireCompletedScan(projectId, "dep_governance_no_scan",
        "依赖治理未完成：尚无扫描结果可判定", failures);
  }

  /** 阶段 4：SBOM 记录 ≥1。 */
  private void gateSbomTransparency(long projectId, List<Map<String, Object>> failures) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sbom_record WHERE project_id = ?", Integer.class, projectId);
    if (count == null || count == 0) {
      failures.add(Map.of("rule", "sbom_transparency_no_sbom",
          "message", "透明化未完成：尚未生成 SBOM"));
    }
  }

  /** 阶段 5：项目口径的报告 ≥1（报告经 scan_task 归属项目，与 dataSummary 同链）。 */
  private void gateRiskGrading(long projectId, List<Map<String, Object>> failures) {
    Integer count = jdbcTemplate.queryForObject(
        """
        SELECT COUNT(*) FROM report r
         WHERE r.scan_task_id IN (SELECT st.id FROM scan_task st WHERE st.project_id = ?)
        """,
        Integer.class, projectId);
    if (count == null || count == 0) {
      failures.add(Map.of("rule", "risk_grading_no_report",
          "message", "风险定级未完成：尚未生成风险报告"));
    }
  }

  /**
   * 阶段 6：默认放行（整改计划可选——无发现的项自然闭环）；
   * 存在 OPEN 的 critical/high 发现且无对应处置计划才拦。
   *
   * <p>P3（2026-12-19）例外联动：被 ACTIVE 且未过期（{@code valid_until >= CURRENT_DATE}）
   * 例外覆盖的高危发现不计入「未闭环」——发现级（{@code finding_id = f.id}）豁免该发现；
   * 项目级（{@code finding_id IS NULL} 且 {@code risk_level = severity}）豁免该项目该严重度的
   * 发现。EXPIRED / REVOKED / 已过期 ACTIVE 不豁免；剩余未处置数为 0 → 门禁放行。
   */
  private void gateClosedLoop(long projectId, List<Map<String, Object>> failures) {
    Integer unhandled = jdbcTemplate.queryForObject(
        """
        SELECT COUNT(*) FROM finding f
         WHERE f.project_id = ?
           AND LOWER(f.severity) IN ('critical', 'high')
           AND LOWER(f.status) NOT IN
               ('fixed', 'false_positive', 'wont_fix', 'closed', 'accepted', 'resolved')
           AND NOT EXISTS (SELECT 1 FROM remediation_plan rp WHERE rp.finding_id = f.id)
           AND NOT EXISTS (
             SELECT 1 FROM project_exception_approval exc
              WHERE exc.project_id = f.project_id
                AND exc.status = 'ACTIVE'
                AND exc.valid_until >= CURRENT_DATE
                AND (exc.finding_id = f.id
                     OR (exc.finding_id IS NULL
                         AND LOWER(exc.risk_level) = LOWER(f.severity)))
           )
        """,
        Integer.class, projectId);
    if (unhandled != null && unhandled > 0) {
      failures.add(Map.of("rule", "closed_loop_unhandled_high_risk",
          "message", "存在高危未闭环发现且无处置计划"));
    }
  }

  /**
   * 阶段 7：最近上传制品任务的 SHA-256 已留档即过；缺失（历史行）先惰性补算一次
   * （单对象流式哈希，{@link ArtifactHashResolver}），补不出给可读文案；无上传制品
   * 任务给「尚无上传制品的扫描任务」。
   */
  private void gateTrustedVerify(long projectId, List<Map<String, Object>> failures) {
    Long latest = latestArtifactScanTaskId(projectId);
    if (latest == null) {
      failures.add(Map.of("rule", "trusted_verify_no_scan",
          "message", "可信验证未完成：尚无上传制品的扫描任务"));
      return;
    }
    String sha = artifactSha256Of(latest);
    if (sha != null && !sha.isBlank()) {
      return;
    }
    sha = artifactHashResolver == null ? null : artifactHashResolver.ensureSha256(latest);
    if (sha == null || sha.isBlank()) {
      failures.add(Map.of("rule", "trusted_verify_no_artifact_hash",
          "message", "制品哈希未留档，请重新上传制品或等待补算"));
    }
  }

  /** 指定任务的留档哈希（行缺失/列为 null 都返回 null）。 */
  private String artifactSha256Of(long scanTaskId) {
    try {
      Map<String, Object> task = jdbcTemplate.queryForMap(
          "SELECT artifact_sha256 FROM scan_task WHERE id = ?", scanTaskId);
      Object sha = task.get("artifact_sha256");
      return sha == null ? null : String.valueOf(sha);
    } catch (EmptyResultDataAccessException missingRow) {
      return null;
    }
  }

  /** 最近一次「上传制品」扫描任务 ID（uploads/ 前缀；repo 扫描无制品不算）。 */
  private Long latestArtifactScanTaskId(long projectId) {
    try {
      Map<String, Object> task = jdbcTemplate.queryForMap(
          """
          SELECT id FROM scan_task
           WHERE project_id = ? AND input_object_key LIKE 'uploads/%'
           ORDER BY id DESC LIMIT 1
          """,
          projectId);
      Object id = task.get("id");
      return id instanceof Number number ? number.longValue() : null;
    } catch (EmptyResultDataAccessException noArtifactTask) {
      return null;
    }
  }

  /**
   * 跃迁合法性（P0）。顺序门禁只检查「前序是否全部 COMPLETED」——是否满足数据驱动的
   * 准出条件（扫描完成、可达性明确等）由 P1 的阶段门禁判定补上。
   * Copilot 提案侧预检复用（2026-12-19 阶段编排助手）：stage.transition 提案产出前用
   * 同一规则挡「跳步/回退/重复推进」，不复制规则；确认执行时 {@code changeStatus} 内
   * 仍是这一道校验，AI 无法绕过。
   */
  public void validateTransition(String current, String target, int stageNo, long projectId) {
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
        case 7 -> summarizeTrustedVerify(projectId);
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
   * 阶段 7 可信验证：最近一次上传制品扫描任务的 SHA-256 留档（V38）。
   *
   * <p><b>P1 口径</b>：读最近一次 uploads/ 任务的 {@code scan_task.artifact_sha256}
   * （上传/登记时点由 ScanService 计算）。哈希已留档 → 展示前 16 位；缺失（历史行）
   * → {@code artifactSha256=null, artifactSha256Available=false} + 可读说明
   * （用户重新上传制品或由门禁惰性补算 {@code ensureArtifactSha256}）；repo 扫描
   * 与无扫描 → null + 无任务口径。绝不伪造哈希；密码学验签（cosign/SLSA L3）
   * 按路线图明确不做。
   */
  private Map<String, Object> summarizeTrustedVerify(long projectId) {
    Map<String, Object> summary = new LinkedHashMap<>();
    Long latest = latestArtifactScanTaskId(projectId);
    if (latest == null) {
      summary.put("artifactSha256", null);
      summary.put("artifactSha256Available", false);
      summary.put("note", "尚无上传制品的扫描任务（制品哈希在上传/登记时点留档）");
      return summary;
    }
    String sha = artifactSha256Of(latest);
    if (sha == null || sha.isBlank()) {
      summary.put("artifactSha256", null);
      summary.put("artifactSha256Available", false);
      summary.put("note", "制品哈希未留档（历史任务），可重新上传制品或等待补算");
      return summary;
    }
    summary.put("artifactSha256", sha);
    summary.put("artifactSha256Available", true);
    summary.put("latestScanTaskId", latest);
    return summary;
  }

  private static int intOf(Object value) {
    return value == null ? 0 : ((Number) value).intValue();
  }

  // ── 归属校验与映射 ───────────────────────────────────────

  /** 项目租户归属校验：跨租户按不存在 404（与 RemediationPlanService 同口径）。 */
  private String requireProjectName(Long tenantId, long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    List<String> names = sessionCustomerId == null
        ? jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId)
        : jdbcTemplate.query(
            "SELECT name FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            (rs, rowNum) -> rs.getString(1), projectId, tenantId, sessionCustomerId);
    if (names.isEmpty()) {
      throw new NotFoundException("项目不存在或不属于当前租户/客户: " + projectId);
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
