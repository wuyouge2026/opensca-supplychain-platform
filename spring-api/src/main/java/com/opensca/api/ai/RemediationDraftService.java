package com.opensca.api.ai;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI 修复建议草稿（**草稿域**，与业务域物理隔离）。
 *
 * <p>设计口径见 {@code .project/decisions/remediation-draft-design-2026-09-17.md}：
 * <ul>
 *   <li><b>草稿不是业务事实</b>：本类涉及的所有写操作只落 {@code remediation_draft} 与
 *       {@code audit_log}，**绝不**写 {@code finding}/{@code finding_review}/
 *       {@code finding_retest}/{@code report}/{@code scan_result}；</li>
 *   <li><b>人审是唯一推进者</b>：{@code DRAFT → APPROVED/REJECTED} 只能由人的显式动作触发，
 *       且状态推进与自增同在一句 SQL 内判定（{@code AND status = 'DRAFT'}）以避免并发改判；</li>
 *   <li><b>仅创建者本人可见</b>：读写一律同时限定 {@code tenant_id} 与 {@code user_id}，
 *       越权/不存在统一 404；</li>
 *   <li><b>可追溯</b>：每份草稿记录生成它的 {@code model} 与 {@code prompt_version}；人工改过正文后
 *       {@code source} 变为 {@code HUMAN_EDITED}；</li>
 *   <li><b>fail-closed</b>：大模型未配置时 503 且**不产生任何草稿记录**，绝不回落演示数据。</li>
 * </ul>
 */
@Service
public class RemediationDraftService {

  private static final Logger log = LoggerFactory.getLogger(RemediationDraftService.class);

  private static final String STATUS_DRAFT = "DRAFT";
  private static final String STATUS_SUPERSEDED = "SUPERSEDED";
  private static final String STATUS_APPROVED = "APPROVED";
  private static final String STATUS_REJECTED = "REJECTED";
  private static final Set<String> ALL_STATUSES =
      Set.of(STATUS_DRAFT, STATUS_APPROVED, STATUS_REJECTED, STATUS_SUPERSEDED);
  private static final Set<String> DECISIONS = Set.of("APPROVE", "REJECT");

  private static final int MAX_LIST_LIMIT = 100;
  private static final int DEFAULT_LIST_LIMIT = 30;
  private static final int MAX_COMPONENT_CHARS = 300;
  private static final long RATE_WINDOW_MS = 60_000L;

  /** 列表查询列（**不含 content**：30 条 × 20k 字符会把列表接口撑爆）。 */
  private static final String LIST_COLUMNS = """
      id, finding_id, project_id, component, severity, title, status, source, model,
      prompt_version, reviewed_by, reviewed_at, created_at, updated_at
      """;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final FindingService findingService;
  private final ScannerBusinessClient scanner;
  private final AiConfigService aiConfigService;
  private final AppProperties.Remediation config;

  /** 每用户的滑动窗口计数（单实例内存；多副本场景需换集中式限流）。 */
  private final Map<String, Deque<Long>> rateWindows = new ConcurrentHashMap<>();

  public RemediationDraftService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      FindingService findingService,
      ScannerBusinessClient scanner,
      AiConfigService aiConfigService,
      AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.findingService = findingService;
    this.scanner = scanner;
    this.aiConfigService = aiConfigService;
    this.config = properties.getRemediation();
  }

  /**
   * 功能与可用性状态（前端据此决定是否渲染入口、是否置灰）。
   *
   * @return {@code enabled|llmAvailable|available|maxContentChars}
   */
  public Map<String, Object> status() {
    boolean llmAvailable = llmAvailable();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("enabled", config.isEnabled());
    body.put("llmAvailable", llmAvailable);
    body.put("available", config.isEnabled() && llmAvailable);
    body.put("maxContentChars", config.getMaxContentChars());
    return body;
  }

  /**
   * 生成一份修复建议草稿（**唯一**的生成入口）。
   *
   * <p>落库顺序：先置旧稿为 {@code SUPERSEDED}，再插入新稿，保证同一 finding 只留一份活跃草稿。
   *
   * @param findingId 风险发现 id（经服务层租户过滤，越权/不存在 → 404）
   * @return 新建草稿的详情
   * @throws ResponseStatusException 403（功能关闭）、429（限流）、503（大模型未配置）、502（上游失败）
   */
  @Transactional
  public Map<String, Object> createDraft(long findingId) {
    requireEnabled();
    AuthService.SessionUser actor = TenantContext.get();
    requireRateLimit(usernameOf(actor));
    // 租户归属：getFinding 已带租户过滤，跨租户/不存在一律 404
    FindingDto finding = findingService.getFinding(findingId);
    if (!llmAvailable()) {
      throw new ResponseStatusException(
          HttpStatus.SERVICE_UNAVAILABLE,
          "AI 大模型未启用或未配置：请在「AI 大模型配置」中启用 LLM 并填写 Endpoint 与 API Key");
    }

    Map<String, Object> result =
        scanner.postMap("/internal/ai/remediation", Map.of("payload", AiService.buildPayload(finding)));
    String draft = result == null ? "" : String.valueOf(result.getOrDefault("draft", ""));
    if (draft.isBlank()) {
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "大模型未返回可用的修复建议内容");
    }
    String model = result == null ? "" : String.valueOf(result.getOrDefault("model", ""));
    String promptVersion = result == null ? "" : String.valueOf(result.getOrDefault("prompt_version", ""));

    String content = draft;
    if (content.length() > config.getMaxContentChars()) {
      // 截断而非拒绝：额度已经花掉了，丢弃整份产出更浪费；但必须留下可发现的日志
      log.warn("修复建议超长已截断：findingId={} 原长={} 上限={}",
          findingId, content.length(), config.getMaxContentChars());
      content = content.substring(0, config.getMaxContentChars());
    }

    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(actor);
    // 同一 finding 只保留一份活跃草稿；已审核（APPROVED/REJECTED）的不动
    jdbcTemplate.update(
        """
        UPDATE remediation_draft SET status = ?
        WHERE tenant_id = ? AND user_id = ? AND finding_id = ? AND status = ?
        """,
        STATUS_SUPERSEDED, tenantId, userId, findingId, STATUS_DRAFT);

    Long id = insertDraft(tenantId, userId, usernameOf(actor), finding, content, model, promptVersion);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("findingId", findingId);
    detail.put("model", model);
    detail.put("promptVersion", promptVersion);
    detail.put("contentChars", content.length());
    auditService.record(usernameOf(actor), "REMEDIATION_DRAFT_CREATE", "remediation_draft",
        String.valueOf(id), detail);

    return getDraft(id);
  }

  /**
   * 我的草稿箱（仅本人；默认按更新时间倒序）。
   *
   * @param status 可选状态过滤（DRAFT/APPROVED/REJECTED/SUPERSEDED）
   * @param limit 返回条数（1~100，默认 30）
   */
  public List<Map<String, Object>> listDrafts(String status, Integer limit) {
    requireEnabled();
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    String normalized = normalizeStatus(status);
    int size = limit == null || limit <= 0 ? DEFAULT_LIST_LIMIT : Math.min(limit, MAX_LIST_LIMIT);

    StringBuilder sql = new StringBuilder("SELECT ").append(LIST_COLUMNS)
        .append(" FROM remediation_draft WHERE tenant_id = ? AND user_id = ?");
    List<Object> params = new ArrayList<>(List.of(tenantId, userId));
    if (normalized != null) {
      sql.append(" AND status = ?");
      params.add(normalized);
    }
    sql.append(" ORDER BY updated_at DESC, id DESC LIMIT ?");
    params.add(size);

    return jdbcTemplate.query(sql.toString(), listMapper(), params.toArray());
  }

  /**
   * 草稿详情（含正文；仅本人可见）。
   *
   * @throws NotFoundException 越权或不存在（统一 404，不泄露存在性）
   */
  public Map<String, Object> getDraft(long id) {
    requireEnabled();
    return requireOwned(id);
  }

  /**
   * 人工修正草稿正文（仅 {@code DRAFT} 状态可改）。
   *
   * <p>修改后 {@code source} 置为 {@code HUMAN_EDITED}，但**保留**原 {@code model} 与
   * {@code prompt_version}：AI 生成过的事实必须留痕。
   */
  @Transactional
  public Map<String, Object> updateContent(long id, String content) {
    requireEnabled();
    Map<String, Object> draft = requireOwned(id);
    requireDraftState(draft);

    String text = content == null ? "" : content.trim();
    if (text.isEmpty()) {
      throw new IllegalArgumentException("草稿正文不能为空");
    }
    if (text.length() > config.getMaxContentChars()) {
      throw new IllegalArgumentException("草稿正文过长（上限 " + config.getMaxContentChars() + " 字符）");
    }
    int before = draft.get("content") == null ? 0 : String.valueOf(draft.get("content")).length();
    if (text.equals(draft.get("content"))) {
      // 内容未变：不写库、不记审计，避免"空操作"污染审计流
      return draft;
    }

    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    jdbcTemplate.update(
        """
        UPDATE remediation_draft SET content = ?, source = 'HUMAN_EDITED'
        WHERE id = ? AND tenant_id = ? AND user_id = ? AND status = ?
        """,
        text, id, tenantId, userId, STATUS_DRAFT);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("draftId", id);
    detail.put("charsBefore", before);
    detail.put("charsAfter", text.length());
    auditService.record(usernameOf(TenantContext.get()), "REMEDIATION_DRAFT_EDIT",
        "remediation_draft", String.valueOf(id), detail);

    return getDraft(id);
  }

  /**
   * 人工审核（认可/驳回）。**只改草稿自身状态，不回写任何业务数据。**
   *
   * @param decision {@code APPROVE} 或 {@code REJECT}
   * @param comment 审核意见（可选，超长拒绝）
   * @throws IllegalArgumentException 状态非 DRAFT、决定非法或意见超长
   */
  @Transactional
  public Map<String, Object> review(long id, String decision, String comment) {
    requireEnabled();
    Map<String, Object> draft = requireOwned(id);
    requireDraftState(draft);

    String normalized = decision == null ? "" : decision.trim().toUpperCase(Locale.ROOT);
    if (!DECISIONS.contains(normalized)) {
      throw new IllegalArgumentException("不支持的审核决定: " + decision);
    }
    String text = comment == null ? "" : comment.trim();
    if (text.length() > config.getMaxCommentChars()) {
      throw new IllegalArgumentException("审核意见过长（上限 " + config.getMaxCommentChars() + " 字符）");
    }
    String newStatus = "APPROVE".equals(normalized) ? STATUS_APPROVED : STATUS_REJECTED;

    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    String username = usernameOf(TenantContext.get());
    int updated = jdbcTemplate.update(
        """
        UPDATE remediation_draft
           SET status = ?, reviewed_by = ?, reviewed_at = ?, review_comment = ?
         WHERE id = ? AND tenant_id = ? AND user_id = ? AND status = ?
        """,
        newStatus, username, Timestamp.from(Instant.now()), text.isEmpty() ? null : text,
        id, tenantId, userId, STATUS_DRAFT);
    if (updated == 0) {
      // 走到这里说明并发下已被改判：明确失败而不是静默覆盖
      throw new IllegalArgumentException("草稿状态已变更，请刷新后重试");
    }

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("draftId", id);
    detail.put("decision", normalized);
    detail.put("commentChars", text.length());
    auditService.record(username,
        "APPROVE".equals(normalized) ? "REMEDIATION_DRAFT_APPROVE" : "REMEDIATION_DRAFT_REJECT",
        "remediation_draft", String.valueOf(id), detail);

    return getDraft(id);
  }

  /** 删除草稿（仅本人；任何状态都可删——草稿不是事实，无留痕义务）。 */
  @Transactional
  public void deleteDraft(long id) {
    requireEnabled();
    Map<String, Object> draft = requireOwned(id);
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    jdbcTemplate.update(
        "DELETE FROM remediation_draft WHERE id = ? AND tenant_id = ? AND user_id = ?",
        id, tenantId, userId);

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("draftId", id);
    detail.put("findingId", draft.get("findingId"));
    detail.put("status", draft.get("status"));
    auditService.record(usernameOf(TenantContext.get()), "REMEDIATION_DRAFT_DELETE",
        "remediation_draft", String.valueOf(id), detail);
  }

  // ── 内部 ──────────────────────────────────────────────

  private Long insertDraft(
      Long tenantId, long userId, String username, FindingDto finding,
      String content, String model, String promptVersion) {
    String component = truncate(
        stringOrEmpty(finding.componentName()) + "@" + stringOrEmpty(finding.componentVersion()),
        MAX_COMPONENT_CHARS);
    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO remediation_draft
            (tenant_id, user_id, username, finding_id, project_id, component, severity, title,
             content, status, source, model, prompt_version, finding_updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'DRAFT', 'LLM', ?, ?, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setLong(2, userId);
      ps.setString(3, username);
      ps.setLong(4, finding.id());
      if (finding.projectId() == null) {
        ps.setNull(5, java.sql.Types.BIGINT);
      } else {
        ps.setLong(5, finding.projectId());
      }
      ps.setString(6, component);
      ps.setString(7, stringOrEmpty(finding.severity()));
      ps.setString(8, truncate(stringOrEmpty(finding.title()), 500));
      ps.setString(9, content);
      ps.setString(10, model);
      ps.setString(11, promptVersion);
      if (finding.updatedAt() == null) {
        ps.setNull(12, java.sql.Types.TIMESTAMP);
      } else {
        ps.setTimestamp(12, Timestamp.from(finding.updatedAt()));
      }
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    if (key == null) {
      throw new IllegalStateException("新建修复建议草稿失败：未取回自增主键");
    }
    return key.longValue();
  }

  /** 取出属于当前用户与租户的草稿；否则 404（不区分"不存在"与"不是你的"）。 */
  private Map<String, Object> requireOwned(long id) {
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, finding_id, project_id, component, severity, title, content, status, source,
                 model, prompt_version, finding_updated_at, reviewed_by, reviewed_at,
                 review_comment, created_at, updated_at
          FROM remediation_draft
          WHERE id = ? AND tenant_id = ? AND user_id = ?
          """,
          detailMapper(), id, tenantId, userId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("修复建议草稿不存在: " + id);
    }
  }

  /** 只有 DRAFT 可审核/可编辑：保证"审核的就是那份文本"。 */
  private void requireDraftState(Map<String, Object> draft) {
    Object status = draft.get("status");
    if (!STATUS_DRAFT.equals(status)) {
      throw new IllegalArgumentException(
          "草稿当前状态为 " + status + "，只有 DRAFT 状态可审核或编辑");
    }
  }

  private void requireEnabled() {
    if (!config.isEnabled()) {
      throw new ResponseStatusException(
          HttpStatus.FORBIDDEN,
          "AI 修复建议草稿功能已关闭（OPENSCA_REMEDIATION_ENABLED=false）");
    }
  }

  /** 大模型是否可用；判定规则与 {@link CopilotService#status()} 保持一致。 */
  private boolean llmAvailable() {
    Map<String, Object> cfg = aiConfigService.effectiveConfig();
    Object enabled = cfg.get("llm_enabled");
    boolean on = enabled instanceof Boolean b ? b : enabled != null && "true".equalsIgnoreCase(String.valueOf(enabled));
    String endpoint = cfg.get("llm_endpoint") == null ? "" : String.valueOf(cfg.get("llm_endpoint")).trim();
    String apiKey = cfg.get("llm_api_key") == null ? "" : String.valueOf(cfg.get("llm_api_key")).trim();
    return on && !endpoint.isEmpty() && !apiKey.isEmpty();
  }

  /** 每用户滑动窗口限流（超限 → 429）。 */
  private void requireRateLimit(String username) {
    long now = Instant.now().toEpochMilli();
    Deque<Long> window = rateWindows.computeIfAbsent(username, key -> new ArrayDeque<>());
    synchronized (window) {
      while (!window.isEmpty() && now - window.peekFirst() > RATE_WINDOW_MS) {
        window.pollFirst();
      }
      if (window.size() >= config.getRateLimitPerMinute()) {
        throw new ResponseStatusException(
            HttpStatus.TOO_MANY_REQUESTS,
            "生成过于频繁（每分钟最多 " + config.getRateLimitPerMinute() + " 次），请稍后再试");
      }
      window.addLast(now);
    }
  }

  private String normalizeStatus(String status) {
    if (status == null || status.isBlank()) {
      return null;
    }
    String normalized = status.trim().toUpperCase(Locale.ROOT);
    if (!ALL_STATUSES.contains(normalized)) {
      throw new IllegalArgumentException("不支持的状态过滤: " + status);
    }
    return normalized;
  }

  private RowMapper<Map<String, Object>> listMapper() {
    return (rs, rowNum) -> mapRow(rs, false);
  }

  private RowMapper<Map<String, Object>> detailMapper() {
    return (rs, rowNum) -> mapRow(rs, true);
  }

  /**
   * 行映射。
   *
   * @param withContent 仅详情查询才读取 content（列表查询不取正文，避免响应体积失控）
   */
  private Map<String, Object> mapRow(ResultSet rs, boolean withContent) throws SQLException {
    Map<String, Object> item = new LinkedHashMap<>();
    item.put("id", rs.getLong("id"));
    item.put("findingId", rs.getLong("finding_id"));
    item.put("projectId", nullableLong(rs, "project_id"));
    item.put("component", rs.getString("component"));
    item.put("severity", rs.getString("severity"));
    item.put("title", rs.getString("title"));
    if (withContent) {
      item.put("content", rs.getString("content"));
      item.put("reviewComment", rs.getString("review_comment"));
      item.put("findingUpdatedAt", instant(rs, "finding_updated_at"));
    }
    item.put("status", rs.getString("status"));
    item.put("source", rs.getString("source"));
    item.put("model", rs.getString("model"));
    item.put("promptVersion", rs.getString("prompt_version"));
    item.put("reviewedBy", rs.getString("reviewed_by"));
    item.put("reviewedAt", instant(rs, "reviewed_at"));
    item.put("createdAt", instant(rs, "created_at"));
    item.put("updatedAt", instant(rs, "updated_at"));
    return item;
  }

  private Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private String instant(ResultSet rs, String column) throws SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant().toString();
  }

  private String truncate(String value, int max) {
    if (value == null) {
      return "";
    }
    return value.length() > max ? value.substring(0, max) : value;
  }

  private String stringOrEmpty(String value) {
    return value == null ? "" : value;
  }

  private long userIdOf(AuthService.SessionUser actor) {
    return actor == null ? 0L : actor.id();
  }

  private String usernameOf(AuthService.SessionUser actor) {
    return actor == null || actor.username() == null || actor.username().isBlank()
        ? "anonymous"
        : actor.username();
  }
}
