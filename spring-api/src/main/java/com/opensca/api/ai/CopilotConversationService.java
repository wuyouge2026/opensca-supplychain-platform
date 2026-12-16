package com.opensca.api.ai;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * AI Copilot 对话历史的存取（**仅本人可见**）。
 *
 * <p>设计口径见 {@code .project/decisions/copilot-conversation-history-design-2026-09-17.md}：
 * <ul>
 *   <li><b>可见范围</b>：所有读写一律同时限定 {@code tenant_id} 与 {@code user_id}，
 *       越权/不存在统一 404；管理员默认也看不到他人对话（合规审计需求另立设计）；</li>
 *   <li><b>数据最小化</b>：只存消息文本与会话元数据，**不存上下文快照**；
 *       审计只记元数据，**永不记录对话正文**；</li>
 *   <li><b>留存</b>：{@code expires_at} 控制到期；写入时顺带清理本人过期会话，
 *       全量到期清理由 {@link CopilotConversationPurgeJob} 兜底；
 *       留存天数由 {@code opensca.copilot.retention-days} 控制，
 *       设为 {@code 0} 时**完全不落库**（等价于"关闭即清"）；</li>
 *   <li><b>删除</b>：删除会话级联删除消息（外键 ON DELETE CASCADE），
 *       另提供"清空我的全部"；两者均写审计（不记内容）。</li>
 * </ul>
 *
 * <p><b>线程模型</b>：本类的每个方法都依赖请求级 {@link TenantContext}，
 * 因此只允许在 HTTP 请求线程内调用；跨租户的到期清理刻意放在独立组件中实现。
 */
@Service
public class CopilotConversationService {

  private static final Logger log = LoggerFactory.getLogger(CopilotConversationService.class);

  private static final int MAX_TITLE_CHARS = 60;
  private static final int MAX_LIST_LIMIT = 100;
  private static final int DEFAULT_LIST_LIMIT = 30;
  /** 单次读取会话详情的硬上限（防止超大会话把响应撑爆）。 */
  private static final int MAX_DETAIL_MESSAGES = 200;
  /** 单次读取历史上下文的硬上限。 */
  private static final int MAX_HISTORY_FETCH = 50;
  /** 一轮问答产生的消息条数（user + assistant）：容量判定按“整轮可写入”计算。 */
  private static final int MESSAGES_PER_TURN = 2;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final AppProperties.Copilot config;
  private final JsonSupport json;

  /**
   * 生产构造器：四个核心依赖 + 内部 new 一个 JsonSupport。
   *
   * <p>为什么必须 {@code @Autowired}：本类有两个构造器（这个 + 包私有的测试构造器）。
   * 不标注时 Spring 6.1 在多构造器场景回落到无参实例化 → {@code NoSuchMethodException: <init>()}，
   * 容器起不来（ProjectRiskScoreService 在 2026-12-15 踩过同一个坑）。单构造器类不需要标注。
   */
  @org.springframework.beans.factory.annotation.Autowired
  public CopilotConversationService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      AppProperties properties) {
    this(jdbcTemplate, tenantScope, auditService, properties,
        new JsonSupport(new com.fasterxml.jackson.databind.ObjectMapper()));
  }

  CopilotConversationService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      AppProperties properties,
      JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.config = properties.getCopilot();
    this.json = json;
  }

  /** 是否启用对话历史（留存 0 天 = 关闭，仅内存会话）。 */
  public boolean historyEnabled() {
    return config.isHistoryEnabled();
  }

  /** 留存天数（供状态接口展示）。 */
  public int retentionDays() {
    return config.getRetentionDays();
  }

  /** 单会话消息上限（供前端提示）。 */
  public int maxMessagesPerConversation() {
    return config.getMaxMessagesPerConversation();
  }

  /**
   * 新建会话（历史关闭时不落库）。
   *
   * @return 会话 id；历史关闭时返回 {@code null}
   */
  @Transactional
  public Long createConversation(
      String page, String resourceType, String resourceId, String firstQuestion) {
    return createConversation(page, resourceType, resourceId, firstQuestion, null);
  }

  /**
   * 新建会话并持久化编排模式（V36 工具栏批次）。
   *
   * <p>{@code orchestration} 只在**新会话首问**时取调用方声明值；续聊一律以会话上已持久化的
   * 值为准（{@code CopilotService.orchestrationFor}），保证一条会话内模式不漂移。
   *
   * @param orchestration 编排模式声明（{@code single}/{@code deep}；空或未知回退 single）
   * @return 会话 id；历史关闭时返回 {@code null}
   */
  @Transactional
  public Long createConversation(
      String page, String resourceType, String resourceId, String firstQuestion,
      String orchestration) {
    if (!historyEnabled()) {
      return null;
    }
    Long tenantId = tenantScope.requireTenantId();
    AuthService.SessionUser actor = TenantContext.get();
    long userId = userIdOf(actor);
    String username = usernameOf(actor);
    String title = buildTitle(firstQuestion);
    Timestamp expiresAt = Timestamp.from(Instant.now().plusSeconds(retentionDays() * 86400L));

    KeyHolder keyHolder = new GeneratedKeyHolder();
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO copilot_conversation
            (tenant_id, user_id, username, title, page, resource_type, resource_id,
             orchestration, message_count, expires_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
          """,
          new String[] {"id"});
      ps.setLong(1, tenantId);
      ps.setLong(2, userId);
      ps.setString(3, username);
      ps.setString(4, title);
      ps.setString(5, page == null ? "" : page);
      ps.setString(6, resourceType == null ? "none" : resourceType);
      ps.setString(7, resourceId == null ? "" : resourceId);
      ps.setString(8, normalizeOrchestration(orchestration));
      ps.setTimestamp(9, expiresAt);
      return ps;
    }, keyHolder);
    Number key = keyHolder.getKey();
    return key == null ? null : key.longValue();
  }

  /** 编排模式的唯一归一化：只认 {@code single}/{@code deep}，其余一律回落 single。 */
  public static String normalizeOrchestration(String value) {
    String text = value == null ? "" : value.trim().toLowerCase(java.util.Locale.ROOT);
    return "deep".equals(text) ? "deep" : "single";
  }

  /**
   * 会话持久化的编排模式（V36；续聊以它为准）。
   *
   * <p>越权/不存在/历史关闭一律回落 {@code single}（与 {@link #ownsConversation} 的
   * fail-closed 语义一致：读不到就不给 deep，绝不会因读失败把会话升级成重预算模式）。
   */
  public String orchestrationOf(long conversationId) {
    if (!historyEnabled() || conversationId <= 0) {
      return "single";
    }
    try {
      String value = jdbcTemplate.queryForObject(
          "SELECT orchestration FROM copilot_conversation"
              + " WHERE id = ? AND tenant_id = ? AND user_id = ?",
          String.class, conversationId,
          tenantScope.requireTenantId(), userIdOf(TenantContext.get()));
      return normalizeOrchestration(value);
    } catch (EmptyResultDataAccessException ex) {
      return "single";
    }
  }

  /**
   * 会话是否属于当前用户（同时校验租户）。
   *
   * <p>历史关闭时恒为 {@code false}：此时不存在任何可归属的会话。
   */
  public boolean ownsConversation(long conversationId) {
    if (!historyEnabled() || conversationId <= 0) {
      return false;
    }
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    Integer owned = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM copilot_conversation WHERE id = ? AND tenant_id = ? AND user_id = ?",
        Integer.class, conversationId, tenantId, userId);
    return owned != null && owned > 0;
  }

  /**
   * 会话是否还有容量（达到上限后应引导新建对话，而不是继续追加）。
   *
   * <p>按“整轮问答（{@value #MESSAGES_PER_TURN} 条）可完整写入”判定：
   * 否则会出现“问题存下了、回答存不下”的半轮会话。
   */
  public boolean hasRoom(long conversationId) {
    if (!historyEnabled() || conversationId <= 0) {
      return false;
    }
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    try {
      Integer count = jdbcTemplate.queryForObject(
          "SELECT message_count FROM copilot_conversation WHERE id = ? AND tenant_id = ? AND user_id = ?",
          Integer.class, conversationId, tenantId, userId);
      return count != null && count + MESSAGES_PER_TURN <= maxMessagesPerConversation();
    } catch (EmptyResultDataAccessException ex) {
      return false;
    }
  }

  /**
   * 取会话最近的若干条消息（**按时间升序**返回，供组装模型上下文）。
   *
   * <p>越权/不存在/历史关闭时返回空列表：调用方按"新对话"继续，
   * 既不泄露会话存在性，也不阻断问答。
   *
   * @param limit 取最近多少条（1~{@value #MAX_HISTORY_FETCH}）
   */
  public List<Map<String, String>> recentMessages(long conversationId, int limit) {
    if (!historyEnabled() || !ownsConversation(conversationId)) {
      return List.of();
    }
    int size = Math.max(1, Math.min(limit, MAX_HISTORY_FETCH));
    List<Map<String, String>> messages = new ArrayList<>(jdbcTemplate.query(
        """
        SELECT role, content
        FROM copilot_message
        WHERE conversation_id = ? AND role IN ('user', 'assistant')
        ORDER BY id DESC
        LIMIT ?
        """,
        (rs, rowNum) -> Map.of("role", rs.getString("role"), "content", rs.getString("content")),
        conversationId, size));
    // 查询按 id DESC 取"最近 N 条"，组装上下文时必须恢复为时间升序
    Collections.reverse(messages);
    return messages;
  }

  /**
   * 追加一条消息（不带时间线的兼容入口，委托给完整重载）。
   *
   * @return 是否真的写入
   */
  @Transactional
  public boolean appendMessage(Long conversationId, String role, String content) {
    return appendMessage(conversationId, role, content, List.of(), null);
  }

  /**
   * 追加一条消息并持久化过程时间线（V35 {@code process_json} / {@code duration_ms}）。
   *
   * <p>校验归属；会话不存在、历史关闭或**已达消息上限**时返回 {@code false}，不抛错。
   * 上限判定与自增放在同一条 UPDATE 里（{@code WHERE message_count < ?}），
   * 避免"先读后写"的并发竞态。时间线与耗时只随 assistant 消息写入
   * （user 消息恒为 NULL）；写入前裁剪到 200 条。
   *
   * @param process 时间线条目（{@code {t, kind, tool?, summary?, ok?, durationMs?, rows?, error?}}）
   * @param durationMs 整轮问答耗时（毫秒；可为 null）
   * @return 是否真的写入
   */
  @Transactional
  public boolean appendMessage(
      Long conversationId, String role, String content,
      List<Map<String, Object>> process, Integer durationMs) {
    if (conversationId == null || !historyEnabled()) {
      return false;
    }
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    int bumped = jdbcTemplate.update(
        """
        UPDATE copilot_conversation
           SET message_count = message_count + 1
         WHERE id = ? AND tenant_id = ? AND user_id = ? AND message_count < ?
        """,
        conversationId, tenantId, userId, maxMessagesPerConversation());
    if (bumped == 0) {
      return false;
    }
    if (!"user".equals(role) && !"assistant".equals(role)) {
      throw new IllegalArgumentException("非法的消息角色: " + role);
    }
    // 时间线只随 assistant 消息落库：user 消息的过程就是那一句问题本身，无需另存。
    // 写入前裁剪到 200 条（CopilotService.capTimeline 是同一口径；这里兜底防御，
    // 服务层不该信任调用方一定记得裁剪）。序列化失败按无时间线处理，不影响回答本身。
    List<Map<String, Object>> capped =
        "assistant".equals(role) ? CopilotService.capTimeline(process) : List.of();
    String processJson = null;
    if (!capped.isEmpty()) {
      try {
        processJson = json.write(capped);
      } catch (RuntimeException ex) {
        log.warn("Copilot 过程时间线序列化失败（消息正文不受影响）", ex);
      }
    }
    jdbcTemplate.update(
        "INSERT INTO copilot_message (conversation_id, role, content, process_json, duration_ms)"
            + " VALUES (?, ?, ?, ?, ?)",
        conversationId, role, content == null ? "" : content, processJson, durationMs);
    return true;
  }

  /**
   * 我的会话列表（仅本人；过滤已过期；顺带清理本人过期会话）。
   *
   * @param limit 返回条数（1~100，默认 30）
   */
  @Transactional
  public List<Map<String, Object>> listConversations(Integer limit) {
    return listConversations(limit, null, null, null);
  }

  /**
   * 我的会话列表（带工作区过滤，V36 工具栏批次）。
   *
   * <p>过滤是**会话级资源绑定**的 UI：resourceType/resourceId 对应会话行上既有的两列
   * （前端「工作区」选择器把项目映射为 {@code resourceType='project'}），
   * {@code q} 是标题关键词（LIKE，两侧通配）。三个过滤都是可选的 AND 组合；
   * 租户 + 用户隔离永远在最前，不会因为过滤参数被绕过。
   *
   * @param limit 返回条数（1~100，默认 30）
   * @param resourceType 按资源类型过滤（可空）；空串与 null 视为不过滤
   * @param resourceId 按资源 id 过滤（可空）
   * @param titleKeyword 标题关键词（可空）
   */
  @Transactional
  public List<Map<String, Object>> listConversations(
      Integer limit, String resourceType, String resourceId, String titleKeyword) {
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    purgeExpired(tenantId, userId);
    int size = limit == null || limit <= 0 ? DEFAULT_LIST_LIMIT : Math.min(limit, MAX_LIST_LIMIT);
    String type = resourceType == null ? "" : resourceType.trim();
    String rid = resourceId == null ? "" : resourceId.trim();
    String keyword = titleKeyword == null ? "" : titleKeyword.trim();

    StringBuilder sql = new StringBuilder("""
        SELECT id, title, page, resource_type, resource_id, orchestration,
               message_count, created_at, updated_at, expires_at
        FROM copilot_conversation
        WHERE tenant_id = ? AND user_id = ?
          AND (expires_at IS NULL OR expires_at > NOW())
        """);
    List<Object> args = new ArrayList<>(List.of(tenantId, userId));
    if (!type.isEmpty()) {
      sql.append("  AND resource_type = ?\n");
      args.add(type);
    }
    if (!rid.isEmpty()) {
      sql.append("  AND resource_id = ?\n");
      args.add(rid);
    }
    if (!keyword.isEmpty()) {
      sql.append("  AND title LIKE ?\n");
      args.add("%" + keyword + "%");
    }
    sql.append("ORDER BY updated_at DESC, id DESC\nLIMIT ?");
    args.add(size);
    return jdbcTemplate.query(sql.toString(), conversationMapper(), args.toArray());
  }

  /**
   * 会话详情（消息按时间顺序；越权/不存在 → 404）。
   *
   * <p>V35：assistant 消息附带持久化的过程时间线 {@code process}（数组，没有时间线的
   * 旧消息不含该键）与整轮耗时 {@code durationMs}；解析失败按无时间线处理（旧数据宽容）。
   */
  public Map<String, Object> getConversation(long conversationId) {
    Map<String, Object> conversation = requireOwned(conversationId);
    List<Map<String, Object>> messages = jdbcTemplate.query(
        """
        SELECT id, role, content, process_json, duration_ms, created_at
        FROM copilot_message
        WHERE conversation_id = ?
        ORDER BY id ASC
        LIMIT ?
        """,
        (rs, rowNum) -> {
          Map<String, Object> item = new LinkedHashMap<>();
          item.put("id", rs.getLong("id"));
          item.put("role", rs.getString("role"));
          item.put("content", rs.getString("content"));
          Timestamp created = rs.getTimestamp("created_at");
          item.put("createdAt", created == null ? "" : created.toInstant().toString());
          Integer durationMs = readDurationMs(rs);
          if (durationMs != null) {
            item.put("durationMs", durationMs);
          }
          List<Map<String, Object>> process = readProcess(rs.getString("process_json"));
          if (!process.isEmpty()) {
            item.put("process", process);
          }
          return item;
        },
        conversationId, MAX_DETAIL_MESSAGES);
    conversation.put("messages", messages);
    return conversation;
  }

  /** {@code duration_ms} → Integer（NULL → null；前端据此不显示总耗时）。 */
  private Integer readDurationMs(java.sql.ResultSet rs) throws java.sql.SQLException {
    int value = rs.getInt("duration_ms");
    return rs.wasNull() ? null : value;
  }

  /**
   * {@code process_json} → 时间线数组。
   *
   * <p>宽容规则：NULL / 空白 / 非法 JSON / 结构不是数组 → 空列表（旧消息与异常数据
   * 一律不阻断会话详情）；条目里没有 {@code kind} 的脏数据跳过。
   */
  private List<Map<String, Object>> readProcess(String processJson) {
    if (processJson == null || processJson.isBlank()) {
      return List.of();
    }
    List<Map<String, Object>> parsed = json.readList(processJson);
    if (parsed.isEmpty()) {
      return List.of();
    }
    List<Map<String, Object>> entries = new ArrayList<>(parsed.size());
    for (Map<String, Object> entry : parsed) {
      if (entry == null || entry.get("kind") == null) {
        continue;
      }
      entries.add(entry);
    }
    return entries;
  }

  /** 删除会话（仅本人；越权/不存在 → 404）。 */
  @Transactional
  public void deleteConversation(long conversationId) {
    requireOwned(conversationId);
    AuthService.SessionUser actor = TenantContext.get();
    jdbcTemplate.update("DELETE FROM copilot_conversation WHERE id = ?", conversationId);
    auditService.record(usernameOf(actor), "COPILOT_CONVERSATION_DELETE", "copilot_conversation",
        String.valueOf(conversationId), Map.of());
  }

  /** 清空我的全部会话（仅本人）。 */
  @Transactional
  public int clearConversations() {
    Long tenantId = tenantScope.requireTenantId();
    AuthService.SessionUser actor = TenantContext.get();
    long userId = userIdOf(actor);
    int deleted = jdbcTemplate.update(
        "DELETE FROM copilot_conversation WHERE tenant_id = ? AND user_id = ?", tenantId, userId);
    if (deleted > 0) {
      auditService.record(usernameOf(actor),
          "COPILOT_CONVERSATIONS_CLEAR", "copilot_conversation", "-", Map.of("deleted", deleted));
    }
    return deleted;
  }

  // ── 内部 ──────────────────────────────────────────────

  /** 取出属于当前用户与租户的会话；否则 404（不区分"不存在"与"不是你的"）。 */
  private Map<String, Object> requireOwned(long conversationId) {
    Long tenantId = tenantScope.requireTenantId();
    long userId = userIdOf(TenantContext.get());
    try {
      return jdbcTemplate.queryForObject(
          """
          SELECT id, title, page, resource_type, resource_id, orchestration,
                 message_count, created_at, updated_at, expires_at
          FROM copilot_conversation
          WHERE id = ? AND tenant_id = ? AND user_id = ?
          """,
          conversationMapper(), conversationId, tenantId, userId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("对话不存在: " + conversationId);
    }
  }

  private void purgeExpired(Long tenantId, long userId) {
    jdbcTemplate.update(
        """
        DELETE FROM copilot_conversation
        WHERE tenant_id = ? AND user_id = ? AND expires_at IS NOT NULL AND expires_at <= NOW()
        """,
        tenantId, userId);
  }

  private RowMapper<Map<String, Object>> conversationMapper() {
    return (rs, rowNum) -> {
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("id", rs.getLong("id"));
      item.put("title", rs.getString("title"));
      item.put("page", rs.getString("page"));
      item.put("resourceType", rs.getString("resource_type"));
      item.put("resourceId", rs.getString("resource_id"));
      // V36：编排模式（'single'/'deep'）；脏值按 single 回读（与写入同一归一化口径）
      item.put("orchestration",
          normalizeOrchestration(rs.getString("orchestration")));
      item.put("messageCount", rs.getInt("message_count"));
      Timestamp created = rs.getTimestamp("created_at");
      Timestamp updated = rs.getTimestamp("updated_at");
      Timestamp expires = rs.getTimestamp("expires_at");
      item.put("createdAt", created == null ? "" : created.toInstant().toString());
      item.put("updatedAt", updated == null ? "" : updated.toInstant().toString());
      item.put("expiresAt", expires == null ? "" : expires.toInstant().toString());
      return item;
    };
  }

  /** 标题取首个问题前 60 字（去换行），避免把长文本整段当标题。 */
  private String buildTitle(String firstQuestion) {
    String text = firstQuestion == null ? "" : firstQuestion.replaceAll("\\s+", " ").trim();
    if (text.isEmpty()) {
      return "新对话";
    }
    return text.length() > MAX_TITLE_CHARS ? text.substring(0, MAX_TITLE_CHARS) + "…" : text;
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