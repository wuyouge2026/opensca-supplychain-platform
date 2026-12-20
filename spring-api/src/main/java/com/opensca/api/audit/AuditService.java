package com.opensca.api.audit;

import com.opensca.api.config.JsonSupport;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.SystemSettingsService;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

  private static final Logger log = LoggerFactory.getLogger(AuditService.class);

  /**
   * 审计开关自身的变更动作：它不被开关屏蔽。
   *
   * <p>否则会出现“谁把审计关了”这件事本身没有记录的死角——而关掉审计正是最需要留痕的动作。
   */
  public static final String ACTION_UPDATE_SYSTEM_CONFIG = "UPDATE_SYSTEM_CONFIG";
  /** 认证事件：即使运行时审计开关关闭，登录成功/失败也必须留痕。 */
  public static final String ACTION_AUTH_LOGIN_SUCCESS = "AUTH_LOGIN_SUCCESS";
  public static final String ACTION_AUTH_LOGIN_FAILED = "AUTH_LOGIN_FAILED";
  public static final String ACTION_CHANGE_PASSWORD = "CHANGE_PASSWORD";
  /** 扫描任务创建（上传/对象/仓库/复测）。 */
  public static final String ACTION_SCAN_CREATED = "SCAN_CREATED";
  /** 报告文件下载。 */
  public static final String ACTION_REPORT_DOWNLOADED = "REPORT_DOWNLOADED";

  /**
   * 不受运行时审计开关影响的动作。
   *
   * <p>开关本身、登录成功与登录失败永远写库：关掉审计开关不能让“谁登录了、谁把开关关了”
   * 这类认证与配置事件消失。普通业务事件仍受开关控制（保持既有运行时配置语义）。
   */
  private static final Set<String> ALWAYS_RECORDED_ACTIONS =
      Set.of(
          ACTION_UPDATE_SYSTEM_CONFIG,
          ACTION_AUTH_LOGIN_SUCCESS,
          ACTION_AUTH_LOGIN_FAILED);

  /** Copilot 提案执行（唯一的 AI 发起写路径）。 */
  public static final String ACTION_COPILOT_ACTION_EXECUTE = "COPILOT_ACTION_EXECUTE";
  /** 角色权限矩阵保存。 */
  public static final String ACTION_UPDATE_ROLE_PERMISSION = "UPDATE_ROLE_PERMISSION";
  /** 风险复核（页面与 AI 提案共用同一服务方法）。 */
  public static final String ACTION_REVIEW_FINDING = "REVIEW_FINDING";

  /** 整改计划创建/编辑/状态推进（P1-2）。 */
  public static final String ACTION_REMEDIATION_PLAN_CREATED = "REMEDIATION_PLAN_CREATED";
  public static final String ACTION_REMEDIATION_PLAN_UPDATED = "REMEDIATION_PLAN_UPDATED";
  public static final String ACTION_REMEDIATION_PLAN_STATUS_CHANGED = "REMEDIATION_PLAN_STATUS_CHANGED";

  /** 检查表模板导入/发布（设计文档 §4.5）：动作名集中在这里，与既有约定一致。 */
  public static final String ACTION_CHECKLIST_TEMPLATE_IMPORT = "CHECKLIST_TEMPLATE_IMPORT";

  /** 检查表版本发布（设计文档 §4.2，仅 ADMIN）。 */
  public static final String ACTION_CHECKLIST_VERSION_RELEASE = "CHECKLIST_VERSION_RELEASE";

  /** 检查表作业创建（设计文档 §4.5）。 */
  public static final String ACTION_CHECKLIST_ASSESSMENT_CREATE = "CHECKLIST_ASSESSMENT_CREATE";

  /** 管理评估生命周期：提交 / 复核 / 锁定 / 重开（P1-3）。 */
  public static final String ACTION_CHECKLIST_ASSESSMENT_SUBMITTED =
      "CHECKLIST_ASSESSMENT_SUBMITTED";
  public static final String ACTION_CHECKLIST_ASSESSMENT_REVIEWED =
      "CHECKLIST_ASSESSMENT_REVIEWED";
  public static final String ACTION_CHECKLIST_ASSESSMENT_LOCKED =
      "CHECKLIST_ASSESSMENT_LOCKED";
  public static final String ACTION_CHECKLIST_ASSESSMENT_REOPENED =
      "CHECKLIST_ASSESSMENT_REOPENED";

  /** 管理评估作业删除（仅 DRAFT 可删；级联清理子表与证据对象，报告行保留）。 */
  public static final String ACTION_CHECKLIST_ASSESSMENT_DELETED =
      "CHECKLIST_ASSESSMENT_DELETED";

  /** 管理评估证据材料上传 / 删除（P1-3）。 */
  public static final String ACTION_CHECKLIST_EVIDENCE_ADD = "CHECKLIST_EVIDENCE_ADD";
  public static final String ACTION_CHECKLIST_EVIDENCE_DELETE = "CHECKLIST_EVIDENCE_DELETE";

  /** 作业绑定扫描任务（技术事实的基准）。 */
  public static final String ACTION_CHECKLIST_SCAN_BIND = "CHECKLIST_SCAN_BIND";

  /** 自动回填执行（只写 machine_* 与生效值，不动人工判定）。 */
  public static final String ACTION_CHECKLIST_AUTOFILL_RUN = "CHECKLIST_AUTOFILL_RUN";

  /** 人工确认事实的写入/清除（评估人确认平台查不到的那几项）。 */
  public static final String ACTION_CHECKLIST_MANUAL_FACT_SET = "CHECKLIST_MANUAL_FACT_SET";

  /** 保存单条人工应答（填写）。 */
  public static final String ACTION_CHECKLIST_RESPONSE_SAVE = "CHECKLIST_RESPONSE_SAVE";

  /** 批量保存人工应答（部分成功，detail 记 saved/failed）。 */
  public static final String ACTION_CHECKLIST_RESPONSE_BATCH = "CHECKLIST_RESPONSE_BATCH";

  /** 合成结果重算并落快照。 */
  public static final String ACTION_CHECKLIST_SUMMARY_RECOMPUTE = "CHECKLIST_SUMMARY_RECOMPUTE";

  /** 检查表报告导出。 */
  public static final String ACTION_CHECKLIST_REPORT_EXPORT = "CHECKLIST_REPORT_EXPORT";

  /** 报告章节数据（12 张无事实源的表）的保存。 */
  public static final String ACTION_CHECKLIST_REPORT_BLOCKS_SAVE = "CHECKLIST_REPORT_BLOCKS_SAVE";

  /** 综合报告（《软件供应链安全风险评估报告（综合）》）导出。 */
  public static final String ACTION_COMPOSITE_REPORT_EXPORT = "COMPOSITE_REPORT_EXPORT";

  /** 标准报告（按项目最近一次已完成扫描的 report.json 生成 html/json/pdf）导出。 */
  public static final String ACTION_STANDARD_REPORT_EXPORT = "STANDARD_REPORT_EXPORT";

  /** 客户（被评估单位）创建/更新/删除。 */
  public static final String ACTION_CUSTOMER_REPORT_EXPORT = "CUSTOMER_REPORT_EXPORT";
  public static final String ACTION_CUSTOMER_CREATE = "CUSTOMER_CREATE";
  public static final String ACTION_CUSTOMER_UPDATE = "CUSTOMER_UPDATE";
  public static final String ACTION_CUSTOMER_DELETE = "CUSTOMER_DELETE";
  /** 客户级联删除（两模式删除，cascade=true）：带 counts 的删除留痕（审计追加，永不删除）。 */
  public static final String ACTION_CUSTOMER_DELETE_CASCADE = "CUSTOMER_DELETED_CASCADE";
  private final JdbcTemplate jdbcTemplate;
  private final JsonSupport json;
  private final SystemSettingsService settingsService;
  private final TenantScope tenantScope;

  /** 兼容仅做写入（record）的旧调用方/单测；查询路径需带租户的构造器，缺失时 fail-closed。 */
  public AuditService(JdbcTemplate jdbcTemplate, JsonSupport json, SystemSettingsService settingsService) {
    this(jdbcTemplate, json, settingsService, null);
  }

  @org.springframework.beans.factory.annotation.Autowired
  public AuditService(JdbcTemplate jdbcTemplate, JsonSupport json,
      SystemSettingsService settingsService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
    this.settingsService = settingsService;
    this.tenantScope = tenantScope;
  }

  /** 单页上限：与既有 limit 口径一致（AuditCenter 导出按 500 取数）。 */
  public static final int MAX_PAGE_SIZE = 500;

  /** 分页查询结果：items + 总数 + 回显的分页参数（response 形状，前端 TablePagination 直接消费）。 */
  public record PageResult(List<AuditDto> items, long total, int page, int pageSize) {}

  /** 动作字典行：真实动作名 + 该动作的日志条数（下拉与错位告别的依据）。 */
  public record ActionCount(String action, long count) {}

  /**
   * 审计列表（P3，2026-12-19：按当前租户过滤）。
   *
   * <p>fail-closed：{@code tenant_id} 为 NULL 的审计行（如无登录态的 system 事件）对租户
   * 查询不可见；如需系统级可见性由后续批次另行定义。审计查询缺少租户上下文时直接抛错，
   * 不静默退化成全量查询。
   */
  public List<AuditDto> listAudits(String action, String targetType, int limit) {
    Long tenantId = requireAuditTenantId();
    var sql = new StringBuilder("""
        SELECT id, actor, action, target_type, target_id, detail_json, created_at
        FROM audit_log
        WHERE tenant_id = ?
        """);
    var params = new ArrayList<>();
    params.add(tenantId);
    if (action != null && !action.isBlank()) {
      sql.append(" AND action = ?");
      params.add(action);
    }
    if (targetType != null && !targetType.isBlank()) {
      sql.append(" AND target_type = ?");
      params.add(targetType);
    }
    sql.append(" ORDER BY created_at DESC LIMIT ?");
    params.add(Math.min(limit, 500));

    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  /**
   * 服务端过滤 + 分页的审计查询（2026-12-17 审计中心 P1）。
   *
   * <p>三个过滤器：{@code action} 精确匹配真实动作名；{@code targetType} 精确匹配；
   * {@code q} 对 {@code detail_json} 做 LIKE 包含匹配——审计「可追责」的核心载荷
   * （谁改了什么、角色 before/after）从此可被检索，而不是只能翻最近 100 条。
   *
   * <p>总数与明细共用同一段 WHERE：谓词写两遍迟早漂移（一边过滤一边计数不过滤的 bug
   * 用户会看到"总条数比翻页能翻到的多"）。LIKE 的通配符不转义是刻意的：{@code %} 与
   * {@code _} 在 detail_json 文本里极少出现，且这是管理员的检索框，不是越权面——
   * 参数化已保证它不可能变成 SQL 注入。
   *
   * @param action   精确动作名；空白视为不过滤
   * @param targetType 精确目标类型；空白视为不过滤
   * @param q        detail_json 包含的子串；空白视为不过滤
   * @param page     从 0 开始；负数按 0 处理
   * @param pageSize 每页条数；钳制到 [1, {@link #MAX_PAGE_SIZE}]
   */
  public PageResult searchAudits(String action, String targetType, String q, int page, int pageSize) {
    int safePage = Math.max(page, 0);
    int safeSize = Math.min(Math.max(pageSize, 1), MAX_PAGE_SIZE);

    // P3：租户过滤恒在（NULL fail-closed）；总数与明细共享同一段 WHERE
    Long tenantId = requireAuditTenantId();
    var where = new StringBuilder(" WHERE tenant_id = ?");
    var params = new ArrayList<>();
    params.add(tenantId);
    if (action != null && !action.isBlank()) {
      where.append(" AND action = ?");
      params.add(action);
    }
    if (targetType != null && !targetType.isBlank()) {
      where.append(" AND target_type = ?");
      params.add(targetType);
    }
    if (q != null && !q.isBlank()) {
      // CAST(... AS CHAR)：MySQL 8 的 JSON 列上 LIKE 会隐式转文本，显式 CAST 让意图
      // 不依赖服务端方言（与 INSERT 侧 CAST(? AS JSON) 同一风格）
      where.append(" AND CAST(detail_json AS CHAR) LIKE CONCAT('%', ?, '%')");
      params.add(q.trim());
    }
    String baseSql = "FROM audit_log" + where;

    Long total = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) " + baseSql, Long.class, params.toArray());

    var listParams = new ArrayList<>(params);
    listParams.add(safeSize);
    listParams.add((long) safePage * safeSize);
    List<AuditDto> items = jdbcTemplate.query(
        "SELECT id, actor, action, target_type, target_id, detail_json, created_at "
            + baseSql + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        mapper(), listParams.toArray());

    return new PageResult(items, total == null ? 0 : total, safePage, safeSize);
  }

  /**
   * 动作字典：库里真实存在的动作名 + 条数。
   *
   * <p>为什么不是常量清单：审计中心过去的下拉把 LOGIN/SCAN 这类想象中的动作名写死，
   * 与库里 74 种真实动作大面积错位，选中即空表。让下拉读库，动作名错位在结构上不再可能。
   *
   * @return 按条数降序、同数按动作名字典序稳定排序的 {@link ActionCount} 列表
   */
  public List<ActionCount> listActions() {
    // P3 收尾（2026-12-19）：动作字典与 listAudits/searchAudits 同口径按当前租户过滤；
    // NULL 租户行（无登录态 system 事件）fail-closed 不可见。
    Long tenantId = requireAuditTenantId();
    return jdbcTemplate.query(
        """
        SELECT action, COUNT(*) AS cnt
        FROM audit_log
        WHERE tenant_id = ?
        GROUP BY action
        ORDER BY cnt DESC, action ASC
        """,
        (rs, rowNum) -> new ActionCount(rs.getString("action"), rs.getLong("cnt")), tenantId);
  }

  @Transactional
  public void record(String actor, String action, String targetType, String targetId, Map<String, Object> detail) {
    // 显式关闭审计后不再写普通业务事件；但认证事件与审计开关自身变更不受开关屏蔽
    if ((action == null || !ALWAYS_RECORDED_ACTIONS.contains(action))
        && !settingsService.auditLogEnabled()) {
      return;
    }
    String resolvedActor = resolveActor(actor);
    jdbcTemplate.update(
        """
        INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, tenant_id)
        VALUES (?, ?, ?, ?, CAST(? AS JSON), ?)
        """,
        resolvedActor, action, targetType, targetId, json.write(detail == null ? Map.of() : detail),
        actorTenantId(resolvedActor));
  }

  /** 审计查询租户：缺失租户上下文时 fail-closed（绝不退化为全量查询）。 */
  private Long requireAuditTenantId() {
    if (tenantScope == null) {
      throw new IllegalStateException("审计查询缺少租户上下文（fail-closed）");
    }
    return tenantScope.requireTenantId();
  }

  /**
   * 审计行的租户 ID（P2-c：audit_log 落库即带客户隔离标识）。
   *
   * <p>audit_log 没有业务归属链，只能按操作人推断（与 V41 回填同源：
   * {@code actor → sys_user.tenant_id}）；操作人是 {@code system} / 已删用户时
   * 如实返回 null（列可空，fail-closed）。失败只 WARN 不阻断审计——审计绝不能因为
   * 一次附加标识的取数失败而丢留痕。
   */
  private Long actorTenantId(String actor) {
    if (actor == null || "system".equals(actor)) {
      return null;
    }
    try {
      List<Long> tenantIds = jdbcTemplate.query(
          "SELECT tenant_id FROM sys_user WHERE username = ?",
          (rs, rowNum) -> rs.getObject(1) == null ? null : rs.getLong(1), actor);
      return tenantIds.isEmpty() ? null : tenantIds.get(0);
    } catch (RuntimeException ex) {
      log.warn("操作人租户 ID 读取失败（audit_log.tenant_id 留 NULL）: actor={}", actor, ex);
      return null;
    }
  }

  /**
   * 审计主体：优先取当前登录用户。
   *
   * <p>历史实现把所有增删改都记成 {@code "system"}，事后无法追责；现在若调用方未提供
   * 真实主体，则从请求上下文取登录用户名（未登录时才回落为 {@code system}）。
   */
  private String resolveActor(String actor) {
    if (actor != null && !actor.isBlank() && !"system".equals(actor)) {
      return actor;
    }
    AuthService.SessionUser user = TenantContext.get();
    if (user != null && user.username() != null && !user.username().isBlank()) {
      return user.username();
    }
    return "system";
  }

  private RowMapper<AuditDto> mapper() {
    return (rs, rowNum) -> new AuditDto(
        rs.getLong("id"),
        rs.getString("actor"),
        rs.getString("action"),
        rs.getString("target_type"),
        rs.getString("target_id"),
        json.readMap(rs.getString("detail_json")),
        instant(rs, "created_at"));
  }

  private Instant instant(ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}