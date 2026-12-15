package com.opensca.api.audit;

import com.opensca.api.config.JsonSupport;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.SystemSettingsService;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

  /**
   * 审计开关自身的变更动作：它不被开关屏蔽。
   *
   * <p>否则会出现“谁把审计关了”这件事本身没有记录的死角——而关掉审计正是最需要留痕的动作。
   */
  public static final String ACTION_UPDATE_SYSTEM_CONFIG = "UPDATE_SYSTEM_CONFIG";
  /** 认证事件：即使运行时审计开关关闭，登录成功/失败也必须留痕。 */
  public static final String ACTION_AUTH_LOGIN_SUCCESS = "AUTH_LOGIN_SUCCESS";
  public static final String ACTION_AUTH_LOGIN_FAILED = "AUTH_LOGIN_FAILED";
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
  private final JdbcTemplate jdbcTemplate;
  private final JsonSupport json;
  private final SystemSettingsService settingsService;

  public AuditService(JdbcTemplate jdbcTemplate, JsonSupport json, SystemSettingsService settingsService) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
    this.settingsService = settingsService;
  }

  public List<AuditDto> listAudits(String action, String targetType, int limit) {
    var sql = new StringBuilder("""
        SELECT id, actor, action, target_type, target_id, detail_json, created_at
        FROM audit_log
        WHERE 1=1
        """);
    var params = new ArrayList<>();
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

  @Transactional
  public void record(String actor, String action, String targetType, String targetId, Map<String, Object> detail) {
    // 显式关闭审计后不再写普通业务事件；但认证事件与审计开关自身变更不受开关屏蔽
    if ((action == null || !ALWAYS_RECORDED_ACTIONS.contains(action))
        && !settingsService.auditLogEnabled()) {
      return;
    }
    jdbcTemplate.update(
        """
        INSERT INTO audit_log (actor, action, target_type, target_id, detail_json)
        VALUES (?, ?, ?, ?, CAST(? AS JSON))
        """,
        resolveActor(actor), action, targetType, targetId, json.write(detail == null ? Map.of() : detail));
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