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
    // 显式关闭审计后不再写库；但审计开关自身的变更必须留痕（见 ACTION_UPDATE_SYSTEM_CONFIG）
    if (!ACTION_UPDATE_SYSTEM_CONFIG.equals(action) && !settingsService.auditLogEnabled()) {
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