package com.opensca.api.bootstrap;

import com.opensca.api.auth.AuthService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * 启动期的角色一致性校验（R23）：{@code sys_user.role} 与 {@code sys_user_role} 推出的主角色比对。
 *
 * <p>为什么需要它：迁移后身份源是关联表，旧列降级为展示字段。两者一旦不一致，现象是
 * "界面显示管理员、实际被拒"或反过来——只会在运行时靠 403 才暴露，排查成本极高。迁移期尤其常见：
 * 旧的用户管理界面只写旧列、手工加过角色、回填漏了一批人，都会造成这种偏差。
 *
 * <p>为什么**只告警、不修数据**（R23）：差异可能是运维有意为之（手工给某人加了第二个角色），
 * 启动时静默改写会掩盖真实配置问题；而且"自动对齐"必须选一边为准，选错就是静默提权或降权。
 *
 * <p>为什么独立成类而不是塞进 {@code DataInitializer} 私有方法：校验逻辑（分组、派生、比较）
 * 需要能被纯 JUnit 直接驱动并断言日志；启动器只负责在合适的时机调用它。
 */
@Component
public class RoleConsistencyChecker {

  private static final Logger log = LoggerFactory.getLogger(RoleConsistencyChecker.class);

  /**
   * 一次查全：左连关联表，得到"每个用户 × 每个角色"的行；没有关联行的用户 role_code 为 null。
   *
   * <p>用 LEFT JOIN 而不是 INNER JOIN：关联行**缺失**恰恰是最需要报出来的不一致（登录时会回退
   * 到旧列，R20），INNER JOIN 会把这类用户整行筛掉，等于只检查了一半。
   */
  private static final String CHECK_SQL =
      """
      SELECT u.id AS user_id, u.username AS username, u.role AS legacy_role, r.code AS role_code
      FROM sys_user u
      LEFT JOIN sys_user_role ur ON ur.user_id = u.id
      LEFT JOIN sys_role r ON r.id = ur.role_id
      ORDER BY u.id
      """;

  private final JdbcTemplate jdbcTemplate;

  public RoleConsistencyChecker(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  /** 查一遍并告警；不抛异常、不改数据（校验失败也不能把服务拦在启动门外）。 */
  public void checkAndWarn() {
    List<RoleRow> rows;
    try {
      rows = jdbcTemplate.query(CHECK_SQL, (rs, rowNum) -> new RoleRow(
          rs.getLong("user_id"),
          rs.getString("username"),
          rs.getString("legacy_role"),
          rs.getString("role_code")));
    } catch (DataAccessException ex) {
      // 观察手段不能变成准入条件：查不了就跳过，但要看得到"为什么跳过"
      log.warn("角色一致性校验跳过：查询 sys_user / sys_user_role 失败（{}）", ex.getMessage());
      return;
    }
    List<String> mismatches = mismatches(rows);
    if (mismatches.isEmpty()) {
      return;
    }
    log.warn(
        "角色一致性校验：{} 个用户的 sys_user.role 与 sys_user_role 推出的主角色不一致"
            + "（只告警、不修改数据，R23）\n  - {}",
        mismatches.size(),
        String.join("\n  - ", mismatches));
  }

  /**
   * 找出不一致的用户（纯函数，便于单测）。
   *
   * <p>比较前把两边都 trim + 大写：历史数据里 {@code sys_user.role} 可能是小写 {@code admin}，
   * 与 {@code AdminGuard} 的大小写不敏感同口径，否则会制造一堆无意义的 WARN。
   *
   * @param rows 每行是"用户 × 关联角色"，用户没有关联行时 {@code joinRole} 为 null
   * @return 每条形如 {@code user=<name>(id=<n>): ...}；全部一致时为空列表
   */
  static List<String> mismatches(List<RoleRow> rows) {
    List<String> mismatches = new ArrayList<>();
    if (rows == null || rows.isEmpty()) {
      return mismatches;
    }

    // 同一用户可能有多行（多角色）；LinkedHashMap 保持按 user_id 的稳定输出顺序
    Map<Long, List<RoleRow>> byUser = new LinkedHashMap<>();
    for (RoleRow row : rows) {
      if (row != null) {
        byUser.computeIfAbsent(row.userId(), ignored -> new ArrayList<>()).add(row);
      }
    }

    for (Map.Entry<Long, List<RoleRow>> entry : byUser.entrySet()) {
      String username = "";
      String legacyRole = null;
      TreeSet<String> joinRoles = new TreeSet<>();
      for (RoleRow row : entry.getValue()) {
        if (username.isEmpty() && row.username() != null) {
          username = row.username();
        }
        if (legacyRole == null) {
          legacyRole = row.legacyRole();
        }
        if (row.joinRole() != null && !row.joinRole().isBlank()) {
          joinRoles.add(row.joinRole());
        }
      }

      // 与运行时同一条派生规则（SessionUser.primaryRole）：两处若各写一份，检查和运行时会给出不同答案
      String primary = AuthService.SessionUser.primaryRole(joinRoles);
      if (Objects.equals(normalize(legacyRole), normalize(primary))) {
        continue;
      }

      String who = "user=" + username + "(id=" + entry.getKey() + ")";
      if (joinRoles.isEmpty()) {
        mismatches.add(
            who + ": sys_user.role=" + describe(legacyRole)
                + "，但 sys_user_role 无记录（登录会回退到旧列，建议补一行关联）");
      } else {
        mismatches.add(
            who + ": sys_user.role=" + describe(legacyRole)
                + " ≠ sys_user_role 推出主角色=" + describe(primary) + "（roles=" + joinRoles + "）");
      }
    }
    return mismatches;
  }

  private static String normalize(String role) {
    if (role == null) {
      return null;
    }
    String text = role.trim();
    return text.isEmpty() ? null : text.toUpperCase(Locale.ROOT);
  }

  private static String describe(String role) {
    return role == null || role.isBlank() ? "(空)" : role;
  }

  /** 一条"用户 × 角色"查询结果；用户没有关联行时 {@code joinRole} 为 null。 */
  record RoleRow(long userId, String username, String legacyRole, String joinRole) {}
}
