package com.opensca.api.permission;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 角色 → 动作权限的只读查询服务。
 *
 * <p>为什么判定放在 SQL 里而不是查回来再筛：{@code permission.enabled=0} 表示"全局停用该动作"，
 * 必须在联表处过滤。若先把授权全查回来、再在内存里按启用位丢弃，未来加缓存或改联表时很容易
 * 绕过停用位；SQL 只有一条路径，"停用"与"未授予"自然等价。
 *
 * <p>为什么不做缓存：权限数据量 < 20 行（见设计文档），每次请求查一次可忽略；缓存会引入
 * "管理员改了权限、在线用户仍按旧集合判定"的一致性问题。
 */
@Service
public class PermissionService {

  /** 角色的**有效**授权：只取启用中的权限。 */
  private static final String GRANTED_SQL =
      """
      SELECT rp.permission FROM role_permission rp
      JOIN permission p ON p.code = rp.permission
      WHERE rp.role_code = ? AND p.enabled = 1
      """;

  /**
   * 管理界面用的原始授权行。
   *
   * <p>刻意不联 {@code permission} 过滤启用位：界面要展示的是"配置中授了什么"，
   * 停用的权限仍保留授权行（重新启用即恢复）。这里若过滤，管理员保存矩阵时会把这些
   * 授权行一并删掉——那是数据丢失，不是"停用"。
   */
  private static final String GRANTS_BY_ROLE_SQL =
      "SELECT role_code, permission FROM role_permission ORDER BY role_code, permission";

  private static final String CATALOG_SQL =
      """
      SELECT code, name, module, description, enabled
      FROM permission
      ORDER BY module, code
      """;

  private final JdbcTemplate jdbcTemplate;

  public PermissionService(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  /**
   * 角色已授予且权限未停用的权限串集合。
   *
   * @param role 角色串（{@code sys_user.role}，如 {@code ADMIN} / {@code USER}）；null 或空白
   *     直接返回空集，不查库
   * @return 权限串集合；角色无授权时为空集
   */
  public Set<String> grantedTo(String role) {
    if (role == null || role.isBlank()) {
      return Set.of();
    }
    // 统一大写再查：role_code 由 UserAdminService 以大写入库，而管理员判定的大小写不敏感，
    // 意味着 sys_user.role 里可能出现 'admin'/'user'——不归一化的话这类用户过得了管理员判定，
    // 却拿到空授权集，每个带注解的动作都会失败。
    List<String> granted =
        jdbcTemplate.queryForList(GRANTED_SQL, String.class, role.trim().toUpperCase(Locale.ROOT));
    return Collections.unmodifiableSet(new LinkedHashSet<>(granted));
  }

  /**
   * 全部角色的原始授权（供权限矩阵页展示勾选状态）。
   *
   * @return 角色 → 权限串列表；无授权时为空映射
   */
  public Map<String, List<String>> grantsByRole() {
    List<Map<String, Object>> rows = jdbcTemplate.queryForList(GRANTS_BY_ROLE_SQL);
    Map<String, List<String>> grants = new LinkedHashMap<>();
    for (Map<String, Object> row : rows) {
      String role = (String) row.get("role_code");
      String permission = (String) row.get("permission");
      grants.computeIfAbsent(role, ignored -> new ArrayList<>()).add(permission);
    }
    return grants;
  }

  /**
   * 权限清单（含停用项：管理界面要能看到并重新启用）。
   *
   * @return 每项含 {@code code|name|module|description|enabled}
   */
  public List<Map<String, Object>> catalog() {
    return jdbcTemplate.query(
        CATALOG_SQL,
        (rs, rowNum) -> {
          Map<String, Object> permission = new LinkedHashMap<>();
          permission.put("code", rs.getString("code"));
          permission.put("name", rs.getString("name"));
          permission.put("module", rs.getString("module"));
          permission.put("description", rs.getString("description"));
          permission.put("enabled", rs.getBoolean("enabled"));
          return permission;
        });
  }
}
