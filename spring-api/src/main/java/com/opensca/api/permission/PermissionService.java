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
   * 单一角色已授予且权限未停用的权限串集合。
   *
   * <p>单值入口保持原样存在，只是为了不逼所有既有调用点改签名；实现委托给集合版本，
   * 保证"单值"与"多角色"永远同一套口径（两边各写一份判定迟早漂移）。
   *
   * @param role 角色串（如 {@code ADMIN} / {@code USER}）；null 或空白直接返回空集，不查库
   * @return 权限串集合；角色无授权时为空集
   */
  public Set<String> grantedTo(String role) {
    if (role == null || role.isBlank()) {
      return Set.of();
    }
    return grantedTo(Set.of(role));
  }

  /**
   * 多角色下的有效授权：集合里每个角色授权的**并集**（R21）。
   *
   * <p>为什么是并集：标准 RBAC 下用户的权限是其全部角色授权的和；取交集会让"多加一个角色"
   * 反而更没权限，取第一个角色则等于退化成单角色、多角色白做。
   *
   * <p>为什么逐角色查而不是一条 {@code IN (?, ?, …)}：角色数是个位数（最多几个），逐角色复用
   * 同一个 SQL 与同一处 {@code enabled = 1} 过滤，判定口径只有一条路径；拼占位符会多出一段
   * 动态 SQL，而"停用位在联表处过滤"这条约束已经由 {@link #GRANTED_SQL} 守住。
   *
   * <p>ADMIN 在这里**不特殊化**：管理员"恒有全部"是判定侧的口径（{@link PermissionGuard}、
   * {@code AuthController} 的 catalog 展开），本方法只回答"这些角色被授了什么"。
   *
   * @param roles 角色集合；null 或空集直接返回空集，不查库
   * @return 并集；无授权时为空集（不是 null）
   */
  public Set<String> grantedTo(Set<String> roles) {
    if (roles == null || roles.isEmpty()) {
      return Set.of();
    }
    Set<String> union = new LinkedHashSet<>();
    for (String role : roles) {
      if (role == null || role.isBlank()) {
        continue;
      }
      union.addAll(grantedForRole(role));
    }
    // 空集返回不可变常量；非空保持 LinkedHashSet 的插入序（角色按迭代顺序，结果稳定）
    return union.isEmpty() ? Set.of() : Collections.unmodifiableSet(union);
  }

  /** 单个角色的一次查询：归一化大小写后联表取"启用中"的授权。 */
  private Set<String> grantedForRole(String role) {
    // 统一大写再查：role_code 由 UserAdminService 以大写入库，而管理员判定的大小写不敏感，
    // 意味着 sys_user.role 里可能出现 'admin'/'user'——不归一化的话这类用户过得了管理员判定，
    // 却拿到空授权集，每个带注解的动作都会失败。
    List<String> granted =
        jdbcTemplate.queryForList(GRANTED_SQL, String.class, role.trim().toUpperCase(Locale.ROOT));
    return new LinkedHashSet<>(granted);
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
