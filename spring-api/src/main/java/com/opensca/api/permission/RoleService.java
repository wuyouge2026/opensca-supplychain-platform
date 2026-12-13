package com.opensca.api.permission;

import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 用户 → 角色集合（迁移后的唯一身份源）。
 *
 * <p>为什么放在 {@code permission} 包而不是 {@code auth}：数据的读侧是"授权"的一部分，和
 * {@link PermissionService} 一起构成"角色 → 权限"链条的前半段；{@code auth} 包只负责令牌签发与
 * 会话解析，不直接查角色表。这样 {@code AuthService} 依赖本类（auth → permission）而不是反过来，
 * 依赖方向与"会话从权限数据里取角色"的真实关系一致。
 *
 * <p>为什么读 {@code sys_user_role} 而不再读 {@code sys_user.role}：后者已降级为展示字段，
 * 多角色的唯一事实来源是关联表（R20）。任何新增的判权路径都应经由本类取集合。
 *
 * <p>为什么统一大写：{@code sys_role.code} 以大写入库（V2/DataInitializer/UserAdminService 都是），
 * 但关联表是人工可维护的数据，历史脚本可能写入小写。归一化只做一次、放在入口，免得每个调用方
 * 各自 {@code equalsIgnoreCase} 一遍——那正是判定口径漂移的起点。
 *
 * <p>为什么不做缓存：角色数据量与权限表同量级（个位数到几十行），每次请求查一次可忽略；
 * 缓存会引入"管理员改了角色、在线用户仍按旧集合判权"的一致性问题，与 {@link PermissionService}
 * 的取舍保持一致。
 */
@Service
public class RoleService {

  private static final String ROLES_OF_SQL =
      """
      SELECT r.code FROM sys_user_role ur
      JOIN sys_role r ON r.id = ur.role_id
      WHERE ur.user_id = ?
      """;

  private final JdbcTemplate jdbcTemplate;

  public RoleService(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  /**
   * 用户的角色集合（大写、去重、按字典序）。
   *
   * @param userId 用户 ID
   * @return 角色码集合；用户没有任何关联行时返回**空集**（不是 null，调用方直接 stream/contains）
   */
  public Set<String> rolesOf(long userId) {
    List<String> codes = jdbcTemplate.queryForList(ROLES_OF_SQL, String.class, userId);
    TreeSet<String> roles = new TreeSet<>();
    for (String code : codes) {
      // 关联表允许人工维护：空串/null 角色码会污染主角色推导（空串排第一，role() 变成空串），入口丢弃
      if (code == null || code.isBlank()) {
        continue;
      }
      roles.add(code.trim().toUpperCase(Locale.ROOT));
    }
    // 空集合返回不可变常量；非空用 TreeSet 保证迭代顺序稳定（/me 的 roles 数组与日志）
    return roles.isEmpty() ? Set.of() : Collections.unmodifiableSet(roles);
  }
}
