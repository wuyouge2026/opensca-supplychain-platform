package com.opensca.api.permission;

import com.opensca.api.audit.AuditService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 角色授权的覆盖式保存。
 *
 * <p>为什么单独成一个服务，而不是留在控制器里：覆盖式保存不是一条 SQL，而是
 * 「读旧授权 → DELETE 该角色全部授权 → 逐条 INSERT → 写审计」四步。若每条语句各自提交：
 * <ul>
 *   <li>{@link PermissionService#grantedTo} 在每个带权限注解的请求上都会读 {@code role_permission}，
 *       并发请求恰好落在 DELETE 与 INSERT 之间时会看到该角色「无授权」——**不需要任何故障**就会 403；
 *   <li>审计 INSERT 失败时权限变更已经提交，留下一条没有留痕的安全配置变更。
 * </ul>
 *
 * <p>因此 {@link #save} 标 {@code @Transactional}：读者在提交前只看到旧值、提交后只看到新值，
 * 不存在半套授权；审计经 {@link AuditService#record} 的 REQUIRED 传播加入本事务，失败则整体回滚。
 *
 * <p>残余风险：两个管理员并发保存同一角色是「后写者赢」，没有乐观锁/版本号；每个事务的审计 diff
 * 基于自己读到的事务快照，因此并发保存时后提交那次的 {@code added}/{@code removed} 可能不含前一次
 * 刚做的改动。这是管理员覆盖语义下的审计精度问题，不是普通用户可触发的权限窗口。
 */
@Service
public class PermissionAdminService {

  private static final String TARGET_ROLE_PERMISSION = "role_permission";

  /** {@code sys_user.role} 的全部取值；其它值说明调用方写错了，不是"新角色"。 */
  private static final Set<String> ROLES = Set.of("ADMIN", "USER");

  private static final String PERMISSION_CODES_SQL = "SELECT code FROM permission";

  /** 读旧的原始授权行（不过滤 enabled，理由见 {@link PermissionController} 类注释）。 */
  private static final String ROLE_GRANTS_SQL =
      "SELECT permission FROM role_permission WHERE role_code = ?";

  private static final String DELETE_GRANTS_SQL =
      "DELETE FROM role_permission WHERE role_code = ?";

  private static final String INSERT_GRANT_SQL =
      "INSERT INTO role_permission (role_code, permission) VALUES (?, ?)";

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public PermissionAdminService(JdbcTemplate jdbcTemplate, AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  /**
   * 覆盖式保存某角色的授权（调用方须已通过管理员准入）。
   *
   * @param roleCode 角色（{@code ADMIN} / {@code USER}，大小写不敏感）
   * @param permissions 完整权限数组；语义是"保存后该角色恰好拥有这些权限"，空数组表示全部回收
   * @return 该角色的新状态 {@code {roleCode, permissions}}
   * @throws IllegalArgumentException 角色不在 ADMIN/USER、权限串为空/空白、或权限码在
   *     permission 表中不存在时（由全局异常处理器转成 400）
   */
  @Transactional
  public Map<String, Object> save(String roleCode, List<String> permissions) {
    // 校验全部前置：任何一项不合法都在 DELETE 之前抛出，避免"400 了但授权已被清空"。
    String role = normalizeRole(roleCode);
    List<String> requested = normalizePermissions(permissions);
    Set<String> known =
        new LinkedHashSet<>(jdbcTemplate.queryForList(PERMISSION_CODES_SQL, String.class));
    List<String> unknown = requested.stream().filter(code -> !known.contains(code)).toList();
    if (!unknown.isEmpty()) {
      throw new IllegalArgumentException("未知权限点：" + String.join(", ", unknown));
    }

    List<String> before = jdbcTemplate.queryForList(ROLE_GRANTS_SQL, String.class, role);
    List<String> added = requested.stream().filter(code -> !before.contains(code)).toList();
    List<String> removed = before.stream().filter(code -> !requested.contains(code)).toList();

    jdbcTemplate.update(DELETE_GRANTS_SQL, role);
    for (String code : requested) {
      jdbcTemplate.update(INSERT_GRANT_SQL, role, code);
    }

    // 审计记新增/移除两个数组：只说"改过"无法回答"这次到底拿走了谁的能力"。
    // 动作名沿用控制器上的公开常量：本轮评审明确先不移动其位置（deferred minor），这里只引用。
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("added", added);
    detail.put("removed", removed);
    auditService.record(
        null,
        PermissionController.ACTION_UPDATE_ROLE_PERMISSION,
        TARGET_ROLE_PERMISSION,
        role,
        detail);

    Map<String, Object> saved = new LinkedHashMap<>();
    saved.put("roleCode", role);
    saved.put("permissions", List.copyOf(requested));
    return saved;
  }

  /** 角色归一为大写（与 {@code grantedTo} 查库口径一致）：库里 role_code 由管理端以大写入库。 */
  private static String normalizeRole(String roleCode) {
    String role = roleCode == null ? "" : roleCode.trim().toUpperCase(Locale.ROOT);
    if (!ROLES.contains(role)) {
      throw new IllegalArgumentException("角色只能是 ADMIN 或 USER：" + roleCode);
    }
    return role;
  }

  /**
   * 权限数组归一：去空白、转小写、去重；空串与纯空白项直接拒绝。
   *
   * <p>转小写而不是原样校验：权限串在库与注解里一律小写，界面/脚本传大写是书写差异而不是
   * 另一个权限点；若不归一，它会变成"未知权限"的 400，或者绕过外键直接 500。
   *
   * @param permissions 请求里的权限数组；{@code null} 表示字段缺失，拒绝而不是当成空集
   *     （否则一次误发的 {@code {"permissions": null}} 会清空该角色全部授权）
   */
  private static List<String> normalizePermissions(List<String> permissions) {
    if (permissions == null) {
      throw new IllegalArgumentException("permissions 字段不能为空");
    }
    Set<String> normalized = new LinkedHashSet<>();
    for (String permission : permissions) {
      String code = permission == null ? "" : permission.trim().toLowerCase(Locale.ROOT);
      if (code.isEmpty()) {
        throw new IllegalArgumentException("权限串不能为空（拒绝空串与纯空白项）");
      }
      normalized.add(code);
    }
    return new ArrayList<>(normalized);
  }
}
