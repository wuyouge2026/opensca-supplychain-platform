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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 角色 → 动作权限矩阵接口（仅 ADMIN，准入由 {@code AuthInterceptor.ADMIN_ENDPOINTS} 的前缀规则负责）。
 *
 * <p>为什么读写都放在这一层、不新建 Service：矩阵的读只有两次现有查询（
 * {@link PermissionService#catalog()} / {@link PermissionService#grantsByRole()}），写只有
 * "校验后 DELETE + INSERT"，没有业务规则可复用；为它再套一层服务会多出一个只转发的类。
 *
 * <p>为什么保存不套事务：写之前已把「角色合法、每个权限码都在 permission 表里、集合去重后无空项」
 * 全部校验完，DELETE 之后 INSERT 不会再因逻辑原因失败（外键必然满足、联合主键已被去重挡住）；
 * 剩下的只有数据库自身故障。本仓库的写事务放在服务层，控制器不加事务，沿用同一分层。
 *
 * <p>为什么读授权时取 {@code role_permission} 原始行而不是 {@link PermissionService#grantedTo}：
 * 后者会过滤 {@code enabled = 0} 的权限，那样"这次保存删掉了某个停用权限的授权行"就不会出现在
 * 审计的 {@code removed} 里——审计看不到真正被拿走的东西。
 */
@RestController
@RequestMapping("/api/system/permissions")
public class PermissionController {

  /** 审计动作名：与其它动作常量一样集中声明，避免字符串散落。 */
  public static final String ACTION_UPDATE_ROLE_PERMISSION = "UPDATE_ROLE_PERMISSION";

  private static final String TARGET_ROLE_PERMISSION = "role_permission";

  /** {@code sys_user.role} 的全部取值；其它值说明调用方写错了，不是"新角色"。 */
  private static final Set<String> ROLES = Set.of("ADMIN", "USER");

  private static final String PERMISSION_CODES_SQL = "SELECT code FROM permission";

  /** 读旧的原始授权行（不过滤 enabled，理由见类注释）。 */
  private static final String ROLE_GRANTS_SQL =
      "SELECT permission FROM role_permission WHERE role_code = ?";

  private static final String DELETE_GRANTS_SQL =
      "DELETE FROM role_permission WHERE role_code = ?";

  private static final String INSERT_GRANT_SQL =
      "INSERT INTO role_permission (role_code, permission) VALUES (?, ?)";

  private final PermissionService permissionService;
  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;

  public PermissionController(
      PermissionService permissionService, JdbcTemplate jdbcTemplate, AuditService auditService) {
    this.permissionService = permissionService;
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
  }

  /**
   * 权限矩阵读取（管理员）。
   *
   * <p>{@code catalog} 与 {@code grants} 原样返回，**不过滤** {@code enabled = 0} 的行：
   * 停用的权限仍要展示（便于重新启用），且其授权行必须保持可见，否则保存覆盖时会被静默删掉。
   * {@code adminAlwaysAll} 是给界面说明"管理员列恒为全选、不可编辑"用的字面量。
   *
   * @return {@code {catalog, grants, adminAlwaysAll}}
   */
  @GetMapping
  public Map<String, Object> matrix() {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("catalog", permissionService.catalog());
    state.put("grants", permissionService.grantsByRole());
    state.put("adminAlwaysAll", true);
    return state;
  }

  /**
   * 覆盖式保存某角色的授权（管理员）。
   *
   * @param roleCode 角色（{@code ADMIN} / {@code USER}，大小写不敏感）
   * @param request 完整权限数组；语义是"保存后该角色恰好拥有这些权限"，空数组表示全部回收
   * @return 该角色的新状态 {@code {roleCode, permissions}}
   * @throws IllegalArgumentException 角色不在 ADMIN/USER、权限串为空/空白、或权限码在
   *     permission 表中不存在时（由全局异常处理器转成 400）
   */
  @PutMapping("/{roleCode}")
  @NoPermissionRequired
  public Map<String, Object> save(
      @PathVariable String roleCode, @RequestBody PermissionsRequest request) {

    // 校验全部前置：任何一项不合法都在 DELETE 之前抛出，避免"400 了但授权已被清空"。
    String role = normalizeRole(roleCode);
    List<String> requested = normalizePermissions(request == null ? null : request.permissions());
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

    // 审计记新增/移除两个数组：只说"改过"无法回答"这次到底拿走了谁的能力"
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("added", added);
    detail.put("removed", removed);
    auditService.record(null, ACTION_UPDATE_ROLE_PERMISSION, TARGET_ROLE_PERMISSION, role, detail);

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

  /**
   * 保存请求体。
   *
   * @param permissions 该角色保存后应拥有的完整权限列表（覆盖语义）
   */
  public record PermissionsRequest(List<String> permissions) {}
}
