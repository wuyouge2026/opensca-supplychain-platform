package com.opensca.api.permission;

import com.opensca.api.audit.AuditService;
import com.opensca.api.security.AdminGuard;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 角色 → 动作权限矩阵接口（仅 ADMIN）。
 *
 * <p>准入是两道门，不是一道：{@code AuthInterceptor.ADMIN_ENDPOINTS} 的前缀规则是**第一道**
 * （请求进入控制器之前就拒绝），本类两个处理器各自再调 {@link AdminGuard#requireAdmin()} 是
 * **第二道**（沿用设计 §5.6「沿用 AdminGuard」，与本仓库其它管理接口一致）。为什么两道都要：
 * 前缀规则依赖拦截器把"路径"和"路由"对齐，历史上有过未解码路径（{@code /api/system/%70ermissions}）
 * 绕过前缀匹配却被 Spring 路由到本控制器的实例；只靠第一道时，这类不一致直接等于越权。
 * 加一道在方法里的判定，使拦截器规则失效时这里仍然 403。
 *
 * <p>写方法标注 {@link NoPermissionRequired}：本接口不参与「动作权限码」判定（7 个码里没有
 * "管理权限矩阵"这一项），它的准入门是上面的管理员判定，而不是 role_permission 表。
 *
 * <p>读：直接透传 {@link PermissionService} 的两次查询（catalog / grantsByRole），刻意不过滤
 * 停用项——矩阵页要能看到它们，否则保存覆盖时停用权限的授权行会被静默删掉。
 *
 * <p>写：委托 {@link PermissionAdminService}。DELETE、逐条 INSERT 与审计必须落在同一个事务里，
 * 事务边界因此放在服务层（本仓库的写事务一律在服务层，见 {@code AuditService} 等）。
 *
 * <p>为什么保存不在本层做并发控制：覆盖式保存是管理员操作，语义就是「后写者赢」；事务只保证
 * 读者观察不到中间态、以及审计失败时授权变更回滚。事务内读旧值算 diff 的审计精度问题在
 * {@link PermissionAdminService} 类注释里说明。
 */
@RestController
@RequestMapping("/api/system/permissions")
public class PermissionController {

  /** 审计动作名：与其它动作常量一样集中声明，避免字符串散落。 */
  public static final String ACTION_UPDATE_ROLE_PERMISSION = AuditService.ACTION_UPDATE_ROLE_PERMISSION;

  private final PermissionService permissionService;
  private final PermissionAdminService permissionAdminService;

  public PermissionController(
      PermissionService permissionService, PermissionAdminService permissionAdminService) {
    this.permissionService = permissionService;
    this.permissionAdminService = permissionAdminService;
  }

  /**
   * 权限矩阵读取（管理员）。
   *
   * <p>{@code catalog} 与 {@code grants} 原样返回，**不过滤** {@code enabled = 0} 的行：
   * 停用的权限仍要展示（便于重新启用），且其授权行必须保持可见，否则保存覆盖时会被静默删掉。
   * {@code adminAlwaysAll} 是给界面说明"管理员列恒为全选、不可编辑"用的字面量。
   *
   * @return {@code {catalog, grants, adminAlwaysAll}}
   * @throws com.opensca.api.common.ForbiddenException 非管理员（由 {@link AdminGuard} 判定）
   */
  @GetMapping
  public Map<String, Object> matrix() {
    AdminGuard.requireAdmin();
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("catalog", permissionService.catalog());
    state.put("grants", permissionService.grantsByRole());
    state.put("adminAlwaysAll", true);
    return state;
  }

  /**
   * 覆盖式保存某角色的授权（管理员）。
   *
   * <p>校验（角色、权限码、空白项）、覆盖写入与审计都在 {@link PermissionAdminService#save} 的
   * 同一个事务内完成；本方法只负责把请求体转成权限数组。
   *
   * @param roleCode 角色（{@code ADMIN} / {@code USER}，大小写不敏感）
   * @param request 完整权限数组；语义是"保存后该角色恰好拥有这些权限"，空数组表示全部回收
   * @return 该角色的新状态 {@code {roleCode, permissions}}
   * @throws IllegalArgumentException 角色不在 ADMIN/USER、权限串为空/空白、或权限码在
   *     permission 表中不存在时（由全局异常处理器转成 400）
   * @throws com.opensca.api.common.ForbiddenException 非管理员（由 {@link AdminGuard} 判定）
   */
  @PutMapping("/{roleCode}")
  @NoPermissionRequired
  public Map<String, Object> save(
      @PathVariable String roleCode, @RequestBody PermissionsRequest request) {
    AdminGuard.requireAdmin();
    return permissionAdminService.save(roleCode, request == null ? null : request.permissions());
  }

  /**
   * 保存请求体。
   *
   * @param permissions 该角色保存后应拥有的完整权限列表（覆盖语义）
   */
  public record PermissionsRequest(List<String> permissions) {}
}