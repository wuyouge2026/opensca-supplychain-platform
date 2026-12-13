package com.opensca.api.permission;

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
 * 角色 → 动作权限矩阵接口（仅 ADMIN，准入由 {@code AuthInterceptor.ADMIN_ENDPOINTS} 的前缀规则负责）。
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
  public static final String ACTION_UPDATE_ROLE_PERMISSION = "UPDATE_ROLE_PERMISSION";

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
   * <p>校验（角色、权限码、空白项）、覆盖写入与审计都在 {@link PermissionAdminService#save} 的
   * 同一个事务内完成；本方法只负责把请求体转成权限数组。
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
    return permissionAdminService.save(roleCode, request == null ? null : request.permissions());
  }

  /**
   * 保存请求体。
   *
   * @param permissions 该角色保存后应拥有的完整权限列表（覆盖语义）
   */
  public record PermissionsRequest(List<String> permissions) {}
}
