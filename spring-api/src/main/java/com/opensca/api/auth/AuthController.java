package com.opensca.api.auth;

import com.opensca.api.permission.PermissionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
  private final AuthService authService;
  private final PermissionService permissionService;

  public AuthController(AuthService authService, PermissionService permissionService) {
    this.authService = authService;
    this.permissionService = permissionService;
  }

  @PostMapping(value = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
  public LoginResponse login(
      @Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
    return authService.login(request.username(), request.password(), clientIp(httpRequest));
  }

  @PostMapping(
      value = "/login",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public LoginResponse loginForm(
      @RequestParam String username,
      @RequestParam String password,
      HttpServletRequest httpRequest) {
    return authService.login(username, password, clientIp(httpRequest));
  }

  /**
   * 当前登录用户。
   *
   * <p>响应同时带三个字段（迁移期的新旧并存）：
   * <ul>
   *   <li>{@code role}：主角色（R20 派生：含 ADMIN 取 ADMIN，否则字典序第一个），旧前端只读它；</li>
   *   <li>{@code roles}：角色数组，新前端据此算 {@code isAdmin = roles.includes('ADMIN')}；</li>
   *   <li>{@code permissions}：角色集合的授权并集（管理员按 {@code enabled} 展开 catalog）。</li>
   * </ul>
   *
   * <p>三个字段都从同一份角色集合派生，不可能互相矛盾。
   */
  /**
   * 自助修改口令（A-09 首登强制改密）：校验当前口令，更新哈希并清除强制标记，签发新令牌。
   *
   * <p>无需单独权限：任意已登录用户都可以改自己的口令。
   */
  @PostMapping(value = "/password", consumes = MediaType.APPLICATION_JSON_VALUE)
  public LoginResponse changePassword(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      @Valid @RequestBody ChangePasswordRequest request) {
    return authService.changePassword(authorization, request.currentPassword(), request.newPassword());
  }

  @GetMapping("/me")
  public Map<String, Object> me(
      @RequestHeader(value = "Authorization", required = false) String authorization) {
    Map<String, Object> user = authService.currentUser(authorization);
    Set<String> roles = rolesOf(user);
    // 保证字段一定存在：老的会话对象/测试替身可能只带 role 单值，前端拿到 null 会崩在 includes()
    user.put("roles", roles);
    user.put("permissions", permissionsFor(roles));
    return user;
  }

  /**
   * 从会话响应里取角色集合。
   *
   * <p>优先 {@code roles}（迁移后的规范字段）；只有单值 {@code role} 时包成单元素集合，
   * 与 {@code AuthService.parseToken} 的存量令牌回退同口径——两端对"老会话"的解释必须一致。
   */
  private static Set<String> rolesOf(Map<String, Object> user) {
    Object claimed = user.get("roles");
    if (claimed instanceof Collection<?> values) {
      Set<String> roles = new LinkedHashSet<>();
      for (Object value : values) {
        if (value == null) {
          continue;
        }
        String role = String.valueOf(value).trim();
        if (!role.isEmpty()) {
          roles.add(role);
        }
      }
      return roles;
    }
    Object single = user.get("role");
    if (single != null && !String.valueOf(single).isBlank()) {
      return Set.of(String.valueOf(single).trim());
    }
    return Set.of();
  }

  /**
   * 当前用户实际可执行的权限串。
   *
   * <p>ADMIN 走「恒有全部」：集合里任一角色为 ADMIN 即从 catalog 展开，但**按
   * {@code enabled = 1} 过滤**（R8）。catalog 刻意包含停用项（权限矩阵页要能看到并重新启用），
   * 直接展开会把已停用的权限也广告出去，用户点了却被拦截器拒——「界面允许、后端拒绝」是最难
   * 排查的一类不一致。
   *
   * <p>非 ADMIN 走 {@link PermissionService#grantedTo(Set)}：它的 SQL 已在联表处过滤停用位，
   * 且对集合取并集，与拦截器判权同源，界面显示什么就真能做什么。
   *
   * @param roles 当前用户角色集合；空集时 grantedTo 直接返回空集（不查库）
   */
  private List<String> permissionsFor(Set<String> roles) {
    if (roles.contains("ADMIN")) {
      return permissionService.catalog().stream()
          .filter(permission -> Boolean.TRUE.equals(permission.get("enabled")))
          .map(permission -> String.valueOf(permission.get("code")))
          .toList();
    }
    return List.copyOf(permissionService.grantedTo(roles));
  }

  /**
   * 取来源 IP 用于登录节流。
   *
   * <p>平台前面有 nginx（同源反代），`getRemoteAddr()` 永远是网关地址，直接用它做
   * IP 维度会让所有用户共用一个计数桶——必须优先取代理写入的真实来源。顺序：
   * X-Real-IP（本仓库 nginx 配置会写） → X-Forwarded-For 第一跳 → remoteAddr。
   * 注意：这些头可被客户端伪造，因此它只作为"降低爆破吞吐"的辅助维度，
   * 账号维度仍是主判据，不把 IP 当鉴权依据。
   */
  static String clientIp(HttpServletRequest request) {
    if (request == null) {
      return null;
    }
    String realIp = request.getHeader("X-Real-IP");
    if (realIp != null && !realIp.isBlank()) {
      return realIp.trim();
    }
    String forwarded = request.getHeader("X-Forwarded-For");
    if (forwarded != null && !forwarded.isBlank()) {
      int comma = forwarded.indexOf(',');
      String first = comma > 0 ? forwarded.substring(0, comma) : forwarded;
      if (!first.isBlank()) {
        return first.trim();
      }
    }
    return request.getRemoteAddr();
  }

  public record LoginRequest(
      @NotBlank(message = "用户名不能为空") String username,
      @NotBlank(message = "密码不能为空") String password) {}

  public record ChangePasswordRequest(
      @NotBlank(message = "当前口令不能为空") String currentPassword,
      @NotBlank(message = "新口令不能为空") String newPassword) {}

  public record LoginResponse(
      String token,
      String tokenType,
      long expiresAt,
      Map<String, Object> user) {}
}
