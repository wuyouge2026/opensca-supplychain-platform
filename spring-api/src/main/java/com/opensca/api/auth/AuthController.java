package com.opensca.api.auth;

import com.opensca.api.permission.PermissionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;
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
   * <p>响应新增 {@code permissions}：前端据此决定动作按钮的显隐（Task 7）。其余字段保持原样。
   */
  @GetMapping("/me")
  public Map<String, Object> me(
      @RequestHeader(value = "Authorization", required = false) String authorization) {
    Map<String, Object> user = authService.currentUser(authorization);
    Object role = user.get("role");
    user.put("permissions", permissionsFor(role == null ? null : role.toString()));
    return user;
  }

  /**
   * 当前用户实际可执行的权限串。
   *
   * <p>ADMIN 走「恒有全部」：从 catalog 展开，但**按 {@code enabled = 1} 过滤**（R8）。catalog
   * 刻意包含停用项（权限矩阵页要能看到并重新启用），直接展开会把已停用的权限也广告出去，
   * 用户点了却被拦截器拒——「界面允许、后端拒绝」是最难排查的一类不一致。
   *
   * <p>非 ADMIN 走 {@link PermissionService#grantedTo}：它的 SQL 已在联表处过滤停用位，与拦截器
   * 判权同源，界面显示什么就真能做什么。
   *
   * @param role 当前角色；null 时 grantedTo 直接返回空集（不查库）
   */
  private List<String> permissionsFor(String role) {
    if ("ADMIN".equals(role)) {
      return permissionService.catalog().stream()
          .filter(permission -> Boolean.TRUE.equals(permission.get("enabled")))
          .map(permission -> String.valueOf(permission.get("code")))
          .toList();
    }
    return List.copyOf(permissionService.grantedTo(role));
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

  public record LoginResponse(
      String token,
      String tokenType,
      long expiresAt,
      Map<String, Object> user) {}
}
