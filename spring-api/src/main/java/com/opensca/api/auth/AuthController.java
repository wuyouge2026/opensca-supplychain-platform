package com.opensca.api.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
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

  public AuthController(AuthService authService) {
    this.authService = authService;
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

  @GetMapping("/me")
  public Map<String, Object> me(@RequestHeader(value = "Authorization", required = false) String authorization) {
    return authService.currentUser(authorization);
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
