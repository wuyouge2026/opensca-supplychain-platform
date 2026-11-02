package com.opensca.api.auth;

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
  public LoginResponse login(@Valid @RequestBody LoginRequest request) {
    return authService.login(request.username(), request.password());
  }

  @PostMapping(
      value = "/login",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public LoginResponse loginForm(
      @RequestParam String username,
      @RequestParam String password) {
    return authService.login(username, password);
  }

  @GetMapping("/me")
  public Map<String, Object> me(@RequestHeader(value = "Authorization", required = false) String authorization) {
    return authService.currentUser(authorization);
  }

  /**
   * A-09：修改自身口令（首登强制改密的落地端点）。成功后签发新会话令牌。
   */
  @PostMapping(value = "/password", consumes = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> changePassword(
      @RequestHeader(value = "Authorization", required = false) String authorization,
      @Valid @RequestBody ChangePasswordRequest request) {
    return authService.changePassword(authorization, request.currentPassword(), request.newPassword());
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
