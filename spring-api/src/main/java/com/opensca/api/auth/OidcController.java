package com.opensca.api.auth;

import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * OIDC 登录端点（G-19）。仅在 {@code opensca.auth.oidc.enabled=true} 时装配——
 * 未部署 IdP 的环境这些路由不存在，登录行为与历史完全一致（配置门控）。
 */
@RestController
@RequestMapping("/api/auth/oidc")
@ConditionalOnProperty(name = "opensca.auth.oidc.enabled", havingValue = "true")
public class OidcController {

  private final OidcLoginService service;

  public OidcController(OidcLoginService service) {
    this.service = service;
  }

  /** 前端取跳转地址（携带一次性 state）。 */
  @GetMapping("/authorize-url")
  public Map<String, Object> authorizeUrl(@RequestParam(required = false) String state) {
    return service.authorizeUrl(state);
  }

  /** 授权码换平台会话（LoginResponse 与口令登录同形）。 */
  @PostMapping("/callback")
  public AuthController.LoginResponse callback(@RequestBody CallbackRequest request) {
    return service.exchangeAndLogin(request.code(), request.state());
  }

  public record CallbackRequest(String code, String state) {}
}
