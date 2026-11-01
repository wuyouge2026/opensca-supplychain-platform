package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestTemplate;

/**
 * G-19：OIDC 登录服务单测（IdP 交互全部 mock，不依赖外部 IdP）。
 */
class OidcLoginServiceTest {

  private AuthService authService;
  private JdbcTemplate jdbcTemplate;
  private RestTemplate rest;
  private OidcLoginService service;

  @BeforeEach
  void setUp() {
    authService = mock(AuthService.class);
    jdbcTemplate = mock(JdbcTemplate.class);
    service = new OidcLoginService(authService, jdbcTemplate);
    rest = mock(RestTemplate.class);
    // 注入 rest（生产由 new 创建；测试替换为 mock）
    ReflectionTestUtils.setField(service, "rest", rest);
    ReflectionTestUtils.setField(service, "issuer", "https://idp.example.com");
    ReflectionTestUtils.setField(service, "clientId", "opensca");
    ReflectionTestUtils.setField(service, "clientSecret", "secret");
    ReflectionTestUtils.setField(service, "redirectUri", "http://localhost/callback");
    Map<String, Object> doc = Map.of(
        "authorization_endpoint", "https://idp.example.com/authorize",
        "token_endpoint", "https://idp.example.com/token",
        "userinfo_endpoint", "https://idp.example.com/userinfo",
        "scopes_supported", List.of("openid", "profile"));
    // 服务端用 URI.create(...) 传参 —— matcher 必须用 any(URI.class) 而不是 anyString()
    when(rest.getForObject(any(URI.class), eq(Map.class))).thenReturn(doc);
  }

  @Test
  void authorizeUrl_ContainsStateAndClientId() {
    Map<String, Object> out = service.authorizeUrl("");
    @SuppressWarnings("unchecked")
    String url = ((Map<String, Object>) out).get("url").toString();
    assertThat(url).startsWith("https://idp.example.com/authorize");
    assertThat(url).contains("client_id=opensca").contains("state=");
    assertThat((String) out.get("state")).isNotBlank();
  }

  @Test
  void exchangeAndLogin_InvalidState_Rejected() {
    assertThatThrownBy(() -> service.exchangeAndLogin("code", "bogus-state"))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("state");
  }

  @Test
  void exchangeAndLogin_ExistingUser_IssuesPlatformSession() {
    String state = (String) service.authorizeUrl("").get("state");
    Map<String, Object> tokenResp = Map.of("access_token", "at-1");
    when(rest.postForObject(any(URI.class), any(), eq(Map.class))).thenReturn(tokenResp);
    when(rest.postForObject(any(URI.class), any(), eq(Map.class)))
        .thenReturn(tokenResp, Map.of("preferred_username", "alice"));
    when(jdbcTemplate.queryForMap(anyString(), eq("alice")))
        .thenReturn(Map.of("id", 7L, "username", "alice", "display_name", "Alice",
            "role", "viewer", "enabled", 1, "tenant_id", 1L));
    when(authService.issueSession(eq(7L), eq("alice"), eq("Alice"), eq("viewer"), eq(1L), anyLong()))
        .thenReturn("jwt-token");

    AuthController.LoginResponse resp = service.exchangeAndLogin("code", state);

    assertThat(resp.token()).isEqualTo("jwt-token");
    assertThat(resp.user().get("username")).isEqualTo("alice");
    verify(jdbcTemplate, times(1)).queryForMap(anyString(), eq("alice"));
  }

  @Test
  void exchangeAndLogin_UserMissing_NoProvision_Rejected() {
    String state = (String) service.authorizeUrl("").get("state");
    when(rest.postForObject(any(URI.class), any(), eq(Map.class)))
        .thenReturn(Map.of("access_token", "at-1"), Map.of("preferred_username", "stranger"));
    when(jdbcTemplate.queryForMap(anyString(), eq("stranger")))
        .thenThrow(new org.springframework.dao.EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.exchangeAndLogin("code", state))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("未在平台注册");
  }

  private long anyLong() {
    return org.mockito.ArgumentMatchers.anyLong();
  }
}
