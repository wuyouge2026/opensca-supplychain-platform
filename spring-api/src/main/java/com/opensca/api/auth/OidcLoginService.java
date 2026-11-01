package com.opensca.api.auth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

/**
 * OIDC 登录（G-19）：授权码流程 → 平台会话令牌。
 *
 * <p><b>配置门控</b>：{@code opensca.auth.oidc.enabled=false}（默认）时本 Bean 与
 * 控制器都不装配，登录入口行为与历史完全一致——避免未部署 IdP 的环境出现死链。
 *
 * <p><b>实现取舍（如实声明）</b>：本机无法离线引入 spring-security-oauth2-client
 * （本地仓库无该构件），因此实现为自包含的授权码流程：
 * <ol>
 *   <li>身份断言取自 <b>userinfo 端点</b>（服务端持 access token 经 TLS 调用 IdP），
 *       而非手工校验 id_token 签名——避免自造 JWT 验签逻辑引入漏洞；</li>
 *   <li>state 一次性存内存（5 分钟过期）；多实例部署时需共享存储，当前按单实例语义实现；</li>
 *   <li>用户映射：username = username-claim（默认 preferred_username）；不存在时按
 *       auto-provision 开决定是否自动开户（角色 viewer、默认租户、密码置随机——不可口令登录）。</li>
 * </ol>
 * 生产若可联网拉取依赖，建议迁移到 spring-security-oauth2-client 标准实现。
 */
@Service
@ConditionalOnProperty(name = "opensca.auth.oidc.enabled", havingValue = "true")
public class OidcLoginService {

  private static final Logger log = LoggerFactory.getLogger(OidcLoginService.class);

  @Value("${opensca.auth.oidc.issuer:}")
  private String issuer = "";

  @Value("${opensca.auth.oidc.client-id:}")
  private String clientId = "";

  @Value("${opensca.auth.oidc.client-secret:}")
  private String clientSecret = "";

  @Value("${opensca.auth.oidc.redirect-uri:}")
  private String redirectUri = "";

  @Value("${opensca.auth.oidc.username-claim:preferred_username}")
  private String usernameClaim = "preferred_username";

  @Value("${opensca.auth.oidc.auto-provision:false}")
  private boolean autoProvision = false;

  private final AuthService authService;
  private final org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;
  private final RestTemplate rest = new RestTemplate();

  /** state → 签发时间（一次性、5 分钟过期）。 */
  private final Map<String, Instant> pendingStates = new ConcurrentHashMap<>();

  public OidcLoginService(AuthService authService, org.springframework.jdbc.core.JdbcTemplate jdbcTemplate) {
    this.authService = authService;
    this.jdbcTemplate = jdbcTemplate;
  }

  /** 发现文档端点（缓存由调用方视需要处理；IdP 元数据变动频率极低）。 */
  private Map<String, Object> discovery() {
    String url = (issuer.endsWith("/") ? issuer : issuer + "/") + ".well-known/openid-configuration";
    return rest.getForObject(URI.create(url), Map.class);
  }

  public Map<String, Object> authorizeUrl(String state) {
    if (state == null || state.isBlank()) {
      state = UUID.randomUUID().toString();
    }
    pendingStates.put(state, Instant.now());
    // 顺带清理过期 state（防止长期运行内存缓慢增长）
    pendingStates.values().removeIf(t -> t.isBefore(Instant.now().minusSeconds(300)));
    Map<String, Object> doc = discovery();
    String authorize = String.valueOf(doc.get("authorization_endpoint"));
    String scope = String.valueOf(doc.getOrDefault("scopes_supported",
        List.of("openid", "profile", "email")));
    String url = authorize
        + "?response_type=code&client_id=" + urlEncode(clientId)
        + "&redirect_uri=" + urlEncode(redirectUri)
        + "&scope=" + urlEncode(scope)
        + "&state=" + urlEncode(state);
    return Map.of("url", url, "state", state);
  }

  /** code → 平台会话（LoginResponse 与口令登录同形，前端零改动）。 */
  public AuthController.LoginResponse exchangeAndLogin(String code, String state) {
    Instant issued = pendingStates.remove(state == null ? "" : state);
    if (issued == null || issued.isBefore(Instant.now().minusSeconds(300))) {
      throw new IllegalStateException("state 无效或已过期，请重新发起登录");
    }
    Map<String, Object> doc = discovery();
    String tokenEndpoint = String.valueOf(doc.get("token_endpoint"));
    String userinfoEndpoint = String.valueOf(doc.get("userinfo_endpoint"));

    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    headers.setBasicAuth(clientId, clientSecret);
    MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
    form.add("grant_type", "authorization_code");
    form.add("code", code);
    form.add("redirect_uri", redirectUri);
    Map<String, Object> tokenResp = rest.postForObject(
        URI.create(tokenEndpoint), new HttpEntity<>(form, headers), Map.class);
    String accessToken = tokenResp == null ? "" : String.valueOf(tokenResp.get("access_token"));
    if (accessToken == null || accessToken.isBlank()) {
      throw new IllegalStateException("IdP 未返回 access_token");
    }

    HttpHeaders uh = new HttpHeaders();
    uh.setBearerAuth(accessToken);
    Map<String, Object> userinfo = rest.postForObject(
        URI.create(userinfoEndpoint), new HttpEntity<>(uh), Map.class);
    String username = userinfo == null ? "" : String.valueOf(userinfo.get(usernameClaim));
    if (username == null || username.isBlank()) {
      throw new IllegalStateException("userinfo 缺少 " + usernameClaim + "，无法映射平台用户");
    }
    return sessionFor(username);
  }

  /** 用户映射：既有用户直接发会话；auto-provision 开启时自动开户。 */
  AuthController.LoginResponse sessionFor(String username) {
    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, display_name, role, enabled, tenant_id FROM sys_user WHERE username = ?",
          username);
    } catch (org.springframework.dao.EmptyResultDataAccessException ex) {
      if (!autoProvision) {
        throw new IllegalStateException("OIDC 用户未在平台注册：" + username);
      }
      jdbcTemplate.update(
          "INSERT INTO sys_user (username, password_hash, display_name, role, enabled, tenant_id) "
              + "VALUES (?, ?, ?, 'viewer', 1, (SELECT MIN(id) FROM tenant))",
          username, new java.math.BigInteger(160, new java.security.SecureRandom()).toString(32),
          username);
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, display_name, role, enabled, tenant_id FROM sys_user WHERE username = ?",
          username);
      log.info("OIDC 自动开户: {}", username);
    }
    if (!isEnabled(user.get("enabled"))) {
      throw new IllegalStateException("用户已停用");
    }
    long userId = ((Number) user.get("id")).longValue();
    String displayName = String.valueOf(user.get("display_name"));
    String role = String.valueOf(user.get("role"));
    Object tenantValue = user.get("tenant_id");
    Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;
    long expiresAt = Instant.now().plusSeconds(8 * 3600L).getEpochSecond();
    // 会话令牌由 AuthService 统一签发口径（同 secret、同 claims），前端无感知
    return new AuthController.LoginResponse(
        authService.issueSession(userId, username, displayName, role, tenantId, expiresAt),
        "Bearer", expiresAt,
        Map.of("id", userId, "username", username, "displayName", displayName,
            "role", role, "expiresAt", expiresAt, "tenantId", tenantId == null ? 0L : tenantId));
  }

  private static boolean isEnabled(Object enabled) {
    return enabled instanceof Number n ? n.intValue() != 0 : Boolean.parseBoolean(String.valueOf(enabled));
  }

  private static String urlEncode(String v) {
    return java.net.URLEncoder.encode(v == null ? "" : v, StandardCharsets.UTF_8);
  }
}
