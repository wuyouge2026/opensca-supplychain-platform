package com.opensca.api.config;

import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Role-based access control interceptor.
 *
 * Route permissions:
 *   - ADMIN role: full access to all endpoints
 *   - USER role: standard business operations
 *   - All authenticated users: basic access
 *
 * Only ADMIN role can access sensitive admin endpoints defined in ENDPOINT_ROLE_MAP.
 */
@Component
public class AuthInterceptor implements HandlerInterceptor {

  // Endpoint prefix -> required role. Only ADMIN-restricted paths are listed.
  private static final Map<String, String> ADMIN_ENDPOINTS = Map.of(
      "/api/audit", "ADMIN",
      "/api/settings", "ADMIN",
      "/api/tenants", "ADMIN",
      "/api/workspaces", "ADMIN",
      "/api/users", "ADMIN"
  );

  private final AuthService authService;
  private final AppProperties properties;
  private final ObjectMapper objectMapper;
  private static final Logger log = LoggerFactory.getLogger(AuthInterceptor.class);
  /** 扫描服务（内部调用方）携带共享凭据的请求头名称。 */
  public static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";

  public AuthInterceptor(AuthService authService, AppProperties properties, ObjectMapper objectMapper) {
    this.authService = authService;
    this.properties = properties;
    this.objectMapper = objectMapper;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    String path = request.getRequestURI();

    // 内部接口（/api/internal/**）：只接受服务间共享凭据。
    // 不接受匿名访问，也不接受用户 token（避免用普通账号伪造扫描结论）。
    if (path.startsWith("/api/internal/")) {
      String expected = properties.getScanner().getInternalToken();
      String provided = request.getHeader(INTERNAL_TOKEN_HEADER);
      if (expected == null || expected.isBlank()) {
        writeError(response, 503, "内部接口未启用：未配置 opensca.scanner.internal-token");
        return false;
      }
      if (provided == null || !constantTimeEquals(provided, expected)) {
        writeError(response, 401, "内部调用凭据无效");
        return false;
      }
      return true;
    }

    // Skip auth for public endpoints
    if (path.startsWith("/api/auth/login") || path.startsWith("/api/health")) {
      return true;
    }

    // Extract auth token（只接受 Authorization 头；不再接受 URL query 中的令牌，
    // 避免令牌进入浏览器历史、Referer、网关 access log 与共享链接）
    String authHeader = request.getHeader("Authorization");
    if (authHeader == null || authHeader.isBlank()) {
      writeError(response, 401, "未登录，请先登录");
      return false;
    }
    String token = authHeader.startsWith("Bearer ")
        ? authHeader.substring("Bearer ".length()).trim()
        : authHeader.trim();
    if (token.isBlank()) {
      writeError(response, 401, "未登录，请先登录");
      return false;
    }

    // Validate session / parse JWT
    AuthService.SessionUser user;
    try {
      user = authService.requireSession(token);
    } catch (IllegalArgumentException ex) {
      writeError(response, 401, ex.getMessage());
      return false;
    }

    // Check role-based access (ADMIN only routes)
    String role = user.role();
    for (Map.Entry<String, String> entry : ADMIN_ENDPOINTS.entrySet()) {
      if (path.startsWith(entry.getKey()) && !"ADMIN".equals(role)) {
        writeError(response, 403, "权限不足，需要 ADMIN 角色");
        return false;
      }
    }

    // Store user info for downstream use
    request.setAttribute("currentUser", user);
    // 写入租户上下文：服务层据此做资源归属过滤
    // （与 request attribute 不同，这次确实有读取方：security/TenantScope）
    TenantContext.set(user);
    return true;
  }

  @Override
  public void afterCompletion(
      HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
    // 必须清理：容器线程会复用，否则可能把上一个请求的身份带给下一个请求
    TenantContext.clear();
  }

  private boolean constantTimeEquals(String a, String b) {
    return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  private void writeError(HttpServletResponse response, int status, String message) throws Exception {
    response.setStatus(status);
    response.setContentType("application/json;charset=UTF-8");
    // 用 Jackson 序列化而不是字符串拼接：message 可能包含引号/换行，拼接会产生非法 JSON
    try {
      response.getWriter().write(objectMapper.writeValueAsString(Map.of("error", message, "code", status)));
    } catch (Exception ex) {
      log.warn("写入错误响应失败: {}", ex.getMessage());
      response.getWriter().write("{\"error\":\"internal error\",\"code\":" + status + "}");
    }
  }

}