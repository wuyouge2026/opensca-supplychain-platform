package com.opensca.api.config;

import com.opensca.api.auth.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;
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

  public AuthInterceptor(AuthService authService) {
    this.authService = authService;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    String path = request.getRequestURI();

    // Skip auth for public endpoints
    if (path.startsWith("/api/auth/login") || path.startsWith("/api/health") || path.startsWith("/api/internal/")) {
      return true;
    }

    // Extract auth token
    String authHeader = request.getHeader("Authorization");
    String queryToken = firstNonBlank(request.getParameter("access_token"), request.getParameter("token"));
    if ((authHeader == null || authHeader.isBlank()) && queryToken.isBlank()) {
      writeError(response, 401, "未登录，请先登录");
      return false;
    }
    String token = queryToken.isBlank()
        ? authHeader.startsWith("Bearer ") ? authHeader.substring("Bearer ".length()).trim() : authHeader.trim()
        : queryToken;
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
    return true;
  }

  private void writeError(HttpServletResponse response, int status, String message) throws Exception {
    response.setStatus(status);
    response.setContentType("application/json;charset=UTF-8");
    response.getWriter().write("{\"error\":\"" + message + "\",\"code\":" + status + "}");
  }

  private String firstNonBlank(String first, String second) {
    if (first != null && !first.isBlank()) {
      return first.trim();
    }
    if (second != null && !second.isBlank()) {
      return second.trim();
    }
    return "";
  }
}
