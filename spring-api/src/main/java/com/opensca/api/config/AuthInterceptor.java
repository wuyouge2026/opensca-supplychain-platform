package com.opensca.api.config;

import com.opensca.api.auth.AuthService;
import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.PermissionGuard;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.permission.RequirePermission;
import com.opensca.api.security.TenantContext;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.AsyncHandlerInterceptor;

/**
 * Role-based access control interceptor.
 *
 * Route permissions:
 *   - ADMIN role: full access to all endpoints
 *   - USER role: standard business operations
 *   - All authenticated users: basic access
 *
 * Only ADMIN role can access sensitive admin endpoints defined in ENDPOINT_ROLE_MAP.
 *
 * <p>迁移后的口径：判定读会话里的**角色集合**（{@code SessionUser.roles()}），集合里含
 * {@code "ADMIN"} 即为管理员——与迁移前的 {@code "ADMIN".equals(role)} 结论一致（命中时集合里
 * 一定有 ADMIN），双角色用户（USER+ADMIN）因此与纯 ADMIN 行为相同（R21）。
 * {@code SessionUser.role()} 仍然保留，但只用于日志与错误信息里的可读展示，不参与判定。
 */
@Component
public class AuthInterceptor implements AsyncHandlerInterceptor {

  // Endpoint prefix -> required role. Only ADMIN-restricted paths are listed.
  private static final Map<String, String> ADMIN_ENDPOINTS = Map.of(
      "/api/audit", "ADMIN",
      "/api/settings", "ADMIN",
      "/api/tenants", "ADMIN",
      "/api/workspaces", "ADMIN",
      "/api/users", "ADMIN",
      "/api/system/permissions", "ADMIN"
  );

  /**
   * 逐动作的管理员规则：{@code (HTTP 方法, 路径前缀) -> ADMIN}。
   *
   * <p>与 {@link #ADMIN_ENDPOINTS} 并存、不互相取代：前者管"整个前缀只给管理员"（粗粒度，
   * 既有 5 条不动），本表管"同一前缀下只有某些方法或子路径限管理员"——检查表模块就是这种形状：
   * {@code GET /api/checklist/templates} 对登录用户开放，而 {@code POST .../import/**} 限管理员。
   *
   * <p>这是**第二道**：检查表服务层另有 {@code TenantScope.isAdmin()} 校验。两者都在，
   * 是因为拦截器可能被后人放宽（改动集中在一处风险高），而服务层校验跟着业务代码走。
   */
  private static final List<AdminAction> ADMIN_ACTIONS = List.of(
      new AdminAction("POST", "/api/checklist/templates/import", "检查表模板导入（解析入库）"),
      new AdminAction("POST", "/api/checklist/templates/versions", "检查表版本发布/归档")
      // 仍要补：作业复核/锁定/重开/冲突豁免（随③一起做）
  );

  /** 逐动作管理员规则。 */
  private record AdminAction(String method, String pathPrefix, String description) {}

  private final AuthService authService;
  private final AppProperties properties;
  private final ObjectMapper objectMapper;
  private final PermissionService permissionService;
  private static final Logger log = LoggerFactory.getLogger(AuthInterceptor.class);
  /** 扫描服务（内部调用方）携带共享凭据的请求头名称。 */
  public static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";

  /** 单一构造器：Spring 6.1 在多个构造器时会回落到无参构造，启动即崩。 */
  public AuthInterceptor(
      AuthService authService,
      AppProperties properties,
      ObjectMapper objectMapper,
      PermissionService permissionService) {
    this.authService = authService;
    this.properties = properties;
    this.objectMapper = objectMapper;
    this.permissionService = permissionService;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    // 路径规则必须匹配**解码后**的路径。request.getRequestURI() 是未解码、攻击者可控的原始串，
    // 而 Spring 按解码后的路径路由：读原始 URI 时 `/api/system/%70ermissions` 既匹配不上
    // startsWith 前缀规则（规则落空、403 不会发生），又会被路由到真正的处理器——等于把
    // ADMIN 前缀规则变成可绕过的装饰（实测曾可越权读写 /api/system/permissions）。
    // getServletPath() 是 servlet 映射内的解码路径；容器拿不到时（null/空）才回退原始 URI，
    // 此时规则仍然生效（只是退化成未解码匹配），不会变成放行。
    String path = request.getServletPath();
    if (path == null || path.isEmpty()) {
      path = request.getRequestURI();
    }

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

    // A-09 首登强制改密：引导期账号在改密前只允许访问改密与自查会话端点，其余一律拒绝。
    if (user.mustChangePassword()
        && !path.startsWith("/api/auth/password")
        && !path.startsWith("/api/auth/me")) {
      writeError(response, 403, "首次登录必须修改初始口令");
      return false;
    }

    // 客户门户账号硬隔离：角色含 CUSTOMER 且不含 ADMIN 时，只允许认证类路径与门户只读路径。
    // 普通 USER/ADMIN 完全不受影响；即使误给 CUSTOMER 授了业务权限，这一道也会在进入控制器前拒绝。
    Set<String> roles = user.roles();
    if (isPortalRestricted(roles, path)) {
      log.warn("客户门户账号越权访问: method={} path={} roles={}", request.getMethod(), path, roles);
      writeError(response, 403, "客户门户账号仅可访问客户门户");
      return false;
    }

    // Check role-based access (ADMIN only routes)
    for (Map.Entry<String, String> entry : ADMIN_ENDPOINTS.entrySet()) {
      if (path.startsWith(entry.getKey()) && !isAdmin(roles)) {
        writeError(response, 403, "权限不足，需要 ADMIN 角色");
        return false;
      }
    }

    // 逐动作管理员限权：与上面的整前缀规则效果相同，但粒度更细（同前缀下按方法/子路径区分）。
    // 被拒时记 WARN：普通用户尝试管理员动作属安全事件，不能只回 403 而不留痕。
    if (isAdminAction(request.getMethod(), path) && !isAdmin(roles)) {
      log.warn("管理员动作被拒: method={} path={} roles={}", request.getMethod(), path, roles);
      writeError(response, 403, "权限不足，需要 ADMIN 角色");
      return false;
    }

    // 动作权限：注解长在控制器方法上，因此只有 HandlerMethod 有得看。静态资源等其它处理器
    // 直接跳过而不是拒绝——它们本就不在这套权限模型里，拒绝会把前端静态文件一并锁死。
    if (handler instanceof HandlerMethod handlerMethod) {
      Method actionMethod = handlerMethod.getMethod();
      // 两个注解同时出现是声明错误（既要求权限、又声明不需要权限）。这没有"给管理员留着改回来"
      // 的兜底理由（那只针对权限表配错），所以失败关闭：拒绝，并单独记一条能区分于"权限不够"的 WARN。
      if (hasConflictingPermissionDeclarations(actionMethod)) {
        log.warn("端点权限声明冲突: method={} path={} 同时标注 @RequirePermission 与 @NoPermissionRequired，按拒绝处理",
            request.getMethod(), path);
        writeError(response, 403, "权限配置错误：端点同时标注了 @RequirePermission 与 @NoPermissionRequired");
        return false;
      }
      // 先看有没有要求、再查库：绝大多数端点没有 @RequirePermission，逐请求查一次
      // role_permission 是把一次白查挂在全站上。
      String permission = PermissionGuard.requiredPermission(actionMethod);
      if (permission != null) {
        // 授权按角色集合取并集（R21）：多角色用户的权限是其全部角色授权之和
        Set<String> granted = permissionService.grantedTo(roles);
        if (!resolvePermission(actionMethod, roles, granted)) {
          // 记 WARN：普通用户尝试无权限动作属安全事件，不能只回 403 而不留痕
          log.warn("动作权限不足: method={} path={} roles={} permission={}",
              request.getMethod(), path, roles, permission);
          writeError(response, 403, "权限不足：需要 " + permission);
          return false;
        }
      }
    }

    // Store user info for downstream use
    request.setAttribute("currentUser", user);
    // 写入租户上下文：服务层据此做资源归属过滤
    // （与 request attribute 不同，这次确实有读取方：security/TenantScope）
    // 服务端会话客户上下文：前端 activeCustomerId 以受信头传递；必须在服务端校验归属租户。
    // 普通 USER 未选择客户时拒绝业务接口（前端 CustomerGate 是提示，服务端才是隔离边界）；
    // ADMIN 允许不选客户（全租户总览）；门户账号走 /api/portal/** 的 sys_user.customer_id 绑定。
    Long selectedCustomerId = null;
    String rawCustomerId = request.getHeader("X-OpenSCA-Customer-Id");
    if (rawCustomerId != null && !rawCustomerId.isBlank()) {
      try {
        selectedCustomerId = Long.parseLong(rawCustomerId.trim());
      } catch (NumberFormatException ex) {
        writeError(response, 403, "客户上下文非法：X-OpenSCA-Customer-Id 必须为数字 id");
        return false;
      }
      try {
        authService.requireCustomerInTenant(selectedCustomerId, user);
      } catch (RuntimeException ex) {
        writeError(response, 403, "客户上下文校验失败：" + ex.getMessage());
        return false;
      }
    }
    if (!isAdmin(roles) && !roles.contains("CUSTOMER") && selectedCustomerId == null
        && !isCustomerBootstrapRequest(request.getMethod(), path)) {
      writeError(response, 403, "请先选择客户后再访问业务接口");
      return false;
    }
    TenantContext.set(user);
    TenantContext.setCustomerId(selectedCustomerId);
    return true;
  }

  @Override
  public void afterCompletion(
      HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
    // 必须清理：容器线程会复用，否则可能把上一个请求的身份带给下一个请求
    TenantContext.clear();
  }

  /**
   * 异步请求（SseEmitter / StreamingResponseBody）启动后，Spring 调本回调而不是 afterCompletion：
   * 必须在这里清理请求线程上的身份，否则该 Tomcat 线程后续处理登录/健康检查/内部回调时
   * 仍会读到上一个用户的 TenantContext（审计归属污染）。
   */
  @Override
  public void afterConcurrentHandlingStarted(
      HttpServletRequest request, HttpServletResponse response, Object handler) {
    TenantContext.clear();
  }

  /**
   * 是否为"逐动作限管理员"的请求。
   *
   * <p>抽成静态包级方法是为了能单测：构造本拦截器需要 AuthService/AppProperties/ObjectMapper
   * 三个依赖，而规则匹配与它们无关。
   *
   * @param method HTTP 方法（大小写不敏感）
   * @param path 请求路径
   * @return 命中则 true；任一参数为 {@code null} 返回 false（不因脏输入 NPE）
   */
  static boolean isAdminAction(String method, String path) {
    if (method == null || path == null) {
      return false;
    }
    return ADMIN_ACTIONS.stream()
        .anyMatch(action -> action.method().equalsIgnoreCase(method)
            && path.startsWith(action.pathPrefix()));
  }

  /**
   * 客户门户账号的访问范围限制（纯静态，便于单测）。
   *
   * <p>判定：角色集合含 {@code CUSTOMER} 且不含 {@code ADMIN} 时，仅允许
   * {@code /api/auth/} 与 {@code /api/portal/} 前缀；其余路径一律拒绝。
   * 双角色 CUSTOMER+USER 同样受限（门户账号加业务角色不会解锁业务接口），
   * 而 CUSTOMER+ADMIN 按管理员口径不受此规则限制（与 {@link #isAdmin} 一致）。
   *
   * <p>fail-closed：门户用户传入 null 路径时按拒绝处理（无法匹配白名单即不放行）；
   * 非门户用户返回 false，不受本规则影响。
   *
   * @param roles 角色集合，可为 null
   * @param path  请求路径，可为 null
   * @return 门户用户访问了白名单之外的路径时为 true
   */
  static boolean isPortalRestricted(Set<String> roles, String path) {
    if (roles == null || !roles.contains("CUSTOMER") || roles.contains("ADMIN")) {
      return false;
    }
    if (path == null) {
      return true;
    }
    return !(path.startsWith("/api/auth/") || path.startsWith("/api/portal/"));
  }

  /**
   * 角色集合里是否含管理员。
   *
   * <p>精确匹配 {@code "ADMIN"}：与迁移前的 {@code "ADMIN".equals(role)} 逐字同口径——
   * 这是**准入**判定，宁可拒绝也不能把小写笔误放成管理员（{@code AdminGuard} 的大小写不敏感
   * 是服务层的既有行为，两者分工不同）。
   *
   * @param roles 角色集合，可为 null
   * @return 集合含 {@code "ADMIN"} 时为 true
   */
  static boolean isAdmin(Set<String> roles) {
    return roles != null && roles.contains("ADMIN");
  }

  /**
   * 动作权限的最终判定：{@code (方法, 角色集合, 已授予的权限并集) -> 是否放行}。
   *
   * <p>抽成静态包级方法是为了能单测：构造本拦截器要 AuthService/AppProperties/ObjectMapper/
   * PermissionService 四个依赖，而"什么算放行"与它们无关——沿用 {@link #isAdminAction} 的做法。
   * 语义等价于 {@code preHandle} 里实际执行的那一步，所以这里写错等于线上判权写错。
   *
   * <p>没有方法可看、显式 {@link NoPermissionRequired}、或没有 {@link
   * com.opensca.api.permission.RequirePermission} 都表示"本端点不参与动作权限判定"：
   * 前两个是声明，第三个是绝大多数只读端点。
   *
   * <p>反过来，两个注解同时出现是**自相矛盾**，按失败关闭拒绝：本设计里唯一故意失败开放的是
   * {@link PermissionGuard#allows} 里"ADMIN 恒定放行"（权限表配错时的防死锁后门），注解歧义
   * 没有这种理由。
   *
   * @param method 控制器方法，可为 null（无方法可看则不参与判定）
   * @param roles 当前用户的角色集合（判权用它，不用单值主角色）
   * @param granted 该用户全部角色已授予的权限并集；null 按未授予处理（见 {@link PermissionGuard#allows}）
   * @return 放行返回 true，否则 false
   */
  static boolean resolvePermission(Method method, Set<String> roles, Set<String> granted) {
    if (method == null) {
      return true;
    }
    if (hasConflictingPermissionDeclarations(method)) {
      return false;
    }
    if (method.isAnnotationPresent(NoPermissionRequired.class)) {
      return true;
    }
    return PermissionGuard.allows(roles, PermissionGuard.requiredPermission(method), granted);
  }

  /** 非管理员在选定客户前必须能访问的引导接口（选择客户页/认证）。 */
  static boolean isCustomerBootstrapRequest(String method, String path) {
    if (path == null) {
      return false;
    }
    if (path.startsWith("/api/auth/") || path.startsWith("/api/health")) {
      return true;
    }
    return "GET".equalsIgnoreCase(method)
        && ("/api/customers".equals(path) || "/api/customers/".equals(path));
  }

  /** 同一方法既标注「需要权限」又标注「不需要权限」：声明自相矛盾。 */
  private static boolean hasConflictingPermissionDeclarations(Method method) {
    return method.isAnnotationPresent(RequirePermission.class)
        && method.isAnnotationPresent(NoPermissionRequired.class);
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