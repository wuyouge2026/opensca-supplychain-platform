package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.auth.AuthService;
import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.permission.RequirePermission;
import com.opensca.api.security.TenantContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.web.method.HandlerMethod;

/**
 * 动作权限在拦截器里的接入。
 *
 * <p>两层：判定本身用 {@code resolvePermission} 直接测（构造拦截器要四个依赖，而"什么算放行"
 * 与它们无关——沿用 {@code isAdminAction} 的做法）；再从 {@code preHandle} 走真实链路，锁住
 * 判定之外容易漏的几件事：**没注解的端点不得查库**（每个请求白查一次 role_permission）、
 * **非 HandlerMethod 的处理器跳过而不是拒绝**（静态资源不能被 403 锁死）、
 * **拒绝要回 403 并留 WARN**（普通用户尝试无权限动作属安全事件）。
 *
 * <p>故意不起 Spring 上下文：本仓库一个都没有，而且这里的风险全在分支上，不在装配上。
 */
class AuthInterceptorPermissionTest {

  private static final String PERMISSION = "finding:review";
  private static final String TOKEN = "test-token";

  private final AuthService authService = mock(AuthService.class);
  private final PermissionService permissionService = mock(PermissionService.class);
  private final HttpServletRequest request = mock(HttpServletRequest.class);
  private final HttpServletResponse response = mock(HttpServletResponse.class);
  private final StringWriter body = new StringWriter();

  private AuthInterceptor interceptor;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() throws Exception {
    interceptor = new AuthInterceptor(authService, mock(AppProperties.class), new ObjectMapper(), permissionService);
    when(response.getWriter()).thenReturn(new PrintWriter(body));
    when(request.getRequestURI()).thenReturn("/api/findings/1/review");
    when(request.getMethod()).thenReturn("POST");
    when(request.getHeader("Authorization")).thenReturn("Bearer " + TOKEN);
    when(request.getHeader("X-OpenSCA-Customer-Id")).thenReturn("1");

    Logger logger = (Logger) LoggerFactory.getLogger(AuthInterceptor.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @AfterEach
  void tearDown() {
    // 拦截器成功路径会写租户上下文（容器线程复用），测试也得清，否则身份串到下一个用例
    TenantContext.clear();
    Logger logger = (Logger) LoggerFactory.getLogger(AuthInterceptor.class);
    logger.detachAppender(logs);
  }

  // --- 判定本身：纯静态，不需要 Spring 也不需要请求对象 ---

  @Test
  void 有注解但未授予时拒绝() throws Exception {
    assertThat(AuthInterceptor.resolvePermission(method("review"), Set.of("USER"), Set.of())).isFalse();
    assertThat(AuthInterceptor.resolvePermission(method("review"), Set.of("USER"), Set.of("scan:create")))
        .isFalse();
  }

  @Test
  void 有注解且已授予时放行() throws Exception {
    assertThat(AuthInterceptor.resolvePermission(method("review"), Set.of("USER"), Set.of(PERMISSION)))
        .isTrue();
  }

  @Test
  void 有注解但管理员时放行() throws Exception {
    // 权限表配错时管理员仍要能进界面改回来（死锁兜底），这里不看授予集合
    assertThat(AuthInterceptor.resolvePermission(method("review"), Set.of("ADMIN"), Set.of())).isTrue();
  }

  @Test
  void 双角色用户在动作权限上按管理员放行() throws Exception {
    // USER+ADMIN 的集合里只要含 ADMIN 就能过：多角色不能因为"主角色是 USER"而丢掉管理员能力
    assertThat(AuthInterceptor.resolvePermission(method("review"), Set.of("USER", "ADMIN"), Set.of()))
        .isTrue();
  }

  @Test
  void 多角色按授权并集判定() throws Exception {
    // 拦截器把集合交给 PermissionGuard；授权集合由 PermissionService 并集而来（另有其单测），
    // 这里锁住"判定不吃单角色"：AUDITOR 有权限、USER 没有，双角色仍应放行。
    assertThat(
            AuthInterceptor.resolvePermission(
                method("review"), Set.of("USER", "AUDITOR"), Set.of(PERMISSION)))
        .isTrue();
  }

  @Test
  void 无注解时不需要授予集合即放行() throws Exception {
    // 传 null 而不是空集：证明"无注解"分支根本没碰集合。若碰了，fail-closed 口径会返回 false，
    // 全部没加注解的只读端点都会被锁死。
    assertThat(AuthInterceptor.resolvePermission(method("plain"), Set.of("USER"), null)).isTrue();
  }

  @Test
  void 显式声明不需要权限的方法放行() throws Exception {
    assertThat(AuthInterceptor.resolvePermission(method("free"), Set.of("USER"), null)).isTrue();
  }

  @Test
  void 两个注解同时出现时按拒绝处理() throws Exception {
    // 声明自相矛盾不属于"管理员恒定放行"那种有名字的故意失败开放：那条只为权限表配错时留后门，
    // 注解冲突是代码里的声明错误，必须失败关闭——否则歧义声明会静默变成"不需要权限"。
    assertThat(AuthInterceptor.resolvePermission(method("conflicting"), Set.of("USER"), Set.of(PERMISSION)))
        .isFalse();
    assertThat(AuthInterceptor.resolvePermission(method("conflicting"), Set.of("ADMIN"), Set.of())).isFalse();
  }

  @Test
  void 没有方法可看时不过问权限() {
    // 与"非 HandlerMethod 处理器跳过"同口径：没有注解可读，就不参与动作权限判定
    assertThat(AuthInterceptor.resolvePermission(null, Set.of("USER"), null)).isTrue();
  }

  // --- preHandle 真实链路 ---

  @Test
  void 普通用户写动作被拒为403并留下警告日志() throws Exception {
    givenSession("USER");
    when(permissionService.grantedTo(Set.of("USER"))).thenReturn(Set.of());

    boolean allowed = interceptor.preHandle(request, response, handlerFor("review"));

    assertThat(allowed).isFalse();
    verify(response).setStatus(403);
    // 错误信息要点名所需权限，否则前端只能显示"权限不足"而不知道该找谁开哪一项
    assertThat(body.toString()).contains("403").contains(PERMISSION);
    verify(permissionService).grantedTo(Set.of("USER"));
    assertThat(logs.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage()).contains(PERMISSION).contains("USER");
            });
  }

  @Test
  void 声明冲突的端点返回403并记录冲突日志() throws Exception {
    givenSession("USER");

    assertThat(interceptor.preHandle(request, response, handlerFor("conflicting"))).isFalse();

    verify(response).setStatus(403);
    // 错误信息要能区分"声明写错了"与"权限不够"：前者是代码缺陷，不是让管理员去开权限
    assertThat(body.toString()).contains("403").contains("@RequirePermission");
    assertThat(logs.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage()).contains("冲突");
            });
    // 声明都自相矛盾了，不必再查授权表（查了也只会把问题掩盖成普通拒绝）
    verifyNoInteractions(permissionService);
  }

  @Test
  void 已授予用户通过并写入当前用户() throws Exception {
    givenSession("USER");
    when(permissionService.grantedTo(Set.of("USER"))).thenReturn(Set.of(PERMISSION));

    assertThat(interceptor.preHandle(request, response, handlerFor("review"))).isTrue();
    verify(request).setAttribute(eq("currentUser"), any());
    verify(response, never()).setStatus(403);
  }

  @Test
  void 管理员写动作不被权限表拦下() throws Exception {
    givenSession("ADMIN");
    // 显式给空集：即使授权表里什么都没给管理员，也要放行——否则权限配错时没人能进界面改回来
    when(permissionService.grantedTo(Set.of("ADMIN"))).thenReturn(Set.of());

    assertThat(interceptor.preHandle(request, response, handlerFor("review"))).isTrue();
    verify(response, never()).setStatus(403);
  }

  @Test
  void 双角色用户通过管理员前缀端点() throws Exception {
    // 验收标准：双角色用户（USER+ADMIN）必须能进 /api/audit 这类整前缀限管理员的端点。
    // 若实现仍按主角色/单值判定，这条会 403。
    when(request.getRequestURI()).thenReturn("/api/audit");
    when(request.getMethod()).thenReturn("GET");
    givenSession(Set.of("USER", "ADMIN"));

    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isTrue();

    verify(response, never()).setStatus(403);
    verifyNoInteractions(permissionService);
  }

  @Test
  void 双角色用户通过逐动作管理员规则() throws Exception {
    when(request.getRequestURI()).thenReturn("/api/checklist/templates/import/commit");
    givenSession(Set.of("USER", "ADMIN"));

    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isTrue();
    verify(response, never()).setStatus(403);
  }

  @Test
  void 无注解端点不查权限库() throws Exception {
    givenSession("USER");

    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isTrue();

    // 绝大多数端点没有动作权限；若每个请求都查 role_permission，就是把一次白查挂在全站上
    verifyNoInteractions(permissionService);
  }

  @Test
  void 非HandlerMethod的处理器跳过而不是拒绝() throws Exception {
    givenSession("USER");

    // 静态资源等：没有方法注解可看，不能因此 403（那会把前端静态文件全锁死）
    assertThat(interceptor.preHandle(request, response, "static-resource")).isTrue();

    verifyNoInteractions(permissionService);
    verify(response, never()).setStatus(403);
  }

  @Test
  void 权限矩阵接口只对管理员开放() throws Exception {
    // R4：/api/system/permissions 由 ADMIN_ENDPOINTS 的前缀规则把关（写入侧没有动作权限码）。
    // 这条同时钉住两件事：非管理员在进入控制器之前就被拒；拒绝发生在动作权限查询之前。
    when(request.getRequestURI()).thenReturn("/api/system/permissions");
    when(request.getMethod()).thenReturn("GET");
    givenSession("USER");

    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isFalse();
    verify(response).setStatus(403);
    verifyNoInteractions(permissionService);

    givenSession("ADMIN");
    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isTrue();
  }

  @Test
  void 权限矩阵的写入子路径同样只对管理员开放() throws Exception {
    // 写入路径（PUT /api/system/permissions/{roleCode}）靠 startsWith 前缀命中。若有人把规则改成
    // 精确相等、或把前缀写成带尾斜杠，写入子路径就会绕过 ADMIN 准入；没有这条用例时不会变红。
    when(request.getRequestURI()).thenReturn("/api/system/permissions/USER");
    when(request.getMethod()).thenReturn("PUT");
    givenSession("USER");

    assertThat(interceptor.preHandle(request, response, handlerFor("plain"))).isFalse();
    verify(response).setStatus(403);
    // 该端点没有动作权限码，拒绝必须先于（且不依赖）授权表查询
    verifyNoInteractions(permissionService);
  }

  @Test
  void 编码过的前缀与原文前缀对管理员规则判定一致() throws Exception {
    // 根因回归：request.getRequestURI() 是**未解码**且攻击者可控的原始串，而 Spring 按解码后的
    // 路径路由。前缀规则若读原始 URI，`/api/system/%70ermissions` 既匹配不上 `startsWith`
    // （403 落空），又会被路由到真正的处理器——等于非管理员拿到管理员接口的完全访问权。
    // 这条用同一条规则分别跑「原文」与「%70 编码」，要求判定完全一致。
    assertThat(preHandleFor("/api/system/permissions", "/api/system/permissions", "GET", "USER"))
        .isFalse();
    assertThat(preHandleFor("/api/system/%70ermissions", "/api/system/permissions", "GET", "USER"))
        .isFalse();
    assertThat(
            preHandleFor(
                "/api/system/%70ermissions/USER", "/api/system/permissions/USER", "PUT", "USER"))
        .isFalse();
    // 管理员两条写法都要放行：修根因不能把合法调用一起挡掉
    assertThat(preHandleFor("/api/system/permissions", "/api/system/permissions", "GET", "ADMIN"))
        .isTrue();
    assertThat(preHandleFor("/api/system/%70ermissions", "/api/system/permissions", "GET", "ADMIN"))
        .isTrue();
  }

  @Test
  void 解码路径为空时回退到原始请求URI() throws Exception {
    // 某些容器/映射下 getServletPath() 可能为空（如非 DispatcherServlet 的映射）；
    // 回退到 getRequestURI() 保证规则不会因为拿不到解码路径而整条失效（失效 = 全放行）。
    assertThat(preHandleFor("/api/system/permissions", null, "GET", "USER")).isFalse();
    assertThat(preHandleFor("/api/system/permissions", "", "GET", "USER")).isFalse();
    assertThat(preHandleFor("/api/system/permissions", null, "GET", "ADMIN")).isTrue();
  }

  /** 用全新的请求/响应跑一次 preHandle：同一次拒绝会重复写响应，复用 mock 会互相污染。 */
  private boolean preHandleFor(String uri, String servletPath, String httpMethod, String role)
      throws Exception {
    HttpServletRequest req = mock(HttpServletRequest.class);
    HttpServletResponse res = mock(HttpServletResponse.class);
    when(res.getWriter()).thenReturn(new PrintWriter(new StringWriter()));
    when(req.getRequestURI()).thenReturn(uri);
    when(req.getServletPath()).thenReturn(servletPath);
    when(req.getMethod()).thenReturn(httpMethod);
    when(req.getHeader("Authorization")).thenReturn("Bearer " + TOKEN);
    givenSession(role);
    return interceptor.preHandle(req, res, handlerFor("plain"));
  }

  private void givenSession(String role) {
    givenSession(role == null ? Set.of() : Set.of(role));
  }

  private void givenSession(Set<String> roles) {
    when(authService.requireSession(TOKEN))
        .thenReturn(new AuthService.SessionUser(7L, "u", "用户", roles, 0L, null));
  }

  private HandlerMethod handlerFor(String methodName) throws Exception {
    return new HandlerMethod(this, method(methodName));
  }

  private Method method(String name) throws Exception {
    return AuthInterceptorPermissionTest.class.getDeclaredMethod(name);
  }

  @RequirePermission(PERMISSION)
  private void review() {}

  @NoPermissionRequired
  private void free() {}

  /** 声明自相矛盾：既要求权限、又声明不需要权限。 */
  @RequirePermission(PERMISSION)
  @NoPermissionRequired
  private void conflicting() {}

  private void plain() {}
}
