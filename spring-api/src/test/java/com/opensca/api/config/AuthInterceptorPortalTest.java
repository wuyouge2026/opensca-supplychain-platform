package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.auth.AuthService;
import com.opensca.api.permission.PermissionService;
import com.opensca.api.security.TenantContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * 客户门户账号硬隔离测试。
 *
 * <p>规则：角色含 CUSTOMER 且不含 ADMIN 时，只允许 /api/auth/** 与 /api/portal/**。
 * 纯静态判定直接测；另走一次 preHandle 锁住 403 + WARN 日志（越权尝试属安全事件，不能静默拒绝）。
 */
class AuthInterceptorPortalTest {

  private static final String TOKEN = "portal-token";

  private final AuthService authService = mock(AuthService.class);
  private final PermissionService permissionService = mock(PermissionService.class);
  private final HttpServletRequest request = mock(HttpServletRequest.class);
  private final HttpServletResponse response = mock(HttpServletResponse.class);
  private final StringWriter body = new StringWriter();

  private AuthInterceptor interceptor;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() throws Exception {
    interceptor = new AuthInterceptor(
        authService, mock(AppProperties.class), new ObjectMapper(), permissionService);
    when(response.getWriter()).thenReturn(new PrintWriter(body));
    when(request.getMethod()).thenReturn("GET");
    when(request.getHeader("Authorization")).thenReturn("Bearer " + TOKEN);
    Logger logger = (Logger) LoggerFactory.getLogger(AuthInterceptor.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
    Logger logger = (Logger) LoggerFactory.getLogger(AuthInterceptor.class);
    logger.detachAppender(logs);
  }

  @Test
  void 门户账号只允许认证与门户路径() {
    Set<String> portal = Set.of("CUSTOMER");
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/portal/overview")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/portal/projects/1/findings")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/auth/me")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/auth/change-password")).isFalse();

    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/projects")).isTrue();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/customers")).isTrue();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/reports")).isTrue();
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/system/users")).isTrue();
    // 前缀边界：/api/portalx 不是门户路径，不能被 startsWith("/api/portal") 误放行
    assertThat(AuthInterceptor.isPortalRestricted(portal, "/api/portalx")).isTrue();
  }

  @Test
  void 门户加业务角色仍受限_管理员不受限() {
    assertThat(AuthInterceptor.isPortalRestricted(
        Set.of("CUSTOMER", "USER"), "/api/projects")).isTrue();
    assertThat(AuthInterceptor.isPortalRestricted(
        Set.of("CUSTOMER", "ADMIN"), "/api/projects")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(Set.of("USER"), "/api/projects")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(Set.of("ADMIN"), "/api/projects")).isFalse();
  }

  @Test
  void 脏输入不抛异常且门户用户缺路径按拒绝处理() {
    assertThat(AuthInterceptor.isPortalRestricted(null, "/api/projects")).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(Set.of("USER"), null)).isFalse();
    assertThat(AuthInterceptor.isPortalRestricted(Set.of("CUSTOMER"), null)).isTrue();
    assertThat(AuthInterceptor.isPortalRestricted(Set.of("CUSTOMER"), "/api/portal")).isTrue();
  }

  @Test
  void 门户账号访问业务接口_返回403并记录越权日志() throws Exception {
    givenPortalSession();
    when(request.getServletPath()).thenReturn("/api/projects");

    boolean allowed = interceptor.preHandle(request, response, null);

    assertThat(allowed).isFalse();
    verify(response).setStatus(403);
    assertThat(body.toString()).contains("403").contains("客户门户账号仅可访问客户门户");
    // 被拒绝的请求不进权限查询，更不写租户上下文
    org.mockito.Mockito.verifyNoInteractions(permissionService);
    assertThat(TenantContext.get()).isNull();
    assertThat(logs.list).anySatisfy(event -> {
      assertThat(event.getLevel()).isEqualTo(Level.WARN);
      assertThat(event.getFormattedMessage())
          .contains("客户门户账号越权访问")
          .contains("/api/projects");
    });
  }

  @Test
  void 门户账号访问门户接口_放行并写入租户上下文() throws Exception {
    givenPortalSession();
    when(request.getServletPath()).thenReturn("/api/portal/overview");

    boolean allowed = interceptor.preHandle(request, response, null);

    assertThat(allowed).isTrue();
    assertThat(TenantContext.get()).isNotNull();
    assertThat(TenantContext.get().id()).isEqualTo(11L);
  }

  @Test
  void 门户账号访问me接口_放行() throws Exception {
    givenPortalSession();
    when(request.getServletPath()).thenReturn("/api/auth/me");

    assertThat(interceptor.preHandle(request, response, null)).isTrue();
  }

  private void givenPortalSession() {
    when(authService.requireSession(TOKEN)).thenReturn(new AuthService.SessionUser(
        11L, "cust", "客户员工", Set.of("CUSTOMER"), 0L, 7L));
  }
}
