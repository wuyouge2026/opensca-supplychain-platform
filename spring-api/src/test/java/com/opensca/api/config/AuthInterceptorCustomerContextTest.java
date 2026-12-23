package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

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

/** 服务端客户上下文校验：头合法才写入，USER 未选客户拒绝业务接口，ADMIN 可看全部客户。 */
class AuthInterceptorCustomerContextTest {

  private static final String TOKEN = "tok";
  private final AuthService authService = mock(AuthService.class);
  private final PermissionService permissionService = mock(PermissionService.class);
  private final HttpServletRequest request = mock(HttpServletRequest.class);
  private final HttpServletResponse response = mock(HttpServletResponse.class);
  private final StringWriter body = new StringWriter();
  private AuthInterceptor interceptor;

  @BeforeEach
  void setUp() throws Exception {
    interceptor = new AuthInterceptor(authService, mock(AppProperties.class), new ObjectMapper(), permissionService);
    when(response.getWriter()).thenReturn(new PrintWriter(body));
    when(request.getServletPath()).thenReturn("/api/projects");
    when(request.getMethod()).thenReturn("GET");
    when(request.getHeader("Authorization")).thenReturn("Bearer " + TOKEN);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void session(String role, long tenantId) {
    when(authService.requireSession(TOKEN)).thenReturn(new AuthService.SessionUser(
        1L, "u", "U", Set.of(role), 0L, tenantId));
  }

  @Test
  void userWithoutCustomerHeaderIsRejected() throws Exception {
    session("USER", 1L);
    assertThat(interceptor.preHandle(request, response, null)).isFalse();
    assertThat(body.toString()).contains("请先选择客户");
  }

  @Test
  void validCustomerHeaderIsValidatedAndStored() throws Exception {
    session("USER", 1L);
    when(request.getHeader("X-OpenSCA-Customer-Id")).thenReturn("7");
    assertThat(interceptor.preHandle(request, response, null)).isTrue();
    org.mockito.Mockito.verify(authService).requireCustomerInTenant(7L, TenantContext.get());
    assertThat(TenantContext.customerId()).isEqualTo(7L);
  }

  @Test
  void adminCanViewAllCustomersWithoutHeader() throws Exception {
    session("ADMIN", 1L);
    assertThat(interceptor.preHandle(request, response, null)).isTrue();
    assertThat(TenantContext.customerId()).isNull();
  }

  @Test
  void malformedCustomerHeaderIsRejected() throws Exception {
    session("USER", 1L);
    when(request.getHeader("X-OpenSCA-Customer-Id")).thenReturn("abc");
    assertThat(interceptor.preHandle(request, response, null)).isFalse();
    assertThat(body.toString()).contains("客户上下文非法");
  }
}
