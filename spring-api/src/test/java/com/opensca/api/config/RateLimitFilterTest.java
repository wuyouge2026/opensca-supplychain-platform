package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * 接口限流：严格突发阈值只用于"创建扫描任务"，不能套在读取上。
 *
 * <p>回归背景：扫描详情页每 5 秒轮询一次（12 次/分），而过滤器原本对 `/api/scans`
 * 的**所有**方法都限 10 次/分——实测第 11 次即 429，用户看着进度条会突然卡住不更新。
 */
class RateLimitFilterTest {

  private RateLimitFilter filter;
  private FilterChain chain;
  private HttpServletResponse response;
  private StringWriter body;

  @BeforeEach
  void setUp() throws Exception {
    filter = new RateLimitFilter();
    chain = mock(FilterChain.class);
    response = mock(HttpServletResponse.class);
    body = new StringWriter();
    when(response.getWriter()).thenReturn(new PrintWriter(body));
  }

  private HttpServletResponse call(String method, String path, String ip) throws Exception {
    HttpServletRequest request = mock(HttpServletRequest.class);
    when(request.getRequestURI()).thenReturn(path);
    when(request.getMethod()).thenReturn(method);
    when(request.getHeader("X-Forwarded-For")).thenReturn(ip);
    filter.doFilter(request, response, chain);
    return response;
  }

  @Test
  void 读取扫描详情不受创建任务的严格阈值限制() throws Exception {
    // 详情页轮询：12 次/分 应全部放行
    for (int i = 0; i < 12; i++) {
      call("GET", "/api/scans/107", "10.1.0.1");
    }
    assertThat(body.toString()).doesNotContain("429");
  }

  @Test
  void 创建任务仍受严格突发限制() throws Exception {
    for (int i = 0; i < RateLimitFilter.SCAN_BURST_MAX; i++) {
      call("POST", "/api/scans", "10.1.0.2");
    }
    // 第 11 次创建被拒
    HttpServletResponse blocked = call("POST", "/api/scans", "10.1.0.2");
    assertThat(body.toString()).contains("请求过于频繁");
    org.mockito.Mockito.verify(blocked).setStatus(429);
  }

  @Test
  void 健康检查与登录不做限流() throws Exception {
    for (int i = 0; i < 200; i++) {
      call("GET", "/api/health", "10.1.0.3");
      call("POST", "/api/auth/login", "10.1.0.3");
    }
    assertThat(body.toString()).doesNotContain("429");
  }
}
