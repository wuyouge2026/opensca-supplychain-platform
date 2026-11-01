package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.common.RedisRateLimiter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * G-13：限流过滤器后端选择与 429 行为单测。
 *
 * <p>覆盖三个关键点：redis 后端放行/拦截、Retry-After 头、以及 local 后端的历史行为。
 */
class RateLimitFilterTest {

  private RedisRateLimiter limiter;
  private RateLimitFilter filter;

  @BeforeEach
  void setUp() {
    limiter = mock(RedisRateLimiter.class);
    filter = new RateLimitFilter(limiter);
    ReflectionTestUtils.setField(filter, "backend", "redis");
    ReflectionTestUtils.setField(filter, "maxPerMinute", 100);
    ReflectionTestUtils.setField(filter, "scanPerMinute", 10);
    ReflectionTestUtils.setField(filter, "loginPerMinute", 10);
    ReflectionTestUtils.setField(filter, "windowMs", 60_000L);
    when(limiter.isRedisConfigured()).thenReturn(true);
  }

  private MockHttpServletResponse get(String path) throws Exception {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
    request.setRemoteAddr("10.1.2.3");
    MockHttpServletResponse response = new MockHttpServletResponse();
    filter.doFilter(request, response, new MockFilterChain());
    return response;
  }

  @Test
  void redisBackend_Allowed_PassesThrough() throws Exception {
    when(limiter.tryAcquire(anyString(), anyInt(), anyLong())).thenReturn(true);
    MockHttpServletResponse response = get("/api/projects");
    assertThat(response.getStatus()).isEqualTo(200);
  }

  @Test
  void redisBackend_Rejected_Returns429WithRetryAfter() throws Exception {
    when(limiter.tryAcquire(anyString(), anyInt(), anyLong())).thenReturn(false);
    MockHttpServletResponse response = get("/api/projects");
    assertThat(response.getStatus()).isEqualTo(429);
    assertThat(response.getHeader("Retry-After")).isEqualTo("60");
    assertThat(response.getContentAsString()).contains("429");
  }

  @Test
  void redisNotConfigured_FallsBackToLocalWindow() throws Exception {
    when(limiter.isRedisConfigured()).thenReturn(false);
    MockHttpServletResponse first = get("/api/projects");
    MockHttpServletResponse second = get("/api/projects");
    assertThat(first.getStatus()).isEqualTo(200);
    assertThat(second.getStatus()).isEqualTo(200);
  }

  @Test
  void healthEndpointIsExempt() throws Exception {
    MockHttpServletResponse response = get("/api/health");
    assertThat(response.getStatus()).isEqualTo(200);
  }
}
