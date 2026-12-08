package com.opensca.api.config;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Simple in-memory rate limiter using sliding window counter.
 * Limits API requests per IP per time window.
 * Can be replaced with Redis-based limiter in production.
 */
@Component
@Order(1)
public class RateLimitFilter implements Filter {

  private final Map<String, RateWindow> windows = new ConcurrentHashMap<>();

  /** Max requests per window */
  private static final int MAX_REQUESTS = 100;

  /** Window duration in milliseconds */
  private static final long WINDOW_MS = 60_000L;

  /** Burst limit for scan creation — more restrictive */
  static final int SCAN_BURST_MAX = 10;

  @Override
  public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
      throws IOException, ServletException {

    HttpServletRequest request = (HttpServletRequest) servletRequest;
    HttpServletResponse response = (HttpServletResponse) servletResponse;
    String path = request.getRequestURI();

    // Skip rate limiting for health and auth endpoints
    if (path.startsWith("/api/health") || path.startsWith("/api/auth/")) {
      chain.doFilter(request, response);
      return;
    }

    String ip = getClientIp(request);
    String key = ip + ":" + (path.startsWith("/api/scans") ? "scan" : "default");

    RateWindow window = windows.computeIfAbsent(key, k -> new RateWindow());
    // 严格突发限制只用于"创建扫描任务"（POST /api/scans），不要套在读取上：
    // 扫描详情页每 5 秒轮询一次（12 次/分），而这里原本对 /api/scans 的**所有**方法
    // 都限 10 次/分 —— 实测第 11 次就 429，用户看着进度条会突然"卡住不更新"。
    boolean scanCreate = "POST".equalsIgnoreCase(request.getMethod())
        && "/api/scans".equals(path);
    int maxAllowed = scanCreate ? SCAN_BURST_MAX : MAX_REQUESTS;

    synchronized (window) {
      window.clean();
      if (window.count.get() >= maxAllowed) {
        response.setStatus(429);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"error\":\"请求过于频繁，请稍后再试\",\"code\":429}");
        return;
      }
      window.count.incrementAndGet();
    }

    chain.doFilter(request, response);
  }

  private String getClientIp(HttpServletRequest request) {
    String xff = request.getHeader("X-Forwarded-For");
    if (xff != null && !xff.isBlank()) {
      return xff.split(",")[0].trim();
    }
    String ip = request.getRemoteAddr();
    return "0:0:0:0:0:0:0:1".equals(ip) ? "127.0.0.1" : ip;
  }

  static class RateWindow {
    final AtomicInteger count = new AtomicInteger(0);
    long windowStart = System.currentTimeMillis();

    void clean() {
      long now = System.currentTimeMillis();
      if (now - windowStart > WINDOW_MS) {
        count.set(0);
        windowStart = now;
      }
    }
  }
}
