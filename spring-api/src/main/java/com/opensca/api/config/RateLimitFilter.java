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

  /** 窗口表硬上限：超过即强制清理，防止限流器本身成为内存耗尽面。 */
  private static final int MAX_WINDOW_ENTRIES = 10_000;

  private volatile long lastSweep = System.currentTimeMillis();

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
    // 用解码后的 servletPath 分组（getRequestURI 是攻击者可控的原始串：/api/%73cans
    // 能绕过 /api/scans 的突发桶）。测试里 mock 未 stub servletPath 时回退原 URI。
    String path = request.getServletPath();
    if (path == null || path.isEmpty()) {
      path = request.getRequestURI();
    }

    // Skip rate limiting for health and auth endpoints；服务间内部回调已有内部凭据鉴权，
    // 不计入用户 IP 桶（否则高并发扫描时 COMPLETED 回调会被 429 丢弃）。
    if (path.startsWith("/api/health")
        || path.startsWith("/api/auth/")
        || path.startsWith("/api/internal/")) {
      chain.doFilter(request, response);
      return;
    }

    sweepIfNeeded(System.currentTimeMillis());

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
    // 优先 X-Real-IP：nginx 用 $remote_addr 覆盖写入，客户端伪造无效。
    String realIp = request.getHeader("X-Real-IP");
    if (realIp != null && !realIp.isBlank()) {
      return realIp.trim();
    }
    // X-Forwarded-For 由 nginx 以 $proxy_add_x_forwarded_for 追加，**最后一跳**才是真实来源；
    // 取首个元素等于信任客户端自带的伪造值（轮换即换桶）。
    String xff = request.getHeader("X-Forwarded-For");
    if (xff != null && !xff.isBlank()) {
      String[] parts = xff.split(",");
      for (int i = parts.length - 1; i >= 0; i--) {
        String candidate = parts[i].trim();
        if (!candidate.isEmpty()) {
          return candidate;
        }
      }
    }
    String ip = request.getRemoteAddr();
    if (ip == null) {
      return "unknown";
    }
    return "0:0:0:0:0:0:0:1".equals(ip) ? "127.0.0.1" : ip;
  }

  /** 有界清理：删除过期窗口，避免伪造来源不断创建条目导致堆内存无界增长。 */
  private void sweepIfNeeded(long now) {
    if (now - lastSweep < WINDOW_MS && windows.size() < MAX_WINDOW_ENTRIES) {
      return;
    }
    lastSweep = now;
    windows.entrySet().removeIf(entry -> now - entry.getValue().windowStart > WINDOW_MS * 2);
    if (windows.size() > MAX_WINDOW_ENTRIES) {
      windows.clear();
    }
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
