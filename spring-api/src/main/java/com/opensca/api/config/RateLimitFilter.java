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
import java.util.regex.Pattern;
import com.opensca.api.common.RedisRateLimiter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * 简易限流器：按「真实客户端 IP + 路径分组」做滑动窗口计数。
 *
 * <p>本类同时修掉 2026-09-24 全量测试发现的两个缺陷：
 *
 * <ol>
 *   <li><b>限流可被伪造 <code>X-Forwarded-For</code> 绕过</b>（D2）：原实现直接取
 *       <code>X-Forwarded-For</code> 的<b>第一个</b>值作为分桶键，而 nginx 用
 *       <code>$proxy_add_x_forwarded_for</code> 会把客户端自带的 XFF 前置到最左，因此客户端
 *       可以随意换桶绕过限流（实测：耗尽本机桶后换伪造 IP 立即放行），也可反向把他人配额打满。
 *       现改为：<b>仅当直连对端是可信代理时</b>才采信代理头，且优先级为
 *       <code>X-Real-IP</code>（nginx 覆写，客户端不可控）&gt; XFF <b>最右一跳</b>（由最后一个
 *       可信代理追加）&gt; 直连地址；对端不可信时一律使用直连地址。
 *   <li><b>登录接口无限流</b>（D3）：原实现对 <code>/api/auth/</code> 整体跳过限流，导致可以在线
 *       暴力破解。现保留 <code>/api/health</code> 豁免，但给登录单独一个更严格的桶
 *       （默认 10 次/分钟）。
 *
 * <p><b>客户端 IP 只信 <code>X-Real-IP</code></b>：该头由本服务 nginx 用 <code>$remote_addr</code> 覆写，
 * 客户端不可控；<code>X-Forwarded-For</code> 一律不采信（实测取最右一跳仍可在直连场景下换桶绕过）。
 * </ol>
 *
 * <p>阈值均可通过配置覆盖：{@code opensca.rate-limit.*}。多实例部署时应换成 Redis 计数。
 */
@Component
@Order(1)
public class RateLimitFilter implements Filter {

  private final Map<String, RateWindow> windows = new ConcurrentHashMap<>();

  /** G-13：分布式限流器（Redis 固定窗口 + 进程内兑底，多副本部署共享额度）。 */
  private final RedisRateLimiter redisLimiter;

  /** 限流后端：redis（多副本共享额度）| local（进程内，行为与历史一致）。默认 redis 可用即用。 */
  @Value("${opensca.rate-limit.backend:redis}")
  private String backend = "redis";

  public RateLimitFilter(RedisRateLimiter redisLimiter) {
    this.redisLimiter = redisLimiter;
  }

  /** 默认路径分组：每窗口允许的请求数。 */
  @Value("${opensca.rate-limit.max-per-minute:100}")
  private int maxPerMinute = 100;

  /** 扫描创建等写操作的更严格配额。 */
  @Value("${opensca.rate-limit.scan-per-minute:10}")
  private int scanPerMinute = 10;

  /** 登录接口配额（防在线暴力破解）。 */
  @Value("${opensca.rate-limit.login-per-minute:10}")
  private int loginPerMinute = 10;

  /** 窗口时长（毫秒）。 */
  @Value("${opensca.rate-limit.window-ms:60000}")
  private long windowMs = 60_000L;

  /** 额外声明的可信代理网段/地址（逗号分隔，支持前缀匹配）；回环与私网默认已可信。 */
  @Value("${opensca.rate-limit.trusted-proxies:}")
  private String trustedProxies = "";

  private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

  @Override
  public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
      throws IOException, ServletException {

    HttpServletRequest request = (HttpServletRequest) servletRequest;
    HttpServletResponse response = (HttpServletResponse) servletResponse;
    String path = request.getRequestURI();

    // 仅健康检查豁免（运维探针高频调用且无状态）；认证/登录不再豁免
    if (path.startsWith("/api/health")) {
      chain.doFilter(request, response);
      return;
    }

    String ip = getClientIp(request);
    String group = groupOf(path);
    String key = ip + ":" + group;
    int maxAllowed = switch (group) {
      case "scan" -> scanPerMinute;
      case "login" -> loginPerMinute;
      default -> maxPerMinute;
    };

    // G-13：后端选择。redis 后端在 Redis 未配置/不可用时自动兑底进程内（降级可见，打 WARN）；
    // local 后端保持历史行为（单实例语义）。
    if ("redis".equalsIgnoreCase(backend)
        && redisLimiter != null
        && redisLimiter.isRedisConfigured()) {
      if (!redisLimiter.tryAcquire(key, maxAllowed, windowMs)) {
        reject(response, windowMs);
        return;
      }
      chain.doFilter(request, response);
      return;
    }

    RateWindow window = windows.computeIfAbsent(key, k -> new RateWindow());
    synchronized (window) {
      window.clean(windowMs);
      if (window.count.get() >= maxAllowed) {
        reject(response, window.retryAfterSeconds(windowMs));
        return;
      }
      window.count.incrementAndGet();
    }
    chain.doFilter(request, response);
  }

  private void reject(HttpServletResponse response, long retryAfterMs) throws IOException {
    response.setStatus(429);
    response.setContentType("application/json;charset=UTF-8");
    // 告诉客户端何时可重试（秒），便于前端做退避而不是盲目重试
    response.setHeader("Retry-After", String.valueOf(Math.max(1L, retryAfterMs / 1000)));
    response.getWriter().write("{\"error\":\"请求过于频繁，请稍后再试\",\"code\":429}");
  }

  /** 路径分组：写扫描最严，登录次之，其余共用默认桶。 */
  private String groupOf(String path) {
    if (path.startsWith("/api/scans")) {
      return "scan";
    }
    if (path.startsWith("/api/auth/login")) {
      return "login";
    }
    return "default";
  }

  /**
   * 解析真实客户端 IP。
   *
   * <p>信任边界：只有直连对端是可信代理（回环/私网/显式配置）时才看代理头，否则代理头一律忽略——
   * 这是修复「伪造 XFF 绕过限流」的关键。
   */
  private String getClientIp(HttpServletRequest request) {
    String peer = normalize(request.getRemoteAddr());
    if (!isTrustedProxy(peer)) {
      return peer;
    }
    // 只信 nginx 用 $remote_addr 覆写的 X-Real-IP：客户端无法伪造。
    // 刻意不读 X-Forwarded-For（即使取「最右一跳」）：请求未经本服务 nginx 时（例如直连端口），
    // 该值仍是客户端自己填的，会重新出现「换桶绕过」（已实测复现）。
    String realIp = normalize(request.getHeader("X-Real-IP"));
    if (isIpLiteral(realIp)) {
      return realIp;
    }
    return peer;
  }

  private String normalize(String value) {
    if (value == null) {
      return "";
    }
    String text = value.trim();
    return "0:0:0:0:0:0:0:1".equals(text) ? "127.0.0.1" : text;
  }

  private boolean isIpLiteral(String value) {
    return value != null && !value.isBlank() && (IPV4.matcher(value).matches() || value.contains(":"));
  }

  /** 回环与私网视为可信代理；额外网段由 opensca.rate-limit.trusted-proxies 声明。 */
  private boolean isTrustedProxy(String ip) {
    if (ip == null || ip.isBlank()) {
      return false;
    }
    if (ip.startsWith("127.") || "::1".equals(ip) || ip.startsWith("10.")
        || ip.startsWith("192.168.") || ip.startsWith("172.16.") || ip.startsWith("172.17.")
        || ip.startsWith("172.18.") || ip.startsWith("172.19.")) {
      return true;
    }
    if (trustedProxies != null && !trustedProxies.isBlank()) {
      for (String candidate : trustedProxies.split(",")) {
        String rule = candidate.trim();
        if (!rule.isEmpty() && ip.startsWith(rule)) {
          return true;
        }
      }
    }
    return false;
  }

  static class RateWindow {
    final AtomicInteger count = new AtomicInteger(0);
    long windowStart = System.currentTimeMillis();

    void clean(long windowMs) {
      long now = System.currentTimeMillis();
      if (now - windowStart > windowMs) {
        count.set(0);
        windowStart = now;
      }
    }

    long retryAfterSeconds(long windowMs) {
      long elapsed = System.currentTimeMillis() - windowStart;
      long remainMs = Math.max(0L, windowMs - elapsed);
      return (remainMs + 999L) / 1000L;
    }
  }
}
