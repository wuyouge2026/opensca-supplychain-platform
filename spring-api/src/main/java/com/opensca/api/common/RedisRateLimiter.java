package com.opensca.api.common;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * 分布式限流器（Redis 固定窗口 + 进程内兜底）。
 *
 * <p><b>为什么需要</b>：平台原有限流是 {@code ConcurrentHashMap} 的进程内滑动窗口——单实例够用，
 * 但多副本部署时每个副本各自计数，**实际额度会被放大到 N 倍**（N = 副本数），
 * 对"防止额度被滥用"这一目标等于失效。
 *
 * <p><b>为什么不只依赖 Redis</b>：Redis 不可用时若直接放行，等于限流消失；若直接拒绝，
 * 业务整体不可用。这里选择**降级到进程内窗口**：单副本部署与 Redis 抖动时行为都合理，
 * 且降级会打 WARN 日志——降级必须可见，否则"限流仍在生效"只是错觉。
 *
 * <p>算法取舍：固定窗口（INCR + EXPIRE）而不是滑动窗口——实现简单、Redis 侧只需要两条命令、
 * 无时钟漂移问题；代价是窗口边界可能出现约 2 倍瞬时放行。对"防滥用"这个目标足够，
 * 若将来要求严格速率整形，再换 ZSET 滑动窗口。
 */
@Component
public class RedisRateLimiter {

  private static final Logger log = LoggerFactory.getLogger(RedisRateLimiter.class);

  private final StringRedisTemplate redis;

  /** 兜底窗口（进程内）；仅在 Redis 未配置或不可用时使用。 */
  private final Map<String, Deque<Long>> localWindows = new ConcurrentHashMap<>();

  /**
   * Spring 注入入口：Redis 未配置时自动退化为进程内限流。
   *
   * <p>为什么自己 new StringRedisTemplate 而不是注入现成 bean：实测（双副本验证）
   * 本上下文里 autoconfigured 的 StringRedisTemplate bean 缺席（原因未完全查明），
   * 但 Lettuce {@link RedisConnectionFactory} 一定存在（spring-boot-starter-data-redis
   * 自动配置）—— 自建模板 100% 可用，等价于官方 stringRedisTemplate 的行为。
   */
  @Autowired
  public RedisRateLimiter(ObjectProvider<RedisConnectionFactory> connectionFactoryProvider) {
    this(buildTemplate(connectionFactoryProvider.getIfAvailable()));
  }

  private static StringRedisTemplate buildTemplate(RedisConnectionFactory factory) {
    if (factory == null) {
      return null;
    }
    StringRedisTemplate template = new StringRedisTemplate(factory);
    template.afterPropertiesSet();
    return template;
  }

  /** 无 Redis 的兜底构造（单测、以及明确不使用 Redis 的部署）。 */
  public RedisRateLimiter() {
    this((StringRedisTemplate) null);
  }

  /** G-13：过滤器据此决定是否走 Redis 后端（未配置时直接用进程内，不白打降级日志）。 */
  public boolean isRedisConfigured() {
    return redis != null;
  }

  public RedisRateLimiter(StringRedisTemplate redis) {
    this.redis = redis;
    if (this.redis == null) {
      log.info("未配置 Redis，限流使用进程内兜底（多副本部署时额度会按副本数放大）");
    }
  }

  /**
   * 尝试获取一次配额。
   *
   * @param key 限流键（如 {@code copilot:rate:alice}）
   * @param limit 窗口内最大次数；&lt;=0 视为不限制
   * @param windowMillis 窗口长度（毫秒）
   * @return 允许返回 true，超限返回 false
   */
  public boolean tryAcquire(String key, int limit, long windowMillis) {
    if (key == null || key.isBlank() || limit <= 0 || windowMillis <= 0) {
      return true; // 限流维度未配置时不拦截（调用方负责传合法参数）
    }
    if (redis != null) {
      try {
        return acquireFromRedis(key, limit, windowMillis);
      } catch (RuntimeException ex) {
        log.warn("Redis 限流不可用，降级到进程内窗口 key={} : {}", key, ex.toString());
      }
    }
    return acquireFromLocal(key, limit, windowMillis);
  }

  private boolean acquireFromRedis(String key, int limit, long windowMillis) {
    long window = Instant.now().toEpochMilli() / windowMillis;
    String redisKey = key + ":" + window;
    Long count = redis.opsForValue().increment(redisKey);
    if (count != null && count == 1L) {
      // 只在首次写入时设过期：若每次 INCR 都续期，窗口会变成"永不结束"，限流形同虚设
      redis.expire(redisKey, windowMillis, TimeUnit.MILLISECONDS);
    }
    return count == null || count <= limit;
  }

  private boolean acquireFromLocal(String key, int limit, long windowMillis) {
    long now = Instant.now().toEpochMilli();
    Deque<Long> window = localWindows.computeIfAbsent(key, k -> new ArrayDeque<>());
    synchronized (window) {
      while (!window.isEmpty() && now - window.peekFirst() > windowMillis) {
        window.pollFirst();
      }
      if (window.size() >= limit) {
        return false;
      }
      window.addLast(now);
      return true;
    }
  }
}
