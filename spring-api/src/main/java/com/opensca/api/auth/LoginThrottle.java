package com.opensca.api.auth;

import com.opensca.api.common.TooManyRequestsException;
import java.time.Duration;
import java.time.Instant;
import java.util.function.Consumer;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * 登录防爆破：账号 + 来源 IP 双维度计数，并对连续失败施加指数退避。
 *
 * <p>为什么双维度：只按账号计数时，攻击者用错误密码就能把 admin 锁死（对业务是 DoS）；
 * 只按 IP 计数时，攻击者换 IP 即可绕过。两个维度并存后，锁账号只挡"针对该账号的"
 * 爆破，锁 IP 挡"同一来源横扫所有账号"，任一维度触发都拒绝。
 *
 * <p>为什么还要指数退避：锁定是"一刀切"（15 分钟内连正确密码也进不去），而退避对
 * 正常打错密码的人几乎无感（前几次不延迟），对脚本化爆破则把吞吐压到不可用。
 * 参数取 100ms 起、每次翻倍、上限 2s，3 次失败后才开始延迟。
 *
 * <p>为什么放 Redis（2026-12-09 改造，原为 JVM 内存 Map）：内存态在容器重启时清零，
 * 攻击者可"撞重启"获得全新配额；且 compose 若横向扩 spring-api 实例，内存计数会被
 * 实例数放大。Redis 计数跨重启、跨实例共享，TTL 由 Redis 自动过期（等价于旧实现里
 * 的时间窗清理）。
 *
 * <p>Redis 语义映射（与旧内存实现一一对应）：
 * <ul>
 *   <li>失败窗口计数 → {@code INCR opensca:throttle:fail:&lt;key&gt;} + 首次
 *       {@code EXPIRE WINDOW}（TTL 到期即滑出窗口的旧记录消失）；</li>
 *   <li>锁定 → {@code SET opensca:throttle:lock:&lt;key&gt; EX 900}（15 分钟自动解封）；</li>
 *   <li>登录成功 → DEL 失败与锁定键（IP 键保留，与旧语义一致）。</li>
 * </ul>
 */
@Component
public class LoginThrottle {

  /** 单账号：时间窗内允许的失败次数。 */
  static final int MAX_FAILURES_PER_WINDOW = 5;
  /** 计数时间窗（Redis 键 TTL）。 */
  static final Duration WINDOW = Duration.ofMinutes(1);
  /** 单账号连续失败达到该次数后锁定。 */
  static final int LOCK_AFTER_FAILURES = 10;
  /** 同一 IP 连续失败达到该次数后锁定（阈值更高：NAT 后可能有多个正常用户）。 */
  static final int IP_LOCK_AFTER_FAILURES = 30;
  /** 锁定时长（Redis 锁定键 TTL）。 */
  static final Duration LOCK_DURATION = Duration.ofMinutes(15);
  /** 退避起始值（第 BACKOFF_AFTER 次失败起生效）。 */
  static final Duration BACKOFF_BASE = Duration.ofMillis(100);
  /** 退避上限。 */
  static final Duration BACKOFF_MAX = Duration.ofSeconds(2);
  /** 第几次失败开始退避。 */
  static final int BACKOFF_AFTER = 3;

  private static final String FAIL_PREFIX = "opensca:throttle:fail:";
  private static final String LOCK_PREFIX = "opensca:throttle:lock:";
  private static final String USER_PREFIX = "u:";
  private static final String IP_PREFIX = "ip:";

  private final StringRedisTemplate redis;
  private final Consumer<Long> sleeper;

  /**
   * 生产构造器。多构造器时 Spring 6.1 不再走「唯一构造器注入」，必须显式标注主构造器，
   * 否则容器启动即 {@code NoSuchMethodException: <init>()}
   * （ProjectRiskScoreService / CopilotController 等先后踩过同一坑）。
   */
  @org.springframework.beans.factory.annotation.Autowired
  public LoginThrottle(StringRedisTemplate redis) {
    this(redis, millis -> {
      try {
        Thread.sleep(millis);
      } catch (InterruptedException ex) {
        // 保留中断标记：被中断时不能让退避把线程状态吞掉
        Thread.currentThread().interrupt();
      }
    });
  }

  /** 供测试注入自定义 sleep 与 mock Redis。 */
  LoginThrottle(StringRedisTemplate redis, Consumer<Long> sleeper) {
    this.redis = redis;
    this.sleeper = sleeper;
  }

  /**
   * 校验当前是否允许尝试登录；必要时先施加退避延迟。
   *
   * @param username 归一化后的账号名
   * @param clientIp 来源 IP（可为空，为空时只做账号维度）
   * @throws TooManyRequestsException 已被锁定，或时间窗内失败次数已达上限
   */
  public void assertAllowed(String username, String clientIp) {
    Instant now = Instant.now();
    checkLocked(USER_PREFIX + username);
    String ipKey = ipKey(clientIp);
    if (ipKey != null) {
      checkLocked(ipKey);
    }
    // 窗口内失败达到上限：直接拒绝（429），比"慢慢退避"更明确
    if (count(USER_PREFIX + username) >= MAX_FAILURES_PER_WINDOW) {
      throw new TooManyRequestsException(
          "登录尝试过于频繁，请 " + WINDOW.toSeconds() + " 秒后再试");
    }
    backoff(username);
  }

  /** 记录一次失败；达到阈值则锁定对应维度。 */
  public void recordFailure(String username, String clientIp) {
    if (record(USER_PREFIX + username, LOCK_AFTER_FAILURES)) {
      lock(USER_PREFIX + username);
    }
    String ipKey = ipKey(clientIp);
    if (ipKey != null && record(ipKey, IP_LOCK_AFTER_FAILURES)) {
      lock(ipKey);
    }
  }

  /** 登录成功后清空该账号的失败记录（IP 记录保留：同一 IP 的其它账号失败仍应累计）。 */
  public void recordSuccess(String username) {
    redis.delete(FAIL_PREFIX + USER_PREFIX + username);
    redis.delete(LOCK_PREFIX + USER_PREFIX + username);
  }

  /** 仅供测试/运维诊断：该账号当前窗口内失败次数。 */
  int failureCount(String username) {
    return count(USER_PREFIX + username);
  }

  /** 仅供测试/运维诊断：该 IP 当前窗口内失败次数。 */
  int ipFailureCount(String clientIp) {
    String key = ipKey(clientIp);
    return key == null ? 0 : count(key);
  }

  // --- 内部实现 ---

  private void checkLocked(String key) {
    String remain = redis.opsForValue().get(LOCK_PREFIX + key);
    if (remain == null) {
      return;
    }
    long seconds;
    try {
      seconds = Long.parseLong(remain);
    } catch (NumberFormatException ex) {
      // 键值损坏：按已解封处理并清掉脏数据
      redis.delete(LOCK_PREFIX + key);
      return;
    }
    if (seconds > 0) {
      throw new TooManyRequestsException(
          "登录尝试过于频繁，账号或来源已被临时锁定，请 " + seconds + " 秒后重试");
    }
    redis.delete(LOCK_PREFIX + key);
  }

  private void backoff(String username) {
    int recent = count(USER_PREFIX + username);
    if (recent < BACKOFF_AFTER) {
      return;
    }
    long delayMillis = BACKOFF_BASE.toMillis() << Math.min(recent - BACKOFF_AFTER, 8);
    long capped = Math.min(delayMillis, BACKOFF_MAX.toMillis());
    if (capped > 0) {
      sleeper.accept(capped);
    }
  }

  /**
   * 窗口内失败计数 +1；达到阈值返回 true（调用方负责锁定）。
   *
   * <p>TTL 语义：首次 INCR 时设置 WINDOW 过期——键存在期间计数持续累加，
   * 最后一次失败后 WINDOW 秒静默则整键过期（等价旧实现的滑动窗口清理）。
   */
  private boolean record(String key, int lockThreshold) {
    String redisKey = FAIL_PREFIX + key;
    Long count = redis.opsForValue().increment(redisKey);
    if (count != null && count == 1L) {
      redis.expire(redisKey, WINDOW);
    }
    return count != null && count >= lockThreshold;
  }

  /** 锁定：键值为剩余秒数，TTL 到期自动解封（无需后台清理线程）。 */
  private void lock(String key) {
    redis.opsForValue().set(LOCK_PREFIX + key,
        String.valueOf(LOCK_DURATION.toSeconds()), LOCK_DURATION);
    // 锁定即清失败窗口：解封后从零开始计（与旧实现 failures.remove 语义一致）
    redis.delete(FAIL_PREFIX + key);
  }

  private int count(String key) {
    String value = redis.opsForValue().get(FAIL_PREFIX + key);
    if (value == null) {
      return 0;
    }
    try {
      return Integer.parseInt(value);
    } catch (NumberFormatException ex) {
      return 0;
    }
  }

  private static String ipKey(String clientIp) {
    return clientIp == null || clientIp.isBlank() ? null : IP_PREFIX + clientIp.trim();
  }
}
