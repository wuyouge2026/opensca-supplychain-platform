package com.opensca.api.auth;

import com.opensca.api.common.TooManyRequestsException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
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
 * <p>为什么放内存：单实例 compose 部署足够；多实例时应换 Redis 计数（与 REDIS_URL 同源），
 * 否则阈值会被实例数放大。
 */
@Component
public class LoginThrottle {

  /** 单账号：时间窗内允许的失败次数。 */
  static final int MAX_FAILURES_PER_WINDOW = 5;
  /** 计数时间窗。 */
  static final Duration WINDOW = Duration.ofMinutes(1);
  /** 单账号连续失败达到该次数后锁定。 */
  static final int LOCK_AFTER_FAILURES = 10;
  /** 同一 IP 连续失败达到该次数后锁定（阈值更高：NAT 后可能有多个正常用户）。 */
  static final int IP_LOCK_AFTER_FAILURES = 30;
  /** 锁定时长。 */
  static final Duration LOCK_DURATION = Duration.ofMinutes(15);
  /** 退避起始值（第 BACKOFF_AFTER 次失败起生效）。 */
  static final Duration BACKOFF_BASE = Duration.ofMillis(100);
  /** 退避上限。 */
  static final Duration BACKOFF_MAX = Duration.ofSeconds(2);
  /** 第几次失败开始退避。 */
  static final int BACKOFF_AFTER = 3;

  private static final String USER_PREFIX = "u:";
  private static final String IP_PREFIX = "ip:";

  /** key -> 时间窗内的失败时间戳（升序，队首最旧）。 */
  private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();
  /** key -> 解禁时刻。 */
  private final Map<String, Instant> lockedUntil = new ConcurrentHashMap<>();

  /** 退避用的睡眠实现（测试注入以免真的等待）。 */
  private final Consumer<Long> sleeper;

  public LoginThrottle() {
    this(millis -> {
      try {
        Thread.sleep(millis);
      } catch (InterruptedException ex) {
        // 保留中断标记：被中断时不能让退避把线程状态吞掉
        Thread.currentThread().interrupt();
      }
    });
  }

  /** 供测试注入自定义 sleep。 */
  LoginThrottle(Consumer<Long> sleeper) {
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
    checkLocked(USER_PREFIX + username, now);
    String ipKey = ipKey(clientIp);
    if (ipKey != null) {
      checkLocked(ipKey, now);
    }
    // 窗口内失败达到上限：直接拒绝（429），比"慢慢退避"更明确
    if (count(USER_PREFIX + username, now) >= MAX_FAILURES_PER_WINDOW) {
      throw new TooManyRequestsException(
          "登录尝试过于频繁，请 " + WINDOW.toSeconds() + " 秒后再试");
    }
    backoff(username, now);
  }

  /** 记录一次失败；达到阈值则锁定对应维度。 */
  public void recordFailure(String username, String clientIp) {
    Instant now = Instant.now();
    if (record(USER_PREFIX + username, now, LOCK_AFTER_FAILURES)) {
      lockedUntil.put(USER_PREFIX + username, now.plus(LOCK_DURATION));
      failures.remove(USER_PREFIX + username);
    }
    String ipKey = ipKey(clientIp);
    if (ipKey != null && record(ipKey, now, IP_LOCK_AFTER_FAILURES)) {
      lockedUntil.put(ipKey, now.plus(LOCK_DURATION));
      failures.remove(ipKey);
    }
  }

  /** 登录成功后清空该账号的失败记录（IP 记录保留：同一 IP 的其它账号失败仍应累计）。 */
  public void recordSuccess(String username) {
    failures.remove(USER_PREFIX + username);
    lockedUntil.remove(USER_PREFIX + username);
  }

  /** 仅供测试/运维诊断：该账号当前窗口内失败次数。 */
  int failureCount(String username) {
    return count(USER_PREFIX + username, Instant.now());
  }

  /** 仅供测试/运维诊断：该 IP 当前窗口内失败次数。 */
  int ipFailureCount(String clientIp) {
    String key = ipKey(clientIp);
    return key == null ? 0 : count(key, Instant.now());
  }

  // --- 内部实现 ---

  private void checkLocked(String key, Instant now) {
    Instant until = lockedUntil.get(key);
    if (until == null) {
      return;
    }
    if (until.isAfter(now)) {
      long remainSeconds = Math.max(1, Duration.between(now, until).toSeconds());
      throw new TooManyRequestsException(
          "登录尝试过于频繁，账号或来源已被临时锁定，请 " + remainSeconds + " 秒后重试");
    }
    lockedUntil.remove(key);
    failures.remove(key);
  }

  private void backoff(String username, Instant now) {
    int recent = count(USER_PREFIX + username, now);
    if (recent < BACKOFF_AFTER) {
      return;
    }
    long delayMillis = BACKOFF_BASE.toMillis() << Math.min(recent - BACKOFF_AFTER, 8);
    long capped = Math.min(delayMillis, BACKOFF_MAX.toMillis());
    if (capped > 0) {
      sleeper.accept(capped);
    }
  }

  private boolean record(String key, Instant now, int lockThreshold) {
    Deque<Instant> window = failures.computeIfAbsent(key, k -> new ArrayDeque<>());
    synchronized (window) {
      prune(window, now);
      window.addLast(now);
      return window.size() >= lockThreshold;
    }
  }

  private int count(String key, Instant now) {
    Deque<Instant> window = failures.get(key);
    if (window == null) {
      return 0;
    }
    synchronized (window) {
      prune(window, now);
      return window.size();
    }
  }

  private static String ipKey(String clientIp) {
    return clientIp == null || clientIp.isBlank() ? null : IP_PREFIX + clientIp.trim();
  }

  private static void prune(Deque<Instant> window, Instant now) {
    Instant cutoff = now.minus(WINDOW);
    while (!window.isEmpty() && window.peekFirst().isBefore(cutoff)) {
      window.pollFirst();
    }
  }
}
