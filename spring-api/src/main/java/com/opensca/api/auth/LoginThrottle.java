package com.opensca.api.auth;

import com.opensca.api.common.TooManyRequestsException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * 登录失败节流：限制单账号在时间窗内的失败次数，连续失败过多则临时锁定。
 *
 * <p>为什么要它：登录接口原本没有任何频次限制——实测连续 12 次错误密码全部返回 401，
 * 无延迟、无锁定。平台 Web 端口对全网卡开放且为明文 HTTP，一旦口令被在线枚举，
 * 攻击者可直接拿到供应链资产与漏洞数据。
 *
 * <p>为什么按"账号"而不是"IP"计数：目标是保护账号（admin 是最主要目标），
 * 而 IP 可以换、也可能被 NAT 共享导致误伤正常用户；账号维度实现简单、
 * 语义明确，且与"锁定后提示稍后再试"的交互一致。
 *
 * <p>为什么放内存：单实例部署（docker compose）下足够；多实例部署时应换成
 * Redis 计数（与现有 REDIS_URL 同源），否则各实例独立计数会让阈值放大 N 倍。
 */
@Component
public class LoginThrottle {

  /** 时间窗内允许的失败次数。 */
  static final int MAX_FAILURES_PER_WINDOW = 5;
  /** 计数时间窗。 */
  static final Duration WINDOW = Duration.ofMinutes(1);
  /** 连续失败达到该次数后锁定。 */
  static final int LOCK_AFTER_FAILURES = 10;
  /** 锁定时长。 */
  static final Duration LOCK_DURATION = Duration.ofMinutes(15);

  /** username -> 时间窗内的失败时间戳（升序，队首最旧）。 */
  private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();
  /** username -> 解禁时刻。 */
  private final Map<String, Instant> lockedUntil = new ConcurrentHashMap<>();

  /**
   * 校验当前是否允许尝试登录。
   *
   * @param username 归一化后的账号名
   * @throws TooManyRequestsException 已被锁定，或时间窗内失败次数已达上限
   */
  public void assertAllowed(String username) {
    Instant now = Instant.now();
    Instant until = lockedUntil.get(username);
    if (until != null) {
      if (until.isAfter(now)) {
        long remainSeconds = Math.max(1, Duration.between(now, until).toSeconds());
        throw new TooManyRequestsException(
            "登录尝试过于频繁，账号已临时锁定，请 " + remainSeconds + " 秒后重试");
      }
      lockedUntil.remove(username);
      failures.remove(username);
    }
    Deque<Instant> window = failures.get(username);
    if (window != null) {
      int recent;
      synchronized (window) {
        prune(window, now);
        recent = window.size();
      }
      if (recent >= MAX_FAILURES_PER_WINDOW) {
        // 只触发窗口限流（不锁定）：给出可操作提示，避免"稍等一两秒再试"就没完
        throw new TooManyRequestsException(
            "登录尝试过于频繁，请 " + WINDOW.toSeconds() + " 秒后再试");
      }
    }
  }

  /** 记录一次失败；达到阈值则锁定。 */
  public void recordFailure(String username) {
    Instant now = Instant.now();
    Deque<Instant> window = failures.computeIfAbsent(username, k -> new ArrayDeque<>());
    int total;
    synchronized (window) {
      prune(window, now);
      window.addLast(now);
      total = window.size();
    }
    if (total >= LOCK_AFTER_FAILURES) {
      lockedUntil.put(username, now.plus(LOCK_DURATION));
      failures.remove(username);
    }
  }

  /** 登录成功后清空该账号的失败记录。 */
  public void recordSuccess(String username) {
    failures.remove(username);
    lockedUntil.remove(username);
  }

  /** 仅供测试/运维诊断：当前窗口内失败次数。 */
  int failureCount(String username) {
    Deque<Instant> window = failures.get(username);
    if (window == null) {
      return 0;
    }
    synchronized (window) {
      prune(window, Instant.now());
      return window.size();
    }
  }

  private static void prune(Deque<Instant> window, Instant now) {
    Instant cutoff = now.minus(WINDOW);
    while (!window.isEmpty() && window.peekFirst().isBefore(cutoff)) {
      window.pollFirst();
    }
  }
}
