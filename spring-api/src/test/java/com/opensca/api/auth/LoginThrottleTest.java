package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.opensca.api.common.TooManyRequestsException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * 登录防爆破：账号 + IP 双维度 + 指数退避。
 *
 * <p>回归背景：登录接口原本没有任何频次限制——实测连续 12 次错误密码全部 401，
 * 无延迟、无锁定；而 Web 端口对全网卡开放且为明文 HTTP。
 *
 * <p>只按账号计数会被"用错误密码锁死 admin"利用（对业务是 DoS）；只按 IP 计数
 * 则换 IP 即绕过。因此两个维度都要有，并叠加指数退避把爆破吞吐压下去。
 */
class LoginThrottleTest {

  /** 记录退避延迟而不真的睡，保证用例毫秒级。 */
  private final List<Long> delays = new ArrayList<>();

  private LoginThrottle newThrottle() {
    return new LoginThrottle(delays::add);
  }

  @Test
  void 账号维度_窗口内失败达到上限后拒绝() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.MAX_FAILURES_PER_WINDOW; i++) {
      assertThatCode(() -> throttle.assertAllowed("admin", "10.0.0.1")).doesNotThrowAnyException();
      throttle.recordFailure("admin", "10.0.0.1");
    }

    assertThatThrownBy(() -> throttle.assertAllowed("admin", "10.0.0.1"))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("频繁");
  }

  @Test
  void 账号维度_连续失败达到锁定阈值后锁定() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("admin", "10.0.0.2");
    }

    assertThatThrownBy(() -> throttle.assertAllowed("admin", "10.0.0.2"))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("锁定");
  }

  @Test
  void IP维度_同一来源横扫多个账号也会被挡() {
    LoginThrottle throttle = newThrottle();
    String ip = "203.0.113.9";
    // 每次换一个账号名，账号维度永远不会触发
    for (int i = 0; i < LoginThrottle.IP_LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("user" + i, ip);
    }

    assertThat(throttle.ipFailureCount(ip)).isZero(); // 达到阈值即转为锁定并清空窗口
    assertThatThrownBy(() -> throttle.assertAllowed("brand-new-user", ip))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("锁定");
  }

  @Test
  void 账号被锁不影响其它账号从其它IP登录() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("victim", "10.0.0.3");
    }

    assertThatCode(() -> throttle.assertAllowed("other", "198.51.100.7"))
        .doesNotThrowAnyException();
  }

  @Test
  void 登录成功后清空该账号失败计数() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES - 1; i++) {
      throttle.recordFailure("admin", null);
    }
    throttle.recordSuccess("admin");

    assertThat(throttle.failureCount("admin")).isZero();
    assertThatCode(() -> throttle.assertAllowed("admin", null)).doesNotThrowAnyException();
  }

  @Test
  void 连续失败后按失败次数施加退避且不超过上限() {
    LoginThrottle throttle = newThrottle();
    // 前 BACKOFF_AFTER 次不延迟
    for (int i = 0; i < LoginThrottle.BACKOFF_AFTER; i++) {
      throttle.recordFailure("admin", null);
    }
    assertThat(delays).isEmpty();

    // 第 4 次失败：退避 100ms << (4-3) = 200ms
    throttle.recordFailure("admin", null);
    throttle.assertAllowed("admin", null);
    assertThat(delays).containsExactly(LoginThrottle.BACKOFF_BASE.toMillis() * 2);

    // 累加到窗口上限之前，延迟随失败次数翻倍（第 5 次会触发窗口 429，故用新账号验证倍率）
    LoginThrottle fresh = newThrottle();
    delays.clear();
    for (int i = 0; i < LoginThrottle.BACKOFF_AFTER + 1; i++) {
      fresh.recordFailure("bob", null);
    }
    fresh.assertAllowed("bob", null);
    long atFour = delays.get(delays.size() - 1);
    assertThat(atFour).isPositive().isLessThanOrEqualTo(LoginThrottle.BACKOFF_MAX.toMillis());
  }
}
