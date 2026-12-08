package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

import com.opensca.api.common.TooManyRequestsException;
import org.junit.jupiter.api.Test;

/**
 * 登录防爆破节流。
 *
 * <p>回归背景：登录接口原本没有任何频次限制——实测连续 12 次错误密码全部 401，
 * 无延迟、无锁定；而 Web 端口对全网卡开放且为明文 HTTP。
 */
class LoginThrottleTest {

  @Test
  void 窗口内失败达到上限后拒绝继续尝试() {
    LoginThrottle throttle = new LoginThrottle();
    for (int i = 0; i < LoginThrottle.MAX_FAILURES_PER_WINDOW; i++) {
      assertThatCode(() -> throttle.assertAllowed("admin")).doesNotThrowAnyException();
      throttle.recordFailure("admin");
    }

    assertThatThrownBy(() -> throttle.assertAllowed("admin"))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("频繁");
  }

  @Test
  void 连续失败达到锁定阈值后锁定并提示等待() {
    LoginThrottle throttle = new LoginThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("admin");
    }

    assertThatThrownBy(() -> throttle.assertAllowed("admin"))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("锁定");
  }

  @Test
  void 登录成功后清空失败计数() {
    LoginThrottle throttle = new LoginThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES - 1; i++) {
      throttle.recordFailure("admin");
    }
    throttle.recordSuccess("admin");

    for (int i = 0; i < LoginThrottle.MAX_FAILURES_PER_WINDOW; i++) {
      assertThatCode(() -> throttle.assertAllowed("admin")).doesNotThrowAnyException();
      throttle.recordFailure("admin");
    }
  }

  @Test
  void 不同账号互不影响() {
    LoginThrottle throttle = new LoginThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("victim");
    }

    assertThatCode(() -> throttle.assertAllowed("other")).doesNotThrowAnyException();
  }
}
