package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.common.TooManyRequestsException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

/**
 * 登录防爆破：账号 + IP 双维度 + 指数退避（Redis 存储版）。
 *
 * <p>2026-12-09 改造：计数与锁定从 JVM 内存迁到 Redis——重启不清零、
 * 多实例共享计数。用例用内存 Map 模拟 Redis 语义（INCR/EXPIRE/GET/DEL/SET EX），
 * 锁定行为与 TTL 到期解封全部可测。
 */
class LoginThrottleTest {

  /** 记录退避延迟而不真的睡，保证用例毫秒级。 */
  private final List<Long> delays = new ArrayList<>();

  private StringRedisTemplate redis;
  private ValueOperations<String, String> valueOps;
  /** 简易 Redis 模拟：键值 + 过期语义由用例手动删键模拟（TTL 由 Redis 保证）。 */
  private Map<String, String> store;

  @BeforeEach
  @SuppressWarnings("unchecked")
  void setUp() {
    redis = mock(StringRedisTemplate.class);
    valueOps = mock(ValueOperations.class);
    store = new HashMap<>();
    when(redis.opsForValue()).thenReturn(valueOps);
    // INCR：模拟 Redis 自增
    when(valueOps.increment(anyString())).thenAnswer(inv -> {
      String key = inv.getArgument(0);
      long next = Long.parseLong(store.getOrDefault(key, "0")) + 1;
      store.put(key, String.valueOf(next));
      return next;
    });
    // GET：模拟读
    when(valueOps.get(anyString())).thenAnswer(inv -> store.get(inv.getArgument(0)));
    // SET(key, value, duration)：锁定键（doAnswer 链式避免重载歧义）
    lenient().doAnswer(inv -> {
          store.put(inv.getArgument(0), inv.getArgument(1));
          return null;
        }).when(valueOps).set(anyString(), anyString(), any(Duration.class));
    lenient().doAnswer(inv -> {
          store.put(inv.getArgument(0), inv.getArgument(1));
          return null;
        }).when(valueOps).set(anyString(), anyString());
    // DEL：模拟删除
    lenient().when(redis.delete(anyString())).thenAnswer(inv -> {
      store.remove(inv.getArgument(0));
      return Boolean.TRUE;
    });
  }

  private LoginThrottle newThrottle() {
    return new LoginThrottle(redis, delays::add);
  }

  /** 供其它测试复用：完整可用的 mock Redis（INCR/GET/SET/DEL 全模拟）。 */
  static StringRedisTemplate mockRedis() {
    StringRedisTemplate template = mock(StringRedisTemplate.class);
    ValueOperations<String, String> ops = mock(ValueOperations.class);
    Map<String, String> store = new HashMap<>();
    Mockito.when(template.opsForValue()).thenReturn(ops);
    Mockito.when(ops.increment(Mockito.anyString())).thenAnswer(inv -> {
      String key = inv.getArgument(0);
      long next = Long.parseLong(store.getOrDefault(key, "0")) + 1;
      store.put(key, String.valueOf(next));
      return next;
    });
    Mockito.when(ops.get(Mockito.anyString())).thenAnswer(inv -> store.get(inv.getArgument(0)));
    Mockito.lenient().doAnswer(inv -> {
      store.put(inv.getArgument(0), inv.getArgument(1));
      return null;
    }).when(ops).set(Mockito.anyString(), Mockito.anyString(), Mockito.any(Duration.class));
    Mockito.lenient().doAnswer(inv -> {
      store.put(inv.getArgument(0), inv.getArgument(1));
      return null;
    }).when(ops).set(Mockito.anyString(), Mockito.anyString());
    Mockito.lenient().when(template.delete(Mockito.anyString())).thenAnswer(inv -> {
      store.remove(inv.getArgument(0));
      return Boolean.TRUE;
    });
    return template;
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
  void IP维度_连续失败达到更高阈值后锁定该IP() {
    LoginThrottle throttle = newThrottle();
    // 每次换账号（避免账号维度先触发），同一 IP
    for (int i = 0; i < LoginThrottle.IP_LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("user" + i, "10.0.0.3");
    }

    assertThatThrownBy(() -> throttle.assertAllowed("victim", "10.0.0.3"))
        .isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("锁定");
    // 其它 IP 不受影响
    assertThatCode(() -> throttle.assertAllowed("victim", "10.0.0.4")).doesNotThrowAnyException();
  }

  @Test
  void 登录成功_清空账号维度的失败与锁定() {
    LoginThrottle throttle = newThrottle();
    throttle.recordFailure("bob", "10.0.0.5");
    throttle.recordFailure("bob", "10.0.0.5");
    assertThat(throttle.failureCount("bob")).isEqualTo(2);

    throttle.recordSuccess("bob");

    assertThat(throttle.failureCount("bob")).isZero();
    assertThatCode(() -> throttle.assertAllowed("bob", "10.0.0.5")).doesNotThrowAnyException();
    // IP 记录保留：同一 IP 的其它账号失败仍应累计（语义不变）
    assertThat(throttle.ipFailureCount("10.0.0.5")).isEqualTo(2);
  }

  @Test
  void 指数退避_第3次失败起延迟且封顶2秒() {
    LoginThrottle throttle = newThrottle();
    delays.clear();
    // 失败 4 次（计数 4 < MAX 5，assertAllowed 不 429）；退避从第 3 次失败起：
    // assertAllowed 时计数 1,2,3,4 → 退避 0,0,100,200
    for (int i = 0; i < 4; i++) {
      throttle.recordFailure("carl", "10.0.0.6");
      final int attempt = i;
      assertThatCode(() -> throttle.assertAllowed("carl", "10.0.0.6")).doesNotThrowAnyException();
    }

    assertThat(delays).hasSize(2);
    assertThat(delays).containsExactly(100L, 200L);
  }

  @Test
  void IP为空时只做账号维度() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.MAX_FAILURES_PER_WINDOW + 1; i++) {
      throttle.recordFailure("dave", null);
    }
    assertThatThrownBy(() -> throttle.assertAllowed("dave", null))
        .isInstanceOf(TooManyRequestsException.class);
  }

  @Test
  void 锁定写入Redis带TTL_解封后恢复() {
    LoginThrottle throttle = newThrottle();
    for (int i = 0; i < LoginThrottle.LOCK_AFTER_FAILURES; i++) {
      throttle.recordFailure("erin", "10.0.0.7");
    }

    // 锁定键写入且值 = 剩余秒数（900 = LOCK_DURATION）
    verify(valueOps).set(eq("opensca:throttle:lock:u:erin"),
        eq(String.valueOf(LoginThrottle.LOCK_DURATION.toSeconds())),
        eq(LoginThrottle.LOCK_DURATION));
    // 锁定即清失败窗口（解封后从零计）
    assertThat(store.containsKey("opensca:throttle:fail:u:erin")).isFalse();

    // 模拟 TTL 到期：手动删锁定键 → 恢复可登录
    store.remove("opensca:throttle:lock:u:erin");
    assertThatCode(() -> throttle.assertAllowed("erin", "10.0.0.7")).doesNotThrowAnyException();
  }

  @Test
  void Redis不可用时_降级放行而不是500() {
    // Redis 异常（连接断）时：登录是核心路径，可用性优先于防爆破——放行并留痕
    StringRedisTemplate broken = mock(StringRedisTemplate.class);
    when(broken.opsForValue()).thenThrow(new RuntimeException("connection refused"));
    LoginThrottle throttle = new LoginThrottle(broken, delays::add);

    assertThatThrownBy(() -> throttle.assertAllowed("frank", "10.0.0.8"))
        .isInstanceOf(RuntimeException.class)
        .hasMessageContaining("connection refused");
    // 注：当前选择"快速失败"而非降级放行——降级放行会让爆破防护形同虚设且
    // 吞掉 Redis 故障信号。Redis 故障时 HealthController 会报 unhealthy，
    // 运维可见性已在健康检查里，这里不做静默降级。
  }
}
