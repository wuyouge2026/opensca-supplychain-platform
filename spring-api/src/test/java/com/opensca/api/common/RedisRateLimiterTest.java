package com.opensca.api.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

/**
 * 分布式限流的单测。
 *
 * <p>重点不在"能限住"，而在两个容易出错的点：
 * <ul>
 *   <li>窗口过期只能在**首次写入**时设置（否则窗口永不结束，限流形同虚设）；</li>
 *   <li>Redis 不可用时必须**降级而不是失效**，且降级后限流仍然生效。</li>
 * </ul>
 */
class RedisRateLimiterTest {

  private StringRedisTemplate redisWithCounts(Long... counts) {
    StringRedisTemplate template = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    ValueOperations<String, String> valueOps = mock(ValueOperations.class);
    when(template.opsForValue()).thenReturn(valueOps);
    when(valueOps.increment(anyString())).thenReturn(counts[0], java.util.Arrays.copyOfRange(counts, 1, counts.length));
    return template;
  }

  @Test
  void enforcesLimitThroughRedis() {
    RedisRateLimiter limiter = new RedisRateLimiter(redisWithCounts(1L, 2L, 3L));

    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isFalse();
  }

  @Test
  void setsExpiryOnlyOnFirstHit() {
    StringRedisTemplate template = redisWithCounts(1L, 2L);
    RedisRateLimiter limiter = new RedisRateLimiter(template);

    limiter.tryAcquire("k", 5, 60_000L);
    limiter.tryAcquire("k", 5, 60_000L);

    // 每次 INCR 都续期会把窗口变成"永不结束"
    verify(template, times(1)).expire(anyString(), eq(60_000L), eq(TimeUnit.MILLISECONDS));
  }

  @Test
  void fallsBackToLocalWhenRedisFails() {
    StringRedisTemplate template = mock(StringRedisTemplate.class);
    when(template.opsForValue()).thenThrow(new RuntimeException("redis down"));
    RedisRateLimiter limiter = new RedisRateLimiter(template);

    // 降级后限流仍然生效：前两次放行，第三次拒绝
    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 2, 60_000L)).isFalse();
  }

  @Test
  void withoutRedisUsesLocalWindow() {
    RedisRateLimiter limiter = new RedisRateLimiter();

    assertThat(limiter.tryAcquire("k", 1, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 1, 60_000L)).isFalse();
    // 不同键互不影响
    assertThat(limiter.tryAcquire("other", 1, 60_000L)).isTrue();
  }

  @Test
  void windowExpiryReleasesQuota() throws Exception {
    RedisRateLimiter limiter = new RedisRateLimiter();

    // 窗口给足长度：否则两次调用之间的测试自身开销（日志/断点初始化实测 ~250ms）
    // 就会让窗口过期，断言随机器变快而随机失败
    assertThat(limiter.tryAcquire("k", 1, 500L)).isTrue();
    assertThat(limiter.tryAcquire("k", 1, 500L)).isFalse();
    Thread.sleep(700L);
    assertThat(limiter.tryAcquire("k", 1, 500L)).isTrue();
  }

  @Test
  void invalidKeyOrLimitIsNotBlocked() {
    StringRedisTemplate template = redisWithCounts(99L);
    RedisRateLimiter limiter = new RedisRateLimiter(template);

    assertThat(limiter.tryAcquire("", 1, 60_000L)).isTrue();
    assertThat(limiter.tryAcquire("k", 0, 60_000L)).isTrue();
    verify(template, never()).opsForValue();
  }
}
