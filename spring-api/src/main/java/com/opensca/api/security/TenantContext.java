package com.opensca.api.security;

import com.opensca.api.auth.AuthService;

/**
 * 当前请求的登录用户上下文（ThreadLocal）。
 *
 * <p>由 {@code AuthInterceptor} 在认证成功后写入、在请求结束时清理；服务层通过
 * {@link TenantScope} 读取，用于做租户归属判定。
 *
 * <p>为什么用 ThreadLocal 而不是给每个 Controller 方法加参数：本服务所有业务调用都是请求驱动
 * （无 @Scheduled/异步线程调用服务层），ThreadLocal 的生命周期与请求一致；这样可以避免改动
 * 20+ 处 Controller 签名，缩小改动面与回归风险。
 */
public final class TenantContext {

  private static final ThreadLocal<AuthService.SessionUser> CURRENT = new ThreadLocal<>();

  private TenantContext() {}

  /** 写入当前请求的登录用户（认证成功后调用）。 */
  public static void set(AuthService.SessionUser user) {
    CURRENT.set(user);
  }

  /** 读取当前请求的登录用户；未认证时为 {@code null}。 */
  public static AuthService.SessionUser get() {
    return CURRENT.get();
  }

  /** 清理，避免线程复用导致的身份串号（必须放在 finally/afterCompletion 中）。 */
  public static void clear() {
    CURRENT.remove();
  }
}
