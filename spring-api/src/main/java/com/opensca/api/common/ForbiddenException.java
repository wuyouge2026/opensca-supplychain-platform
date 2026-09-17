package com.opensca.api.common;

/**
 * 已认证但不允许访问该资源（租户归属不匹配、缺少租户绑定等）时抛出。
 *
 * <p>由 {@code ApiExceptionHandler} 转换为 HTTP 403。
 * 不直接使用 Spring Security 的 {@code AccessDeniedException}，因为本服务只引入了
 * {@code spring-security-crypto}，不引入整套 Security 依赖。
 */
public class ForbiddenException extends RuntimeException {

  public ForbiddenException(String message) {
    super(message);
  }
}
