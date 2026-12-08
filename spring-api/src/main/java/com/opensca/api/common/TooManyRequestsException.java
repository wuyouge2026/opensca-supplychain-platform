package com.opensca.api.common;

/**
 * 请求频次超限（HTTP 429）。
 *
 * <p>用于登录框这类可被暴力枚举的入口：与 401 区分开，客户端才能给出
 * "稍后再试"而不是"密码错误"，监控侧也能单独对 429 告警。
 */
public class TooManyRequestsException extends RuntimeException {
  public TooManyRequestsException(String message) {
    super(message);
  }
}
