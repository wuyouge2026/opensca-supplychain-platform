package com.opensca.api.common;

/**
 * 认证凭据无效（用户名或口令错误）。
 *
 * <p>语义上属「未认证」，因此映射为 **401** 而不是 400：既符合 HTTP 语义，也便于前端统一
 * 处理「401 → 跳登录」以及安全监控按 401 统计登录失败。
 *
 * <p>注意：调用方应保持**不区分**「用户不存在」与「口令错误」的文案，避免账号枚举。
 */
public class InvalidCredentialsException extends RuntimeException {

  public InvalidCredentialsException(String message) {
    super(message);
  }
}
