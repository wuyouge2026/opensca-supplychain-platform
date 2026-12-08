package com.opensca.api.common;

/**
 * 会话客户与资源归属不一致（HTTP 403）。
 *
 * <p>典型场景：扫描创建带了 projectId，但该项目属于另一个客户/租户——
 * 与 401（未认证）、404（资源不存在）区分开，客户端才能提示"请切换客户视角"。
 */
public class CustomerMismatchException extends RuntimeException {
  public CustomerMismatchException(String message) {
    super(message);
  }
}
