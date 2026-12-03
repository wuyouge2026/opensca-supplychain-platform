package com.opensca.api.common;

/**
 * 资源当前状态不允许该操作（HTTP 409 Conflict）。
 *
 * <p>典型场景：取消一个已终态（COMPLETED/FAILED/CANCELLED）的扫描任务。
 * 为什么单独建模而不是让 IllegalStateException 炸 500：状态冲突是客户端可理解、
 * 可操作的正常业务结果（刷新列表即可看到终态），500 会误导用户以为服务端故障。
 */
public class StateConflictException extends RuntimeException {
  public StateConflictException(String message) {
    super(message);
  }
}
