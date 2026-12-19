package com.opensca.api.common;

import java.util.List;
import java.util.Map;

/**
 * 阶段准出门禁未通过（HTTP 409，2026-12-18 P1 阶段门禁）。
 *
 * <p>与 {@link StateConflictException} 的区别：除用户可读 message 外，还携带完整的失败
 * 规则列表（rule + message），由 {@link ApiExceptionHandler} 映射为
 * {@code 409 {message, gate:{passed:false, failures:[...]}}}——前端据此整列展示失败规则，
 * 不只第一条。
 */
public class GateRejectedException extends RuntimeException {
  private final List<Map<String, Object>> failures;

  public GateRejectedException(String message, List<Map<String, Object>> failures) {
    super(message);
    this.failures = failures == null ? List.of() : List.copyOf(failures);
  }

  /** 全部失败规则（{rule, message}），供 409 body 与拒绝留痕共用同一份结论。 */
  public List<Map<String, Object>> failures() {
    return failures;
  }
}
