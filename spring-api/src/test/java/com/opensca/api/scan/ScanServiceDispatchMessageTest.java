package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * 派发失败信息脱敏。
 *
 * <p>回归背景：建任务时不带 flags 会抛 NPE，外层 catch 把 {@code ex.getMessage()} 直接
 * 写进 scan_task.error_message，任务详情页因此把
 * {@code com.opensca.api.scan.ScanController$ScanFlags.cnVuln()} 这类内部类名
 * 暴露给最终用户，且接口仍返回 200。
 */
class ScanServiceDispatchMessageTest {

  @Test
  void 内部空指针不泄露类名() {
    RuntimeException npe = new NullPointerException(
        "Cannot invoke \"com.opensca.api.scan.ScanController$ScanFlags.cnVuln()\" because \"flags\" is null");

    String message = ScanService.dispatchFailureMessage(npe);

    assertThat(message).doesNotContain("com.opensca");
    assertThat(message).doesNotContain("$");
    assertThat(message).contains("派发失败");
  }

  @Test
  void 扫描器返回的业务原因原样保留() {
    RuntimeException rejected = new IllegalStateException(
        "Scanner API 拒绝请求（400 BAD_REQUEST）: {\"detail\":\"jelly_path 不在允许的工具路径内\"}");

    assertThat(ScanService.dispatchFailureMessage(rejected))
        .startsWith("Scanner API 拒绝请求（400 BAD_REQUEST）");
  }

  @Test
  void 空异常也能给出可读文本() {
    assertThat(ScanService.dispatchFailureMessage(null)).contains("派发失败");
    assertThat(ScanService.dispatchFailureMessage(new RuntimeException())).contains("派发失败");
  }
}
