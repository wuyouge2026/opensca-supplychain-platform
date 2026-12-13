package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 手动情报采集触发（2026-12-13）行为锁定。
 *
 * <p>关键契约：
 * <ol>
 *   <li>触发是**异步**的——接口立即返回，不阻塞等外部情报源（否则超过 RestClient
 *       120 秒读超时，用户会看到"失败"但采集其实还在跑）；</li>
 *   <li>并发保护——已有任务在跑时返回 409（StateConflictException），避免重复采集
 *       与重复发现；</li>
 *   <li>失败要留痕（审计 + 可读原因），不能静默。</li>
 * </ol>
 */
class IntelCollectServiceTest {

  private IntelCollectService service;

  private IntelCollectService build(ScannerBusinessClient scanner, AuditService audit) {
    service = new IntelCollectService(scanner, audit);
    return service;
  }

  @Test
  void 触发立即返回且标记为已触发() {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    AuditService audit = mock(AuditService.class);
    when(scanner.postMap(eq("/intel/collect"), any())).thenAnswer(invocation -> {
      Thread.sleep(400); // 模拟慢采集：触发接口不能等它
      return Map.of("new_vulns", 2);
    });

    Map<String, Object> result = build(scanner, audit).trigger();

    assertThat(result.get("triggered")).isEqualTo(true);
    assertThat(result.get("startedAt")).isNotNull();
    // 触发返回时任务仍在跑（异步语义）
    assertThat(service.isRunning()).isTrue();
    service.shutdown();
  }

  @Test
  void 采集中再次触发返回409() {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    AuditService audit = mock(AuditService.class);
    when(scanner.postMap(eq("/intel/collect"), any())).thenAnswer(invocation -> {
      Thread.sleep(600);
      return Map.of();
    });

    build(scanner, audit).trigger();

    assertThatThrownBy(() -> service.trigger())
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("已有情报采集任务在进行中");
    service.shutdown();
  }

  @Test
  void 完成后状态记录结果并复位running() {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    AuditService audit = mock(AuditService.class);
    when(scanner.postMap(eq("/intel/collect"), any()))
        .thenReturn(Map.of("new_vulns", 5, "findings_created", 3));

    build(scanner, audit).trigger();

    verify(scanner, timeout(3000)).postMap(eq("/intel/collect"), any());
    verify(audit, timeout(3000)).record(eq("system"), eq("TRIGGER_INTEL_COLLECT"),
        eq("intel"), eq("manual"), any());

    // 等后台线程收尾
    for (int i = 0; i < 50 && service.isRunning(); i++) {
      try {
        Thread.sleep(50);
      } catch (InterruptedException ignored) {
        Thread.currentThread().interrupt();
      }
    }
    assertThat(service.isRunning()).isFalse();
    Map<String, Object> status = service.status();
    assertThat(status.get("ok")).isEqualTo(true);
    assertThat(status.get("running")).isEqualTo(false);
    assertThat(status.get("finishedAt")).isNotNull();
    service.shutdown();
  }

  @Test
  void 采集失败记录原因并写失败审计() {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    AuditService audit = mock(AuditService.class);
    when(scanner.postMap(eq("/intel/collect"), any()))
        .thenThrow(new RuntimeException("扫描服务不可用"));

    build(scanner, audit).trigger();

    verify(audit, timeout(3000)).record(eq("system"), eq("TRIGGER_INTEL_COLLECT_FAILED"),
        eq("intel"), eq("manual"), any());

    for (int i = 0; i < 50 && service.isRunning(); i++) {
      try {
        Thread.sleep(50);
      } catch (InterruptedException ignored) {
        Thread.currentThread().interrupt();
      }
    }
    Map<String, Object> status = service.status();
    assertThat(status.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(status.get("error"))).contains("扫描服务不可用");
    service.shutdown();
  }

  @Test
  void 未触发时status为空且running为false() {
    ScannerBusinessClient scanner = mock(ScannerBusinessClient.class);
    AuditService audit = mock(AuditService.class);
    Map<String, Object> status = build(scanner, audit).status();
    assertThat(status.get("running")).isEqualTo(false);
    verify(scanner, never()).postMap(any(), any());
    service.shutdown();
  }
}
