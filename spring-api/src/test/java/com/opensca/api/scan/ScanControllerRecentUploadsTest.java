package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * recent-uploads 端点契约（「选择已上传制品」，方案 A）。
 *
 * <p>纯 JUnit + Mockito（本仓库无 Spring MVC 测试基座，与 {@link ScanControllerEngineSelectionTest}
 * 同口径）：这里验的是「绑定后的行为」——controller 把查询参数透传给 service，返回体形状是
 * 前端要消费的 {@code {items: [...]}}。登录/租户隔离在 AuthInterceptor 与 service 层落地
 * （{@code TenantScope.requireTenantId()}），由各自的单测覆盖，这里不重复。
 */
class ScanControllerRecentUploadsTest {

  private ScanService scanService;
  private ScanController controller;

  @BeforeEach
  void setUp() {
    scanService = mock(ScanService.class);
    controller = new ScanController(scanService, mock(ScanArchiveService.class));
  }

  private RecentUploadDto sample() {
    return new RecentUploadDto(
        "uploads/scan_a/app.zip", "app.zip", 50L, "供应链平台", 7L, "COMPLETED",
        Instant.parse("2026-12-17T03:00:00Z"));
  }

  @Test
  void 无参数时service收到null并返回items数组() {
    when(scanService.recentUploads(null, null)).thenReturn(List.of(sample()));

    java.util.Map<String, Object> body = controller.recentUploads(null, null);

    verify(scanService).recentUploads(null, null);
    assertThat(body).containsOnlyKeys("items");
    @SuppressWarnings("unchecked")
    List<RecentUploadDto> items = (List<RecentUploadDto>) body.get("items");
    assertThat(items).hasSize(1);
    RecentUploadDto item = items.get(0);
    assertThat(item.objectKey()).isEqualTo("uploads/scan_a/app.zip");
    assertThat(item.fileName()).isEqualTo("app.zip");
    assertThat(item.projectId()).isEqualTo(50L);
    assertThat(item.projectName()).isEqualTo("供应链平台");
    assertThat(item.lastScanTaskId()).isEqualTo(7L);
    assertThat(item.lastScanStatus()).isEqualTo("COMPLETED");
    assertThat(item.uploadedAt()).isEqualTo(Instant.parse("2026-12-17T03:00:00Z"));
  }

  @Test
  void projectId与q参数透传service() {
    when(scanService.recentUploads(42L, "app")).thenReturn(List.of());

    controller.recentUploads(42L, "app");

    verify(scanService).recentUploads(42L, "app");
  }

  @Test
  void 空列表也返回items键_前端按items渲染空态() {
    when(scanService.recentUploads(null, null)).thenReturn(List.of());

    java.util.Map<String, Object> body = controller.recentUploads(null, null);

    assertThat(body).containsEntry("items", List.of());
  }
}
