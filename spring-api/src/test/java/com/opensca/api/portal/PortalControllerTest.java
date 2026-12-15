package com.opensca.api.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.permission.RequirePermission;
import com.opensca.api.report.ReportDto;
import com.opensca.api.report.ReportService;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * 客户门户控制器测试：所有端点必须声明 portal:view 权限，并正确委托 PortalService。
 */
class PortalControllerTest {

  private final PortalService portalService = mock(PortalService.class);
  private final PortalController controller = new PortalController(portalService);

  @Test
  void 所有门户端点都标注portal_view权限() {
    int endpoints = 0;
    for (Method method : PortalController.class.getDeclaredMethods()) {
      if (!method.isAnnotationPresent(org.springframework.web.bind.annotation.GetMapping.class)) {
        continue;
      }
      endpoints++;
      RequirePermission annotation = method.getAnnotation(RequirePermission.class);
      assertThat(annotation)
          .as("端点 %s 必须标注 @RequirePermission(\"portal:view\")", method.getName())
          .isNotNull();
      assertThat(annotation.value()).isEqualTo("portal:view");
    }
    assertThat(endpoints).isEqualTo(5);
  }

  @Test
  void overview_委托服务() {
    PortalService.PortalOverview overview = new PortalService.PortalOverview(
        5L, "甲方科技有限公司", 2L, new PortalService.OpenFindingSummary(1L, 0L, 1L, 0L, 0L), 1L);
    when(portalService.overview()).thenReturn(overview);

    assertThat(controller.overview()).isSameAs(overview);
  }

  @Test
  void projectFindings_带severity委托服务() {
    PortalService.PortalFinding finding = new PortalService.PortalFinding(
        1L, "风险", "high", "OPEN", "comp", "1.0");
    when(portalService.projectFindings(11L, "high")).thenReturn(List.of(finding));

    assertThat(controller.projectFindings(11L, "high")).containsExactly(finding);
  }

  @Test
  void download_按报告名生成附件头并返回文件流() {
    ReportDto report = new ReportDto(
        21L, null, "cust:5", "标准评估报告.html", "html", "k", Instant.now(), 5L, "甲方科技有限公司");
    ReportService.ReportDownload download = new ReportService.ReportDownload(
        report, new InputStreamResource(new java.io.ByteArrayInputStream("x".getBytes(StandardCharsets.UTF_8))),
        1L, MediaType.TEXT_HTML);
    when(portalService.reportDownload(21L)).thenReturn(download);

    ResponseEntity<InputStreamResource> response = controller.download(21L);

    assertThat(response.getStatusCode().value()).isEqualTo(200);
    assertThat(response.getHeaders().getContentDisposition().getFilename()).isEqualTo("标准评估报告.html");
    assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.TEXT_HTML);
    assertThat(response.getBody()).isSameAs(download.resource());
    verify(portalService).reportDownload(21L);
  }
}
