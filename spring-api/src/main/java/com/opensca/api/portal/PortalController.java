package com.opensca.api.portal;

import com.opensca.api.permission.RequirePermission;
import com.opensca.api.report.ReportService;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 客户门户只读端点（/api/portal/**）。
 *
 * <p>所有端点都标注 {@code @RequirePermission("portal:view")}：CUSTOMER 角色由 V28 只授予该权限，
 * ADMIN 按 PermissionGuard 的既有口径恒定放行。客户范围由 {@link PortalService} 从会话用户绑定推导，
 * 本控制器不接收 customerId 参数；跨客户资源 id 统一 404。
 *
 * <p>拦截器另有一道硬隔离：角色含 CUSTOMER 且不含 ADMIN 时，仅 /api/auth/** 与 /api/portal/**
 * 可达（见 {@code AuthInterceptor}），因此门户账号即使知道业务接口路径也无法直接调用。
 */
@RestController
@RequestMapping("/api/portal")
public class PortalController {

  private final PortalService portalService;

  public PortalController(PortalService portalService) {
    this.portalService = portalService;
  }

  @GetMapping("/overview")
  @RequirePermission("portal:view")
  public PortalService.PortalOverview overview() {
    return portalService.overview();
  }

  @GetMapping("/projects")
  @RequirePermission("portal:view")
  public List<PortalService.PortalProject> projects() {
    return portalService.projects();
  }

  @GetMapping("/projects/{projectId}/findings")
  @RequirePermission("portal:view")
  public List<PortalService.PortalFinding> projectFindings(
      @PathVariable long projectId,
      @RequestParam(required = false) String severity) {
    return portalService.projectFindings(projectId, severity);
  }

  @GetMapping("/reports")
  @RequirePermission("portal:view")
  public List<PortalService.PortalReport> reports() {
    return portalService.reports();
  }

  @GetMapping("/reports/{id}/download")
  @RequirePermission("portal:view")
  public ResponseEntity<InputStreamResource> download(@PathVariable long id) {
    ReportService.ReportDownload download = portalService.reportDownload(id);
    String fileName = download.report().name() == null || download.report().name().isBlank()
        ? "opensca-report-" + id
        : download.report().name();
    return ResponseEntity.ok()
        .contentType(download.mediaType())
        .contentLength(download.contentLength())
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment()
                .filename(fileName, StandardCharsets.UTF_8)
                .build()
                .toString())
        .body(download.resource());
  }
}
