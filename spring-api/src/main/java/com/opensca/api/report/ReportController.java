package com.opensca.api.report;

import com.opensca.api.permission.RequirePermission;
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
 * 人工端报告查询/下载。
 *
 * <p>权限口径（2026-12-17 审计 P1）：下载端点挂 {@code report:export}，与权限矩阵一致——
 * 此前该码只约束 Copilot 的 report.generate 动作，人工下载/生成端点全部无约束，
 * 矩阵里的勾选是装饰。门户下载走 {@code /api/portal/reports/{id}/download}
 * （{@code portal:view}，PortalController），不受本注解影响。
 */
@RestController
@RequestMapping("/api/reports")
public class ReportController {
  private final ReportService reportService;

  public ReportController(ReportService reportService) {
    this.reportService = reportService;
  }

  @GetMapping
  public List<ReportDto> list(@RequestParam(required = false) Long scanTaskId,
                              @RequestParam(required = false) Long customerId,
                              @RequestParam(required = false) Long projectId) {
    return reportService.listReports(scanTaskId, customerId, projectId);
  }

  @GetMapping("/{id}")
  public ReportDto get(@PathVariable long id) {
    return reportService.getReport(id);
  }

  @GetMapping("/{id}/download")
  @RequirePermission("report:export")
  public ResponseEntity<InputStreamResource> download(@PathVariable long id) {
    ReportService.ReportDownload download = reportService.openDownload(id);
    String fileName = download.report().name() == null || download.report().name().isBlank()
        ? "opensca-report-" + id
        : download.report().name();
    return ResponseEntity.ok()
        .contentType(download.mediaType())
        .contentLength(download.contentLength())
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment().filename(fileName, java.nio.charset.StandardCharsets.UTF_8).build().toString())
        .body(download.resource());
  }
}
