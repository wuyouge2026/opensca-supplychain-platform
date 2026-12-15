package com.opensca.api.report;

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
