package com.opensca.api.scan;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/scans")
public class ScanController {
  private final ScanService scanService;

  public ScanController(ScanService scanService) {
    this.scanService = scanService;
  }

  @GetMapping
  public List<ScanTaskDto> list() {
    return scanService.listTasks();
  }

  @GetMapping("/{id}")
  public ScanTaskDto get(@PathVariable long id) {
    return scanService.getTask(id);
  }

  @PostMapping("/{id}/cancel")
  public ScanTaskDto cancel(@PathVariable long id) {
    return scanService.cancelTask(id);
  }

  @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  public ScanTaskDto create(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String projectName,
      @RequestParam(required = false, defaultValue = "json,html,cyclonedx") String formats,
      @RequestParam(required = false, defaultValue = "default") String reportTemplate,
      @RequestParam(required = false, defaultValue = "false") boolean enableAi,
      @RequestParam(required = false, defaultValue = "false") boolean enableCicdCheck,
      @RequestPart("file") MultipartFile file) {
    return scanService.createTask(new CreateScanRequest(
        projectId,
        projectName,
        formats,
        reportTemplate,
        enableAi,
        enableCicdCheck,
        file));
  }

  @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
  public ScanTaskDto createFromObject(@Valid @org.springframework.web.bind.annotation.RequestBody CreateObjectScanRequest request) {
    return scanService.createObjectTask(request);
  }

  public record CreateScanRequest(
      Long projectId,
      String projectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      boolean enableCicdCheck,
      MultipartFile file) {}

  public record CreateObjectScanRequest(
      Long projectId,
      String projectName,
      @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
      String sourceObjectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      boolean enableCicdCheck) {}
}