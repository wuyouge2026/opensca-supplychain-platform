package com.opensca.api.scan;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/internal/scanner")
public class ScannerCallbackController {
  private final ScanService scanService;

  public ScannerCallbackController(ScanService scanService) {
    this.scanService = scanService;
  }

  @PostMapping("/callback")
  public Map<String, Object> callback(@Valid @RequestBody ScannerCallbackRequest request) {
    scanService.applyCallback(request);
    return Map.of("accepted", true, "businessTaskId", request.businessTaskId());
  }

  public record ScannerCallbackRequest(
      @NotBlank(message = "businessTaskId 不能为空") String businessTaskId,
      String scannerTaskId,
      String status,
      /** 扫描器上报的进度（0-100，可空）。为空时后端按状态推断，保证「进行中」也能落库。 */
      Integer progress,
      Map<String, Object> summary,
      String resultObjectKey,
      List<String> reportObjectKeys,
      String error) {}
}
