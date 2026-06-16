package com.opensca.api.finding;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/findings")
public class FindingController {
  private final FindingService findingService;

  public FindingController(FindingService findingService) {
    this.findingService = findingService;
  }

  @GetMapping
  public List<FindingDto> list(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String severity,
      @RequestParam(required = false) String status) {
    return findingService.listFindings(projectId, severity, status);
  }

  @GetMapping("/{id}")
  public FindingDto get(@PathVariable long id) {
    return findingService.getFinding(id);
  }

  @PostMapping("/{id}/review")
  public FindingDto review(
      @PathVariable long id,
      @Valid @RequestBody ReviewRequest request) {
    return findingService.submitReview(id, request.reviewer(), request.status(), request.comment());
  }

  @PostMapping("/{id}/retest")
  public FindingDto retest(
      @PathVariable long id,
      @Valid @RequestBody RetestRequest request) {
    return findingService.submitRetest(id, request.scanTaskId(), request.comment());
  }

  public record ReviewRequest(
      String reviewer,
      @NotBlank(message = "复核状态不能为空") String status,
      String comment) {}

  public record RetestRequest(
      Long scanTaskId,
      String comment) {}
}
