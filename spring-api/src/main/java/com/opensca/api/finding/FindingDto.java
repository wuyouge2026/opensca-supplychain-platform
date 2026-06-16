package com.opensca.api.finding;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record FindingDto(
    long id,
    Long scanTaskId,
    Long projectId,
    String title,
    String severity,
    String componentName,
    String componentVersion,
    String status,
    Map<String, Object> rawJson,
    List<ReviewDto> reviews,
    List<RetestDto> retests,
    Instant createdAt,
    Instant updatedAt) {

  public record ReviewDto(
      long id,
      long findingId,
      String reviewer,
      String status,
      String comment,
      Instant createdAt) {}

  public record RetestDto(
      long id,
      long findingId,
      Long scanTaskId,
      String status,
      String comment,
      Instant createdAt) {}
}
