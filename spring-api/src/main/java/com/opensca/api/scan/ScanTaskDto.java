package com.opensca.api.scan;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record ScanTaskDto(
    long id,
    String businessTaskId,
    Long projectId,
    String projectName,
    String scannerTaskId,
    String inputObjectKey,
    String outputPrefix,
    String sourceObjectName,
    List<String> formats,
    String status,
    int progress,
    Map<String, Object> summary,
    String resultObjectKey,
    List<String> reportObjectKeys,
    String errorMessage,
    Instant createdAt,
    Instant updatedAt) {}
