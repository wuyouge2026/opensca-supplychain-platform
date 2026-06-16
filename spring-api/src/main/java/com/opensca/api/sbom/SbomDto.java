package com.opensca.api.sbom;

import java.time.Instant;

public record SbomDto(
    long id,
    Long scanTaskId,
    Long projectId,
    String project,
    String version,
    String format,
    String objectKey,
    int components,
    String level,
    Instant generated,
    Instant createdAt) {}
