package com.opensca.api.sbom;

import java.time.Instant;

public record SbomDto(
    long id,
    Long scanTaskId,
    Long projectId,
    String format,
    String objectKey,
    Instant createdAt) {}
