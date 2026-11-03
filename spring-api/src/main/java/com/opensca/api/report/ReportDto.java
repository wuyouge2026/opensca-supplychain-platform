package com.opensca.api.report;

import java.time.Instant;

public record ReportDto(
    long id,
    Long scanTaskId,
    String businessTaskId,
    String name,
    String format,
    String objectKey,
    Instant createdAt,
    Long customerId,
    String customerName) {}
