package com.opensca.api.project;

import java.time.Instant;

public record ProjectDto(
    long id,
    String name,
    String code,
    String supplierName,
    String owner,
    String status,
    String description,
    Instant createdAt,
    Instant updatedAt,
    Long customerId,
    String customerName) {}
