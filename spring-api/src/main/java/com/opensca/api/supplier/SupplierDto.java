package com.opensca.api.supplier;

import java.time.Instant;

public record SupplierDto(
    long id,
    String name,
    String code,
    String contact,
    String status,
    int packages,
    int risks,
    int score,
    String level,
    Instant createdAt,
    Instant updatedAt) {}
