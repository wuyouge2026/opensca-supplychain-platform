package com.opensca.api.asset;

import java.time.Instant;

public record AssetDto(
    long id,
    Long projectId,
    String name,
    String version,
    String ecosystem,
    String purl,
    String license,
    String assetType,
    String criticality,
    String owner,
    int vulns,
    int critical,
    int score,
    Instant createdAt,
    Instant updatedAt) {}
