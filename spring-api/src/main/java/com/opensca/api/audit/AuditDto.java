package com.opensca.api.audit;

import java.time.Instant;
import java.util.Map;

public record AuditDto(
    long id,
    String actor,
    String action,
    String targetType,
    String targetId,
    Map<String, Object> detail,
    Instant createdAt) {}
