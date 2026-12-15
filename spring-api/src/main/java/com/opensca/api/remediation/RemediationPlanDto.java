package com.opensca.api.remediation;

import java.time.Instant;
import java.time.LocalDate;

/**
 * 整改计划（remediation_plan）返回视图。
 *
 * <p>字段口径与 V32 迁移及 {@link RemediationPlanService} 校验保持一致：
 * {@code strategy} 取 MITIGATE/ACCEPT/TRANSFER/AVOID，{@code status} 取
 * OPEN/IN_PROGRESS/DONE/VERIFIED/CLOSED。{@code tenantId} 故意不暴露给前端。
 *
 * @param overdue 是否逾期：{@code due_date < 今天} 且状态不在 DONE/VERIFIED/CLOSED
 */
public record RemediationPlanDto(
    long id,
    long projectId,
    Long findingId,
    Long assetId,
    String title,
    String strategy,
    String owner,
    LocalDate dueDate,
    String status,
    String measures,
    String verificationNote,
    String createdBy,
    String verifiedBy,
    Instant verifiedAt,
    boolean overdue,
    Instant createdAt,
    Instant updatedAt) {}
