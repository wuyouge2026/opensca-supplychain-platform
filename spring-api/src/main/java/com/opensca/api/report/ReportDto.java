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
    String customerName,
    Long projectId) {

  /** 兼容旧调用方（报告列表/门户单测不关心项目归属时的 9 参形态）。 */
  public ReportDto(
      long id,
      Long scanTaskId,
      String businessTaskId,
      String name,
      String format,
      String objectKey,
      Instant createdAt,
      Long customerId,
      String customerName) {
    this(id, scanTaskId, businessTaskId, name, format, objectKey, createdAt, customerId,
        customerName, null);
  }
}
