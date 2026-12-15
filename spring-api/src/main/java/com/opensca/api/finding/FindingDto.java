package com.opensca.api.finding;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record FindingDto(
    long id,
    Long scanTaskId,
    Long projectId,
    /**
     * 关联资产（V26）。**NULL 有语义**：该发现不是组件级风险（文件/配置/密钥/IaC），
     * 或无法唯一归属到某个资产——不是"还没回填"。
     */
    Long assetId,
    String title,
    String severity,
    String componentName,
    String componentVersion,
    String status,
    /** VEX 声明（取值与校验见 {@link FindingVex}）：判定状态 / 理由 / 来源 / 责任人与时间 */
    String vexStatus,
    String vexJustification,
    String vexSource,
    String vexUpdatedBy,
    Instant vexUpdatedAt,
    Map<String, Object> rawJson,
    List<ReviewDto> reviews,
    List<RetestDto> retests,
    Instant createdAt,
    Instant updatedAt) {

  public record ReviewDto(
      long id,
      long findingId,
      String reviewer,
      String status,
      String comment,
      Instant createdAt) {}

  public record RetestDto(
      long id,
      long findingId,
      Long scanTaskId,
      String status,
      /** 复测结论：FIXED / STILL_PRESENT / INCONCLUSIVE（引擎未覆盖，fail-closed）；null 表示尚未得出（人工登记或扫描未完成） */
      String result,
      String comment,
      Instant createdAt) {}
}