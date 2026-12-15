package com.opensca.api.finding;

import java.util.Map;

/**
 * 风险统计响应（GET /api/findings/summary）。
 *
 * <p>口径：
 * <ul>
 *   <li>{@code total}：过滤范围内的全部发现（**含已解决**）；</li>
 *   <li>{@code open} / {@code bySeverity}：只统计**未解决**的发现——status 不在
 *       FIXED / FALSE_POSITIVE / WONT_FIX 中（大小写不敏感）；status 为 NULL 视为未解决
 *       （fail-closed，与统一评分 {@code ProjectRiskScoreService} 同口径）；</li>
 *   <li>{@code bySeverity}：六个桶固定齐全（critical/high/medium/low/info/unknown），
 *       severity 未知或 NULL 进 {@code unknown}，不静默丢弃（脏数据也要被看见）；</li>
 *   <li>{@code byStatus}：按状态 UPPER 归一化计数，NULL / 空状态记为 {@code UNKNOWN}。</li>
 * </ul>
 *
 * @param total 全部发现数（含已解决）
 * @param open 未解决发现数
 * @param bySeverity 未解决发现按严重度计数（六桶齐全）
 * @param byStatus 全部发现按状态计数（UPPER 归一化）
 */
public record FindingSummaryDto(
    long total,
    long open,
    Map<String, Long> bySeverity,
    Map<String, Long> byStatus) {}
