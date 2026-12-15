package com.opensca.api.score;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

/**
 * 项目统一评分历史趋势响应（GET /api/projects/{projectId}/risk-score/history）。
 *
 * <p>每条 item 是一次评分计算落库的快照（V29 project_risk_score），按
 * {@code computed_at DESC, id DESC} 排序（同毫秒内按落库顺序倒排，保证确定性）。
 * 项目尚无快照时 {@code items} 为空列表（不是错误——新项目首次评分前趋势本来就是空的）。
 *
 * @param projectId 项目 ID
 * @param items 快照列表（数量受 limit 控制，默认 30、上限 200）
 */
public record ProjectRiskScoreHistoryDto(long projectId, List<Item> items) {

  /**
   * 单个历史快照。
   *
   * @param score 统一风险分（0-100，越大越危险）；与快照落库时的计算值一致
   * @param level 落库时的等级
   * @param basis 落库时的依据（BOTH / TECHNICAL_ONLY / MANAGEMENT_ONLY；NONE 不落库）
   * @param technicalScore 技术维度分；该次无技术数据时为 null
   * @param managementScore 管理维度分；该次无管理数据时为 null
   * @param computedAt 快照落库时间
   */
  public record Item(
      BigDecimal score,
      String level,
      String basis,
      BigDecimal technicalScore,
      BigDecimal managementScore,
      Instant computedAt) {}
}
