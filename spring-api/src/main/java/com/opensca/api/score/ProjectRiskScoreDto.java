package com.opensca.api.score;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * 统一项目风险评分响应（GET /api/projects/{projectId}/risk-score）。
 *
 * <p>口径：统一分 0-100，**越大越危险**；技术维度来自 finding，管理维度来自检查表
 * 得分率（{@code score_rate} 越高越好，已反转为风险分）。字段使用与项目其他 DTO
 * 一致的 camelCase。
 *
 * @param projectId 项目 ID
 * @param score 统一风险分（0-100）；无任何维度数据时为 null
 * @param level 风险等级（低风险/中低风险/中风险/较高风险/高风险）；score 为 null 时为 null
 * @param basis 评分依据：BOTH / TECHNICAL_ONLY / MANAGEMENT_ONLY / NONE
 * @param weights 两维度权重（技术 0.6 / 管理 0.4）
 * @param technical 技术维度明细（无发现时为零值，不返回 null）
 * @param management 管理维度明细；无可用评估快照时为 null
 * @param generatedAt 本次计算时间
 */
public record ProjectRiskScoreDto(
    long projectId,
    BigDecimal score,
    String level,
    String basis,
    Weights weights,
    Technical technical,
    Management management,
    Instant generatedAt) {

  /** 维度权重。 */
  public record Weights(BigDecimal technical, BigDecimal management) {}

  /**
   * 技术维度。
   *
   * @param score 0-100（越大越危险，sum 封顶 100）
   * @param counts 未关闭发现按严重度的计数
   * @param resolved 已解决（FIXED / FALSE_POSITIVE / WONT_FIX）的发现数
   * @param total 项目全部发现数（= 未关闭 + 已解决）
   */
  public record Technical(int score, SeverityCounts counts, int resolved, int total) {}

  /** 未关闭发现的严重度计数。 */
  public record SeverityCounts(int critical, int high, int medium, int low) {}

  /**
   * 管理维度。
   *
   * @param score 风险分 = clamp(100 - scoreRate, 0, 100)，越大越危险
   * @param scoreRate 检查表得分率（0-100，越高越好）
   * @param assessmentId 提供该快照的最新评估作业 ID
   * @param conclusion 检查表结论（如「不达标」）
   * @param computedAt 分类汇总快照计算时间
   */
  public record Management(
      BigDecimal score,
      BigDecimal scoreRate,
      long assessmentId,
      String conclusion,
      Instant computedAt) {}
}
