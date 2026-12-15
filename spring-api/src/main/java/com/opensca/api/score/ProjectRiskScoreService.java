package com.opensca.api.score;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.score.ProjectRiskScoreDto.Management;
import com.opensca.api.score.ProjectRiskScoreDto.SeverityCounts;
import com.opensca.api.score.ProjectRiskScoreDto.Technical;
import com.opensca.api.security.TenantScope;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 统一项目风险评分服务：把分散的技术发现与检查表管理评估收敛为「一个项目 = 一个
 * 0-100 风险分 + 等级 + 分解」。
 *
 * <p>方向统一：本服务所有分数（统一分、技术分、管理分）均为 **0-100，越大越危险**。
 * 检查表 {@code checklist_assessment_summary.score_rate} 是得分率（越高越好），
 * 管理维度用 {@code 100 - score_rate} 反转后参与合成。
 *
 * <h2>合成公式与理由</h2>
 * <ul>
 *   <li>技术维度：对未关闭发现按严重度加权求和后封顶 100
 *       （critical=25 / high=10 / medium=3 / low=1）。发现是平台的直接扫描证据，
 *       高严重度未关闭发现本身即构成较高风险。</li>
 *   <li>管理维度：{@code clamp(100 - score_rate, 0, 100)}。检查表回答的是流程与
 *       管理成熟度，得分率越低管理缺口越大。</li>
 *   <li>两维度都有：{@code score = 0.6 * technical + 0.4 * management}。技术发现是
 *       平台的证据核心，给 0.6；管理评估是补充视角，给 0.4——既能让管理短板影响
 *       项目分，又不会让一份未填完/偏宽松的检查表压过实际扫描证据。</li>
 *   <li>只有一个维度：直接采用该维度分数（不按 0 补齐另一维，避免把「无数据」误读为
 *       「零风险」）。</li>
 *   <li>两者都无：{@code score = null, basis = NONE}，等级也为 null。</li>
 * </ul>
 *
 * <h2>等级阈值</h2>
 * {@code <=20 低风险 / <=40 中低风险 / <=60 中风险 / <=80 较高风险 / >80 高风险}。
 *
 * <h2>数据来源与范围</h2>
 * <ul>
 *   <li>技术维度：{@code finding.project_id = projectId}，不按扫描任务拆分，项目全部
 *       发现都计入；未关闭 = status 不在 FIXED / FALSE_POSITIVE / WONT_FIX 中（即
 *       OPEN / CONFIRMED / RETESTING）。</li>
 *   <li>管理维度：仅纳入 {@code checklist_assessment.project_id = projectId} 的项目级
 *       评估；客户级评估（scope=CUSTOMER、project_id 为 NULL）不混入单个项目得分，
 *       避免同一客户下其他项目的事项影响本项目。取有持久化 summary 快照的最新一条
 *       （{@code computed_at DESC, updated_at DESC, id DESC}）。</li>
 *   <li>两维度均按当前租户校验；项目不属于当前租户时抛 {@link NotFoundException}。</li>
 * </ul>
 *
 * <h2>防御性归类</h2>
 * <ul>
 *   <li>status / severity 大小写不敏感（统一 trim + UPPER）。</li>
 *   <li>status 为 NULL 或未知值：不在已解决集合内，按「未关闭」计入风险（fail-closed）。</li>
 *   <li>severity 为 NULL 或未知值：按 low（权重 1）计入，并计入 low 计数——不静默忽略，
 *       保证脏数据不会让风险分凭空变小。</li>
 *   <li>summary 存在但 {@code score_rate} 为 NULL：无法反转，按「无管理维度」处理。</li>
 * </ul>
 */
@Service
public class ProjectRiskScoreService {

  /** 技术维度权重：扫描发现的直接证据是平台核心，占主导。 */
  static final BigDecimal TECHNICAL_WEIGHT = new BigDecimal("0.6");

  /** 管理维度权重：检查表是补充视角。 */
  static final BigDecimal MANAGEMENT_WEIGHT = new BigDecimal("0.4");

  private static final BigDecimal HUNDRED = new BigDecimal("100");
  private static final BigDecimal TWENTY = new BigDecimal("20");
  private static final BigDecimal FORTY = new BigDecimal("40");
  private static final BigDecimal SIXTY = new BigDecimal("60");
  private static final BigDecimal EIGHTY = new BigDecimal("80");

  /** 已解决状态：不计入技术风险分。 */
  private static final Set<String> RESOLVED_STATUSES =
      Set.of("FIXED", "FALSE_POSITIVE", "WONT_FIX");

  private static final String PROJECT_EXISTS_SQL = """
      SELECT id FROM project WHERE id = ? AND tenant_id = ?
      """;

  private static final String FINDING_COUNTS_SQL = """
      SELECT status, severity, COUNT(*) AS cnt
      FROM finding
      WHERE project_id = ?
      GROUP BY status, severity
      """;

  /**
   * 取项目级评估的最新持久化 summary。
   *
   * <p>先按 computed_at 倒序；computed_at 相同再按评估作业 updated_at 倒序，最后用
   * summary.id 兜底保证确定性。仅匹配 project_id（项目级），客户级评估的 project_id
   * 为 NULL，天然不会命中。
   */
  private static final String LATEST_SUMMARY_SQL = """
      SELECT a.id AS assessment_id, s.score_rate, s.conclusion, s.computed_at
      FROM checklist_assessment a
      JOIN checklist_assessment_summary s ON s.assessment_id = a.id
      WHERE a.project_id = ? AND a.tenant_id = ?
      ORDER BY s.computed_at DESC, a.updated_at DESC, s.id DESC
      LIMIT 1
      """;

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;

  public ProjectRiskScoreService(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
  }

  /**
   * 计算项目的统一风险评分。
   *
   * @param projectId 项目 ID
   * @return 统一分、等级、依据与两维度分解
   * @throws NotFoundException 项目不存在或不属于当前租户
   */
  public ProjectRiskScoreDto getProjectRiskScore(long projectId) {
    Long tenantId = tenantScope.requireTenantId();

    // 归属校验与项目读取同口径：查不到（含跨租户）一律 NotFound，不泄露存在性。
    List<Long> projectIds = jdbcTemplate.query(
        PROJECT_EXISTS_SQL, (rs, rowNum) -> rs.getLong(1), projectId, tenantId);
    if (projectIds.isEmpty()) {
      throw new NotFoundException("项目不存在: " + projectId);
    }

    Technical technical = loadTechnical(projectId);
    Management management = loadManagement(projectId, tenantId);

    // 维度「有数据」的判定：技术维度存在 = 项目至少有一条 finding（全部已解决也算有
    // 技术数据，技术分为 0）；管理维度存在 = 有可用 score_rate 的 summary。
    boolean hasTechnical = technical.total() > 0;
    boolean hasManagement = management != null;

    BigDecimal unifiedScore;
    String basis;
    if (hasTechnical && hasManagement) {
      unifiedScore = BigDecimal.valueOf(technical.score())
          .multiply(TECHNICAL_WEIGHT)
          .add(management.score().multiply(MANAGEMENT_WEIGHT))
          .setScale(2, RoundingMode.HALF_UP);
      basis = "BOTH";
    } else if (hasTechnical) {
      unifiedScore = BigDecimal.valueOf(technical.score()).setScale(2, RoundingMode.HALF_UP);
      basis = "TECHNICAL_ONLY";
    } else if (hasManagement) {
      unifiedScore = management.score();
      basis = "MANAGEMENT_ONLY";
    } else {
      unifiedScore = null;
      basis = "NONE";
    }

    return new ProjectRiskScoreDto(
        projectId,
        unifiedScore,
        levelFor(unifiedScore),
        basis,
        new ProjectRiskScoreDto.Weights(TECHNICAL_WEIGHT, MANAGEMENT_WEIGHT),
        technical,
        management,
        Instant.now());
  }

  private Technical loadTechnical(long projectId) {
    List<FindingRow> rows = jdbcTemplate.query(
        FINDING_COUNTS_SQL,
        (rs, rowNum) -> new FindingRow(
            rs.getString("status"), rs.getString("severity"), rs.getLong("cnt")),
        projectId);

    long critical = 0;
    long high = 0;
    long medium = 0;
    long low = 0;
    long resolved = 0;
    long total = 0;
    long riskPoints = 0;

    for (FindingRow row : rows) {
      long count = row.count();
      total += count;
      String status = normalize(row.status());
      if (RESOLVED_STATUSES.contains(status)) {
        resolved += count;
        continue;
      }
      // 未关闭（含 NULL/未知状态）：按严重度加权。未知/空严重度按 low 计，不忽略。
      switch (normalize(row.severity())) {
        case "CRITICAL" -> {
          critical += count;
          riskPoints += count * 25L;
        }
        case "HIGH" -> {
          high += count;
          riskPoints += count * 10L;
        }
        case "MEDIUM" -> {
          medium += count;
          riskPoints += count * 3L;
        }
        default -> {
          low += count;
          riskPoints += count;
        }
      }
    }

    int technicalScore = (int) Math.min(100L, riskPoints);
    return new Technical(
        technicalScore,
        new SeverityCounts((int) critical, (int) high, (int) medium, (int) low),
        (int) resolved,
        (int) total);
  }

  private Management loadManagement(long projectId, Long tenantId) {
    List<ManagementRow> rows = jdbcTemplate.query(
        LATEST_SUMMARY_SQL,
        (rs, rowNum) -> {
          Timestamp computedAt = rs.getTimestamp("computed_at");
          return new ManagementRow(
              rs.getLong("assessment_id"),
              rs.getBigDecimal("score_rate"),
              rs.getString("conclusion"),
              computedAt == null ? null : computedAt.toInstant());
        },
        projectId,
        tenantId);
    if (rows.isEmpty()) {
      return null;
    }
    ManagementRow row = rows.get(0);
    if (row.scoreRate() == null) {
      // 得分率缺失无法反转；按无管理维度处理，不把 NULL 当成 0 分。
      return null;
    }
    BigDecimal riskScore = HUNDRED.subtract(row.scoreRate())
        .max(BigDecimal.ZERO)
        .min(HUNDRED)
        .setScale(2, RoundingMode.HALF_UP);
    return new Management(
        riskScore, row.scoreRate(), row.assessmentId(), row.conclusion(), row.computedAt());
  }

  /**
   * 风险分 → 等级。阈值固定，边界取闭区间。
   *
   * @param score 统一风险分；null 返回 null
   * @return 低风险 / 中低风险 / 中风险 / 较高风险 / 高风险
   */
  static String levelFor(BigDecimal score) {
    if (score == null) {
      return null;
    }
    if (score.compareTo(TWENTY) <= 0) {
      return "低风险";
    }
    if (score.compareTo(FORTY) <= 0) {
      return "中低风险";
    }
    if (score.compareTo(SIXTY) <= 0) {
      return "中风险";
    }
    if (score.compareTo(EIGHTY) <= 0) {
      return "较高风险";
    }
    return "高风险";
  }

  private static String normalize(String value) {
    return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
  }

  /** 技术维度查询行（包内可见，便于纯 JUnit 测试构造）。 */
  record FindingRow(String status, String severity, long count) {}

  /** 管理维度查询行（包内可见，便于纯 JUnit 测试构造）。 */
  record ManagementRow(
      long assessmentId, BigDecimal scoreRate, String conclusion, Instant computedAt) {}
}
