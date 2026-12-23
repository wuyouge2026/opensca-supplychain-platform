package com.opensca.api.score;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.score.ProjectRiskScoreDto.Management;
import com.opensca.api.score.ProjectRiskScoreDto.SeverityCounts;
import com.opensca.api.score.ProjectRiskScoreDto.Technical;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

  /** 评分快照落库（V29）：detail_json 存完整响应载荷，列存趋势折线要用的五个字段。 */
  private static final String INSERT_SNAPSHOT_SQL = """
      INSERT INTO project_risk_score
        (tenant_id, project_id, score, level, basis, technical_score, management_score, detail_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, CAST(? AS JSON))
      """;

  /** 历史趋势查询：只取折线需要的列；排序含 id 兜底，同毫秒快照顺序确定。 */
  private static final String HISTORY_SQL = """
      SELECT score, level, basis, technical_score, management_score, computed_at
      FROM project_risk_score
      WHERE project_id = ? AND tenant_id = ?
      ORDER BY computed_at DESC, id DESC
      LIMIT ?
      """;

  /** 历史趋势默认条数与上限（契约见 {@link ProjectRiskScoreHistoryDto}）。 */
  static final int DEFAULT_HISTORY_LIMIT = 30;
  static final int MAX_HISTORY_LIMIT = 200;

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

  private static final Logger log = LoggerFactory.getLogger(ProjectRiskScoreService.class);

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final JsonSupport json;

  /**
   * 兼容既有调用/单测：不注入 {@link JsonSupport} 时用独立 ObjectMapper 兜底
   * （detail_json 的序列化不依赖调用方装配）。
   *
   * <p>注意：类上有两个构造器时 Spring 不再走「唯一构造器注入」，必须显式标记
   * 主构造器——否则容器启动即抛 {@code NoSuchMethodException: <init>()}
   * （实测：加 history 持久化时新增 3 参构造器后漏了这条，部署 unhealthy）。
   */
  public ProjectRiskScoreService(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
    this(jdbcTemplate, tenantScope, new JsonSupport(new ObjectMapper()));
  }

  @org.springframework.beans.factory.annotation.Autowired
  public ProjectRiskScoreService(JdbcTemplate jdbcTemplate, TenantScope tenantScope, JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.json = json;
  }

  /** 当前会话客户可见的项目（ADMIN 全客户视角 session=null 时仅租户过滤）。 */
  private List<Long> findVisibleProject(long projectId, Long tenantId) {
    Long sessionCustomerId = TenantContext.customerId();
    String sql = "SELECT id FROM project WHERE id = ? AND tenant_id = ?"
        + (sessionCustomerId == null ? "" : " AND customer_id = ?");
    Object[] args = sessionCustomerId == null
        ? new Object[] {projectId, tenantId}
        : new Object[] {projectId, tenantId, sessionCustomerId};
    return jdbcTemplate.query(sql, (rs, rowNum) -> rs.getLong(1), args);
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
    List<Long> projectIds = findVisibleProject(projectId, tenantId);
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

  /**
   * 显式记录一次评分快照（POST /risk-score/snapshot）。GET 评分只读计算，不再有写副作用；
   * 需要趋势点时由调用方显式触发。
   */
  public ProjectRiskScoreDto recordProjectRiskScoreSnapshot(long projectId) {
    ProjectRiskScoreDto dto = getProjectRiskScore(projectId);
    persistSnapshot(tenantScope.requireTenantId(), dto);
    return dto;
  }

  /**
   * 把本次计算结果落一行快照（V29 project_risk_score）。
   *
   * <p>为什么不落 basis = NONE：NONE 是「没数据」而不是「零风险」，落进趋势会让新项目
   * 在首次扫描前先出现一段虚假的空谷。为什么 {@code basis} 列 NOT NULL 但 score/level
   * 可空：历史趋势要能区分「评了 0 分」与「只有单维度数据」。
   *
   * <p>为什么整个落库只有一次 try/catch、失败不重试也不上抛：评分是用户正在等待的同步读请求，
   * 快照只是旁路产物——落库失败时趋势少一个点，远好过评分接口 500；重试则可能把一次点击
   * 放大成多次扫描周期。失败记 WARN（含 projectId 与 basis），运维可据日志核对趋势缺口。
   */
  private void persistSnapshot(Long tenantId, ProjectRiskScoreDto dto) {
    if ("NONE".equals(dto.basis())) {
      return;
    }
    try {
      jdbcTemplate.update(
          INSERT_SNAPSHOT_SQL,
          tenantId,
          dto.projectId(),
          dto.score(),
          dto.level(),
          dto.basis(),
          dto.technical() == null ? null
              : BigDecimal.valueOf(dto.technical().score()).setScale(2, RoundingMode.HALF_UP),
          dto.management() == null ? null : dto.management().score(),
          json.write(detailPayload(dto)));
    } catch (Exception ex) {
      log.warn("评分快照落库失败（不影响本次评分返回）：projectId={}，basis={}",
          dto.projectId(), dto.basis(), ex);
    }
  }

  /**
   * 项目评分历史趋势（GET /api/projects/{projectId}/risk-score/history）。
   *
   * <p>租户校验与 {@link #getProjectRiskScore} 同口径：项目不存在或跨租户一律
   * {@link NotFoundException}（不泄露存在性）。无快照返回空列表，不是错误。
   *
   * @param limit 返回条数上限；缺省 30、下限 1、上限 200（超出按 200 夹取）
   */
  public ProjectRiskScoreHistoryDto getProjectRiskScoreHistory(long projectId, Integer limit) {
    Long tenantId = tenantScope.requireTenantId();
    List<Long> projectIds = findVisibleProject(projectId, tenantId);
    if (projectIds.isEmpty()) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
    int safeLimit = limit == null
        ? DEFAULT_HISTORY_LIMIT
        : Math.max(1, Math.min(limit, MAX_HISTORY_LIMIT));
    List<ProjectRiskScoreService.HistoryRow> rows = jdbcTemplate.query(
        HISTORY_SQL,
        (rs, rowNum) -> historyRow(rs),
        projectId,
        tenantId,
        safeLimit);
    List<ProjectRiskScoreHistoryDto.Item> items = rows.stream()
        .map(row -> new ProjectRiskScoreHistoryDto.Item(
            row.score(), row.level(), row.basis(),
            row.technicalScore(), row.managementScore(), row.computedAt()))
        .toList();
    return new ProjectRiskScoreHistoryDto(projectId, items);
  }

  /**
   * 构造 detail_json 的完整响应载荷（技术计数 + 管理信息 + 权重）。
   *
   * <p>为什么手工展开成 Map 而不是直接序列化 {@link ProjectRiskScoreDto}：DTO 含
   * {@code Instant} 字段，序列化依赖调用方注入的 ObjectMapper 是否注册了 JavaTimeModule——
   * 把「能不能落快照」绑在装配细节上太脆（单测里 plain ObjectMapper 就会炸）。这里只用
   * JSON 安全类型（数字/字符串/嵌套 Map），时间统一转 ISO-8601 字符串，任何 ObjectMapper 都能写。
   */
  private static Map<String, Object> detailPayload(ProjectRiskScoreDto dto) {
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("projectId", dto.projectId());
    detail.put("score", dto.score());
    detail.put("level", dto.level());
    detail.put("basis", dto.basis());
    detail.put("weights", Map.of(
        "technical", TECHNICAL_WEIGHT,
        "management", MANAGEMENT_WEIGHT));
    Technical technical = dto.technical();
    if (technical != null) {
      detail.put("technical", Map.of(
          "score", technical.score(),
          "counts", Map.of(
              "critical", technical.counts().critical(),
              "high", technical.counts().high(),
              "medium", technical.counts().medium(),
              "low", technical.counts().low()),
          "resolved", technical.resolved(),
          "total", technical.total()));
    }
    Management management = dto.management();
    if (management != null) {
      detail.put("management", Map.of(
          "score", String.valueOf(management.score()),
          "scoreRate", String.valueOf(management.scoreRate()),
          "assessmentId", management.assessmentId(),
          "conclusion", management.conclusion() == null ? "" : management.conclusion(),
          // Instant → ISO-8601 字符串（JSON 安全）；null/缺失留空串
          "computedAt", management.computedAt() == null ? "" : management.computedAt().toString()));
    }
    detail.put("generatedAt", dto.generatedAt() == null ? "" : dto.generatedAt().toString());
    return detail;
  }

  private HistoryRow historyRow(ResultSet rs) throws SQLException {
    Timestamp computedAt = rs.getTimestamp("computed_at");
    return new HistoryRow(
        rs.getBigDecimal("score"),
        rs.getString("level"),
        rs.getString("basis"),
        rs.getBigDecimal("technical_score"),
        rs.getBigDecimal("management_score"),
        computedAt == null ? null : computedAt.toInstant());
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

  /** 历史快照查询行（包内可见，便于纯 JUnit 测试构造）。 */
  record HistoryRow(
      BigDecimal score, String level, String basis,
      BigDecimal technicalScore, BigDecimal managementScore, Instant computedAt) {}
}
