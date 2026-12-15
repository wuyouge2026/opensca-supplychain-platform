package com.opensca.api.score;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.score.ProjectRiskScoreService.FindingRow;
import com.opensca.api.score.ProjectRiskScoreService.ManagementRow;
import com.opensca.api.security.TenantScope;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 统一项目风险评分（2026-12-15）。
 *
 * <p>不依赖 Spring 上下文：JdbcTemplate 与 TenantScope 均为 Mockito mock，查询结果通过
 * SQL 分派返回，锁定「维度存在性 / 权重 / 等级阈值 / 防御性归类」这些易回归的分支。
 */
class ProjectRiskScoreServiceTest {

  private static final long PROJECT_ID = 42L;
  private static final Instant COMPUTED_AT = Instant.parse("2026-12-01T10:00:00Z");

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private ProjectRiskScoreService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new ProjectRiskScoreService(jdbcTemplate, tenantScope);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private void stub(boolean projectExists, List<FindingRow> findings, List<ManagementRow> summaries) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project")) {
            return projectExists ? List.of(PROJECT_ID) : List.of();
          }
          if (sql.contains("FROM finding")) {
            return findings;
          }
          if (sql.contains("checklist_assessment_summary")) {
            return summaries;
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  private static FindingRow finding(String status, String severity, long count) {
    return new FindingRow(status, severity, count);
  }

  private static ManagementRow summary(BigDecimal scoreRate, String conclusion) {
    return new ManagementRow(7L, scoreRate, conclusion, COMPUTED_AT);
  }

  @Test
  void bothDimensions_combinesWithWeights() {
    stub(true,
        List.of(
            finding("OPEN", "critical", 1),
            finding("OPEN", "high", 1),
            finding("OPEN", "medium", 1),
            finding("OPEN", "low", 1)),
        List.of(summary(new BigDecimal("50.00"), "不达标")));

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.projectId()).isEqualTo(PROJECT_ID);
    assertThat(dto.basis()).isEqualTo("BOTH");
    // 技术分 = 25+10+3+1 = 39；管理分 = 100-50 = 50；统一分 = 0.6*39 + 0.4*50 = 43.4
    assertThat(dto.score()).isEqualByComparingTo("43.40");
    assertThat(dto.level()).isEqualTo("中风险");
    assertThat(dto.weights().technical()).isEqualByComparingTo("0.6");
    assertThat(dto.weights().management()).isEqualByComparingTo("0.4");
    assertThat(dto.technical().score()).isEqualTo(39);
    assertThat(dto.technical().counts().critical()).isEqualTo(1);
    assertThat(dto.technical().counts().high()).isEqualTo(1);
    assertThat(dto.technical().counts().medium()).isEqualTo(1);
    assertThat(dto.technical().counts().low()).isEqualTo(1);
    assertThat(dto.technical().resolved()).isZero();
    assertThat(dto.technical().total()).isEqualTo(4);
    assertThat(dto.management()).isNotNull();
    assertThat(dto.management().score()).isEqualByComparingTo("50.00");
    assertThat(dto.management().scoreRate()).isEqualByComparingTo("50.00");
    assertThat(dto.management().assessmentId()).isEqualTo(7L);
    assertThat(dto.management().conclusion()).isEqualTo("不达标");
    assertThat(dto.management().computedAt()).isEqualTo(COMPUTED_AT);
    assertThat(dto.generatedAt()).isNotNull();
  }

  @Test
  void technicalOnly_usesTechnicalScore() {
    stub(true,
        List.of(finding("OPEN", "critical", 1), finding("OPEN", "high", 1)),
        List.of());

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("TECHNICAL_ONLY");
    assertThat(dto.score()).isEqualByComparingTo("35.00");
    assertThat(dto.level()).isEqualTo("中低风险");
    assertThat(dto.technical().score()).isEqualTo(35);
    assertThat(dto.management()).isNull();
  }

  @Test
  void managementOnly_usesManagementScore() {
    stub(true, List.of(), List.of(summary(new BigDecimal("85.00"), "达标")));

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("MANAGEMENT_ONLY");
    // 管理分 = 100 - 85 = 15，统一分直接采用该维度
    assertThat(dto.score()).isEqualByComparingTo("15.00");
    assertThat(dto.level()).isEqualTo("低风险");
    assertThat(dto.technical().score()).isZero();
    assertThat(dto.technical().total()).isZero();
    assertThat(dto.management()).isNotNull();
    assertThat(dto.management().score()).isEqualByComparingTo("15.00");
  }

  @Test
  void noData_returnsNullScoreAndNoneBasis() {
    stub(true, List.of(), List.of());

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("NONE");
    assertThat(dto.score()).isNull();
    assertThat(dto.level()).isNull();
    assertThat(dto.technical().total()).isZero();
    assertThat(dto.technical().score()).isZero();
    assertThat(dto.management()).isNull();
  }

  @Test
  void technicalScore_cappedAt100() {
    // 5 * critical(25) = 125 → 封顶 100
    stub(true, List.of(finding("OPEN", "critical", 5)), List.of());

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("TECHNICAL_ONLY");
    assertThat(dto.technical().score()).isEqualTo(100);
    assertThat(dto.score()).isEqualByComparingTo("100.00");
    assertThat(dto.level()).isEqualTo("高风险");
  }

  @Test
  void resolvedFindings_excludedFromRiskButCountedInTotal() {
    stub(true,
        List.of(
            finding("FIXED", "critical", 1),
            finding("false_positive", "high", 1),
            finding("Wont_Fix", "medium", 1),
            finding("OPEN", "low", 1)),
        List.of());

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.technical().total()).isEqualTo(4);
    assertThat(dto.technical().resolved()).isEqualTo(3);
    assertThat(dto.technical().counts().critical()).isZero();
    assertThat(dto.technical().counts().high()).isZero();
    assertThat(dto.technical().counts().medium()).isZero();
    assertThat(dto.technical().counts().low()).isEqualTo(1);
    assertThat(dto.technical().score()).isEqualTo(1);
    assertThat(dto.score()).isEqualByComparingTo("1.00");
    assertThat(dto.level()).isEqualTo("低风险");
  }

  @Test
  void severityAndStatus_caseInsensitive_unknownSeverityMappedToLow() {
    stub(true,
        List.of(
            finding("open", "CRITICAL", 1),
            finding("CONFIRMED", "High", 1),
            finding("RETESTING", "MEDIUM", 1),
            finding("reopened", "low", 1),
            finding(null, "weird", 1),
            finding(null, null, 1)),
        List.of());

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    // 未知/空严重度按 low(1) 计，不静默忽略；未知/空状态不在已解决集合内，按未关闭处理
    assertThat(dto.technical().counts().critical()).isEqualTo(1);
    assertThat(dto.technical().counts().high()).isEqualTo(1);
    assertThat(dto.technical().counts().medium()).isEqualTo(1);
    assertThat(dto.technical().counts().low()).isEqualTo(3);
    assertThat(dto.technical().total()).isEqualTo(6);
    assertThat(dto.technical().resolved()).isZero();
    // 25 + 10 + 3 + 1 + 1 + 1 = 41
    assertThat(dto.technical().score()).isEqualTo(41);
    assertThat(dto.level()).isEqualTo("中风险");
  }

  @Test
  void summaryWithNullScoreRate_treatedAsNoManagementDimension() {
    stub(true,
        List.of(finding("OPEN", "high", 1)),
        List.of(summary(null, "NOT_RATED")));

    ProjectRiskScoreDto dto = service.getProjectRiskScore(PROJECT_ID);

    assertThat(dto.management()).isNull();
    assertThat(dto.basis()).isEqualTo("TECHNICAL_ONLY");
    assertThat(dto.score()).isEqualByComparingTo("10.00");
  }

  @Test
  void managementScore_clampedTo0And100() {
    stub(true, List.of(), List.of(summary(new BigDecimal("150.00"), "达标")));
    ProjectRiskScoreDto floor = service.getProjectRiskScore(PROJECT_ID);
    assertThat(floor.management().score()).isEqualByComparingTo("0.00");
    assertThat(floor.score()).isEqualByComparingTo("0.00");
    assertThat(floor.level()).isEqualTo("低风险");

    stub(true, List.of(), List.of(summary(new BigDecimal("0.00"), "不达标")));
    ProjectRiskScoreDto top = service.getProjectRiskScore(PROJECT_ID);
    assertThat(top.management().score()).isEqualByComparingTo("100.00");
    assertThat(top.score()).isEqualByComparingTo("100.00");
    assertThat(top.level()).isEqualTo("高风险");
  }

  @Test
  void projectNotInTenant_throwsNotFound() {
    stub(false, List.of(), List.of());

    assertThatThrownBy(() -> service.getProjectRiskScore(PROJECT_ID))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining(String.valueOf(PROJECT_ID));

    // 项目校验失败后不再查询风险或评估数据
    verify(jdbcTemplate, times(1)).query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void managementQuery_usesLatestSummaryWithinTenantAndProjectScope() {
    stub(true, List.of(), List.of(summary(new BigDecimal("50.00"), "不达标")));

    service.getProjectRiskScore(PROJECT_ID);

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(3)).query(sqlCaptor.capture(), any(RowMapper.class), any(Object[].class));
    String managementSql = sqlCaptor.getAllValues().stream()
        .filter(s -> s.contains("checklist_assessment_summary"))
        .findFirst()
        .orElseThrow();
    assertThat(managementSql)
        .contains("FROM checklist_assessment a")
        .contains("a.tenant_id = ?")
        .contains("a.project_id = ?")
        .contains("ORDER BY s.computed_at DESC")
        .contains("LIMIT 1")
        // 只纳入项目级评估（project 级）；客户级评估不混入项目得分
        .doesNotContain("customer_id");
    String findingSql = sqlCaptor.getAllValues().stream()
        .filter(s -> s.contains("FROM finding"))
        .findFirst()
        .orElseThrow();
    assertThat(findingSql).contains("WHERE project_id = ?").contains("GROUP BY");
  }

  @Test
  void levelThresholds_matchSpec() {
    assertThat(ProjectRiskScoreService.levelFor(null)).isNull();
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("0"))).isEqualTo("低风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("20"))).isEqualTo("低风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("20.01"))).isEqualTo("中低风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("40"))).isEqualTo("中低风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("40.01"))).isEqualTo("中风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("60"))).isEqualTo("中风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("60.01"))).isEqualTo("较高风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("80"))).isEqualTo("较高风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("80.01"))).isEqualTo("高风险");
    assertThat(ProjectRiskScoreService.levelFor(new BigDecimal("100"))).isEqualTo("高风险");
  }
}
