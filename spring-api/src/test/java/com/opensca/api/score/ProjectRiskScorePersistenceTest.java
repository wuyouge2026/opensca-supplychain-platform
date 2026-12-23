package com.opensca.api.score;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.score.ProjectRiskScoreService.FindingRow;
import com.opensca.api.score.ProjectRiskScoreService.HistoryRow;
import com.opensca.api.score.ProjectRiskScoreService.ManagementRow;
import com.opensca.api.security.TenantScope;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 统一评分落库（V29 快照）+ 历史趋势（GET /api/projects/{projectId}/risk-score/history）。
 *
 * <p>锁定四件事：① BOTH/TECHNICAL_ONLY/MANAGEMENT_ONLY 落一行快照（NONE 不落，避免
 * 无数据快照污染趋势）；② 落库失败不影响评分请求（单次 try/catch，WARN 不重试）；
 * ③ 历史按 computed_at DESC, id DESC 排序、limit 夹取；④ 历史与评分同口径租户校验。
 */
class ProjectRiskScorePersistenceTest {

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
    service = new ProjectRiskScoreService(
        jdbcTemplate, tenantScope, new JsonSupport(new ObjectMapper()));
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
          if (sql.contains("FROM project_risk_score")) {
            return List.of();
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  private static FindingRow finding(String status, String severity, long count) {
    return new FindingRow(status, severity, count);
  }

  private static ManagementRow summary(String scoreRate) {
    return new ManagementRow(7L, new BigDecimal(scoreRate), "不达标", COMPUTED_AT);
  }

  // --- 落库 ---

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void both_评分后落一行快照_detail含完整响应() {
    stub(true,
        List.of(finding("OPEN", "critical", 1), finding("OPEN", "high", 1)),
        List.of(summary("50.00")));

    ProjectRiskScoreDto dto = service.recordProjectRiskScoreSnapshot(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("BOTH");
    ArgumentCaptor<String> detailJson = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(
        contains("INSERT INTO project_risk_score"),
        eq(1L), eq(42L),
        eq(dto.score()), eq(dto.level()), eq("BOTH"),
        eq(new BigDecimal("35.00")), eq(new BigDecimal("50.00")),
        detailJson.capture());
    // detail_json 是完整响应载荷：技术计数 + 管理信息 + 权重都能还原
    assertThat(detailJson.getValue()).contains("\"basis\":\"BOTH\"").contains("\"critical\":1");
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void technicalOnly_也落快照() {
    stub(true, List.of(finding("OPEN", "critical", 1)), List.of());

    ProjectRiskScoreDto dto = service.recordProjectRiskScoreSnapshot(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("TECHNICAL_ONLY");
    verify(jdbcTemplate).update(
        contains("INSERT INTO project_risk_score"),
        eq(1L), eq(42L),
        eq(dto.score()), eq(dto.level()), eq("TECHNICAL_ONLY"),
        eq(new BigDecimal("25.00")), eq((BigDecimal) null),
        any());
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void managementOnly_也落快照() {
    stub(true, List.of(), List.of(summary("85.00")));

    ProjectRiskScoreDto dto = service.recordProjectRiskScoreSnapshot(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("MANAGEMENT_ONLY");
    // 技术维度在 DTO 里恒为零值对象（不返回 null），落库按 0.00 记
    verify(jdbcTemplate).update(
        contains("INSERT INTO project_risk_score"),
        eq(1L), eq(42L),
        eq(dto.score()), eq(dto.level()), eq("MANAGEMENT_ONLY"),
        eq(new BigDecimal("0.00")), eq(new BigDecimal("15.00")),
        any());
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void none_不落快照_避免无数据快照污染趋势() {
    stub(true, List.of(), List.of());

    ProjectRiskScoreDto dto = service.recordProjectRiskScoreSnapshot(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("NONE");
    verify(jdbcTemplate, never()).update(contains("INSERT INTO project_risk_score"), any(Object[].class));
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void 落库失败_评分请求仍正常返回() {
    stub(true,
        List.of(finding("OPEN", "critical", 1)),
        List.of(summary("50.00")));
    when(jdbcTemplate.update(contains("INSERT INTO project_risk_score"), any(Object[].class)))
        .thenThrow(new DataAccessResourceFailureException("db down"));

    ProjectRiskScoreDto dto = service.recordProjectRiskScoreSnapshot(PROJECT_ID);

    assertThat(dto.basis()).isEqualTo("BOTH");
    // 技术分 25（1 critical），管理分 50（100-50），统一分 0.6*25 + 0.4*50 = 35.00
    assertThat(dto.score()).isEqualByComparingTo("35.00");
  }

  // --- 历史趋势 ---

  private static HistoryRow history(String score, String level, String basis) {
    return new HistoryRow(
        new BigDecimal(score), level, basis, new BigDecimal("35.00"), null, COMPUTED_AT);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private void stubHistory(List<HistoryRow> rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          // 先匹配更长的表名：FROM project_risk_score 也包含 FROM project 前缀
          if (sql.contains("FROM project_risk_score")) {
            return rows;
          }
          if (sql.contains("FROM project")) {
            return List.of(PROJECT_ID);
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void history_默认30条_按computedAt倒序_租户限定() {
    stubHistory(List.of(history("43.40", "中风险", "BOTH")));

    var result = service.getProjectRiskScoreHistory(PROJECT_ID, null);

    assertThat(result.projectId()).isEqualTo(PROJECT_ID);
    assertThat(result.items()).hasSize(1);
    assertThat(result.items().get(0).score()).isEqualByComparingTo("43.40");
    assertThat(result.items().get(0).level()).isEqualTo("中风险");
    assertThat(result.items().get(0).basis()).isEqualTo("BOTH");
    assertThat(result.items().get(0).technicalScore()).isEqualByComparingTo("35.00");
    assertThat(result.items().get(0).managementScore()).isNull();
    assertThat(result.items().get(0).computedAt()).isEqualTo(COMPUTED_AT);

    // 项目存在性检查 + 历史查询共两次 query；取数 SQL 是带 LIMIT 的三参数那次
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, atLeastOnce()).query(sql.capture(), any(RowMapper.class), args.capture());
    String historySql = sql.getAllValues().stream()
        .filter(s -> s.contains("FROM project_risk_score")).findFirst().orElseThrow();
    assertThat(historySql)
        .contains("FROM project_risk_score")
        .contains("tenant_id = ?")
        .contains("ORDER BY computed_at DESC, id DESC");
    Object[] historyArgs = args.getAllValues().stream()
        .filter(a -> a.length == 3).findFirst().orElseThrow();
    assertThat(historyArgs).containsExactly(42L, 1L, 30);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void history_limit超出200夹取到200() {
    stubHistory(List.of());

    service.getProjectRiskScoreHistory(PROJECT_ID, 500);

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, atLeastOnce()).query(anyString(), any(RowMapper.class), args.capture());
    Object[] historyArgs = args.getAllValues().stream()
        .filter(a -> a.length == 3).findFirst().orElseThrow();
    assertThat(historyArgs).containsExactly(42L, 1L, 200);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void history_无快照时返回空items不报错() {
    stubHistory(List.of());

    var result = service.getProjectRiskScoreHistory(PROJECT_ID, null);

    assertThat(result.items()).isEmpty();
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void history_项目跨租户时404不泄露存在性() {
    stub(false, List.of(), List.of());

    assertThatThrownBy(() -> service.getProjectRiskScoreHistory(PROJECT_ID, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining(String.valueOf(PROJECT_ID));
    verify(jdbcTemplate, never()).query(
        contains("FROM project_risk_score"), any(RowMapper.class), any(Object[].class));
  }
}
