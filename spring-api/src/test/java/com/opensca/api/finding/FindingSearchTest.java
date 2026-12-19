package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 风险中心服务端分页搜索（GET /api/findings/search）与统计（GET /api/findings/summary）。
 *
 * <p>纯 Mockito：查询按 SQL 分派返回，锁定「分页数学 / 关键词过滤 / 统计口径 / 租户范围」，
 * WHERE 构建与既有 listFindings 共用（列表契约不变，本测试只守新端点的行为）。
 */
class FindingSearchTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    findingService = new FindingService(
        jdbcTemplate, mock(JsonSupport.class), mock(AuditService.class), tenantScope,
        new CustomerScope(jdbcTemplate, tenantScope));
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private void stubPageQuery(List<FindingDto> rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM finding_review")) {
            return List.of();
          }
          if (sql.contains("FROM finding_retest")) {
            return List.of();
          }
          if (sql.contains("LIMIT")) {
            return rows;
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  private static FindingDto finding(long id, String title, String severity, String status) {
    return new FindingDto(id, null, 1L, null, title, severity, "comp", "1.0", status,
        null, null, null, null, null, null, List.of(), List.of(), null, null);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_默认第1页每页20条且按id倒序() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(57L);
    stubPageQuery(List.of(finding(57, "t", "high", "OPEN")));

    FindingSearchDto page = findingService.searchFindings(
        null, null, null, null, null, null, null, null, null);

    assertThat(page.page()).isEqualTo(1);
    assertThat(page.pageSize()).isEqualTo(20);
    assertThat(page.total()).isEqualTo(57L);
    assertThat(page.items()).hasSize(1);
    // 1 条命中会触发 review/retest 附带查询，取数 SQL 要从全部调用里挑出来
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, atLeastOnce()).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    String pageSql = sql.getAllValues().stream()
        .filter(s -> s.contains("LIMIT")).findFirst().orElseThrow();
    assertThat(pageSql).contains("ORDER BY f.id DESC").contains("LIMIT").contains("OFFSET");
    // P3：租户谓词切到落库列 f.tenant_id = ?（NULL fail-closed）
    assertThat(pageSql).contains("f.tenant_id = ?").doesNotContain("IN (SELECT id FROM project");
    // 默认列表口径：预览扫描的发现继续排除
    assertThat(pageSql).contains("JSON_EXTRACT").contains("$.preview");
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_pageSize超过200时夹取到200() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(5000L);
    stubPageQuery(List.of());

    FindingSearchDto page = findingService.searchFindings(
        null, null, null, null, null, null, null, 3, 500);

    assertThat(page.page()).isEqualTo(3);
    assertThat(page.pageSize()).isEqualTo(200);
    assertThat(page.total()).isEqualTo(5000L);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_页码超出总页数时返回空items但保留total() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(10L);
    stubPageQuery(List.of());

    FindingSearchDto page = findingService.searchFindings(
        null, null, null, null, null, null, null, 99, 20);

    assertThat(page.total()).isEqualTo(10L);
    assertThat(page.items()).isEmpty();
    // 超页直接短路，不再发取数查询（count 之外没有第二个 query）
    verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_关键词对标题与组件名大小写不敏感匹配() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(0L);
    stubPageQuery(List.of());

    findingService.searchFindings(null, null, null, null, null, null, "Log4J", null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(sql.capture(), eq(Long.class), args.capture());
    assertThat(sql.getValue()).contains("LOWER(f.title) LIKE ?").contains("LOWER(f.component_name) LIKE ?");
    assertThat(args.getValue()).anyMatch(v -> "%log4j%".equals(String.valueOf(v)));
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_按任务查询沿用任务鉴权不叠加项目过滤() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of(107L));
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(3L);
    stubPageQuery(List.of());

    findingService.searchFindings(null, null, null, 107L, null, null, null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).doesNotContain("IN (SELECT id FROM project");
    assertThat(sql.getValue()).contains("f.tenant_id = ?");
    assertThat(sql.getValue()).contains("f.scan_task_id = ?");
  }

  @Test
  void search_跨租户任务被拒绝() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of());

    assertThatThrownBy(() -> findingService.searchFindings(
        null, null, null, 999L, null, null, null, null, null))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void search_按客户过滤时叠加customer条件() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM customer")) {
            return 5L;
          }
          return 7L;
        });
    stubPageQuery(List.of());

    findingService.searchFindings(null, null, null, null, 5L, null, null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).contains("customer_id = ?");
  }

  // --- summary ---

  /** GROUP BY (severity, status) 的统计行（与 ProjectRiskScoreServiceTest 的行构造风格一致）。 */
  private static FindingService.SummaryRow row(String severity, String status, long count) {
    return new FindingService.SummaryRow(severity, status, count);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private void stubSummaryRows(List<FindingService.SummaryRow> rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("GROUP BY")) {
            return rows;
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  @Test
  void summary_已解决不计入严重度分桶_大小写不敏感_未知进unknown桶() {
    stubSummaryRows(List.of(
        row("critical", "OPEN", 2),
        row("HIGH", "fixed", 1),
        row("Medium", "False_Positive", 3),
        row("INFO", "OPEN", 1),
        row("weird", null, 5),
        row("low", "WONT_FIX", 1)));

    FindingSummaryDto dto = findingService.findingSummary(null, null);

    assertThat(dto.total()).isEqualTo(13);
    assertThat(dto.open()).isEqualTo(8);
    assertThat(dto.bySeverity().get("critical")).isEqualTo(2);
    assertThat(dto.bySeverity().get("high")).isZero();
    assertThat(dto.bySeverity().get("medium")).isZero();
    assertThat(dto.bySeverity().get("low")).isZero();
    assertThat(dto.bySeverity().get("info")).isEqualTo(1);
    // NULL 状态不在已解决集合内，fail-closed 计入未解决（与统一评分口径一致）
    assertThat(dto.bySeverity().get("unknown")).isEqualTo(5);
    assertThat(dto.byStatus().get("OPEN")).isEqualTo(3);
    assertThat(dto.byStatus().get("UNKNOWN")).isEqualTo(5);
    // 六个桶齐全，不静默丢桶
    assertThat(dto.bySeverity()).containsOnlyKeys("critical", "high", "medium", "low", "info", "unknown");
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void summary_沿用租户与预览过滤() {
    stubSummaryRows(List.of());

    findingService.findingSummary(null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).contains("f.tenant_id = ?");
    assertThat(sql.getValue()).doesNotContain("IN (SELECT id FROM project");
    assertThat(sql.getValue()).contains("preview");
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void summary_跨租户客户被拒绝() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of().isEmpty() ? null : null);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq(5L), eq(1L)))
        .thenThrow(new NotFoundException("客户不存在: 5"));

    assertThatThrownBy(() -> findingService.findingSummary(null, 5L))
        .isInstanceOf(NotFoundException.class);
    verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class), any(Object[].class));
  }
}
