package com.opensca.api.report;

import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * 报告列表租户范围 / 客户维度过滤（R2）。
 *
 * <p>断言重点不是 SQL 文本本身，而是**绑定参数顺序与个数**：三类报告归属链
 * （report.customer_id / checklist_assessment / scan_task→project）都参与客户过滤，
 * 参数错位会直接导致跨客户串数据，因此逐项比对。
 *
 * <p>P3（2026-12-19）：租户过滤从三条归属链子查询切到落库列 {@code r.tenant_id = ?}
 * （NULL fail-closed），租户参数从 3 个变 1 个；SQL 文本与参数清单同步更新。
 */
class ReportServiceTest {
  private static final Long TENANT_ID = 7L;
  private static final Long CUSTOMER_ID = 5L;
  private static final Long SCAN_TASK_ID = 9L;

  private JdbcTemplate jdbcTemplate;
  private ReportService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    AppProperties properties = new AppProperties();
    TenantScope tenantScope = new TenantScope();
    // 资源查询按租户过滤（fail-closed）：测试必须显式提供已绑定租户的登录用户
    TenantContext.set(new AuthService.SessionUser(1L, "tester", "Tester", "ADMIN", 0L, TENANT_ID));
    service = new ReportService(jdbcTemplate, null, properties, tenantScope);
    doReturn(java.util.List.of())
        .when(jdbcTemplate).query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /** 捕获 query(sql, rowMapper, args...) 的 SQL 与绑定参数。 */
  private QueryCall captureListQuery() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    return new QueryCall(normalize(sql.getValue()), args.getValue());
  }

  /** 折叠空白，避免断言被文本块缩进/换行干扰。 */
  private static String normalize(String sql) {
    return sql.replaceAll("\\s+", " ").trim();
  }

  @Test
  void listReports_noFilters_keepsTenantScopeOnly() {
    assertThat(service.listReports(null, null)).isEmpty();

    QueryCall call = captureListQuery();
    // 客户归属列必须出现在 SELECT 中，前端"客户"列才有数据
    assertThat(call.sql()).contains("customer_id").contains("customer_name");
    assertThat(call.sql()).doesNotContain("r.scan_task_id = ?");
    // P3：租户过滤切到 r.tenant_id = ?（原三条归属链 OR 子查询退场）
    assertThat(call.sql()).contains("WHERE r.tenant_id = ?");
    assertThat(call.sql()).doesNotContain("r.scan_task_id IN (");
    assertThat(call.args()).containsExactly(TENANT_ID);
  }

  @Test
  void listReports_customerFilter_bindsAllThreeOwnershipChains() {
    assertThat(service.listReports(null, CUSTOMER_ID)).isEmpty();

    QueryCall call = captureListQuery();
    assertThat(call.sql())
        .contains("WHERE r.tenant_id = ? AND (r.customer_id = ? OR ca.customer_id = ? OR ap.customer_id = ? OR p.customer_id = ?)")
        .contains("ORDER BY r.id DESC");
    // 1 个租户参数 + 4 个客户参数（三条归属链）
    assertThat(call.args())
        .containsExactly(TENANT_ID,
            CUSTOMER_ID, CUSTOMER_ID, CUSTOMER_ID, CUSTOMER_ID);
  }

  @Test
  void listReports_scanTaskFilter_bindsScanTaskLast() {
    assertThat(service.listReports(SCAN_TASK_ID, null)).isEmpty();

    QueryCall call = captureListQuery();
    assertThat(call.sql()).contains("AND r.scan_task_id = ?");
    assertThat(call.args()).containsExactly(TENANT_ID, SCAN_TASK_ID);
  }

  @Test
  void listReports_scanTaskAndCustomerFilter_bindsScanTaskLast() {
    assertThat(service.listReports(SCAN_TASK_ID, CUSTOMER_ID)).isEmpty();

    QueryCall call = captureListQuery();
    assertThat(call.args()).containsExactly(
        TENANT_ID,
        CUSTOMER_ID, CUSTOMER_ID, CUSTOMER_ID, CUSTOMER_ID,
        SCAN_TASK_ID);
  }

  @Test
  void getReport_usesSameSelectWithCustomerColumns() {
    doReturn(null).when(jdbcTemplate).queryForObject(anyString(), any(RowMapper.class), any(Object[].class));

    service.getReport(42L);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(sql.capture(), any(RowMapper.class), args.capture());
    // getReport 复用列表 SELECT：mapper 读取 customer_id/customer_name，缺列会抛 SQLException
    assertThat(normalize(sql.getValue()))
        .contains("customer_id").contains("customer_name").contains("AND r.id = ?")
        .contains("WHERE r.tenant_id = ?");
    assertThat(args.getValue()).containsExactly(TENANT_ID, 42L);
  }

  /** 一次查询的 SQL 文本与绑定参数。 */
  private record QueryCall(String sql, Object[] args) {}
}
