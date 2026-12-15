package com.opensca.api.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.report.ReportDto;
import com.opensca.api.report.ReportService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 客户门户服务的安全边界与汇总口径测试（纯 Mockito，不启动 Spring）。
 *
 * <p>锁三件事：① 绑定客户只来自会话用户，缺失/客户不属于租户一律 403；
 * ② 跨客户的项目/报告 id 返回 404；③ 报告下载按绑定客户做归属校验后再委托 ReportService。
 */
class PortalServiceTest {

  private static final long USER_ID = 11L;
  private static final long TENANT_ID = 7L;
  private static final long CUSTOMER_ID = 5L;

  private JdbcTemplate jdbcTemplate;
  private ReportService reportService;
  private PortalService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    reportService = mock(ReportService.class);
    service = new PortalService(jdbcTemplate, new TenantScope(), reportService);
    TenantContext.set(new AuthService.SessionUser(
        USER_ID, "cust", "客户员工", Set.of("CUSTOMER"), 0L, TENANT_ID));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void stubBinding(String customerName) {
    when(jdbcTemplate.queryForObject(
        contains("SELECT customer_id FROM sys_user"), eq(Long.class), eq(USER_ID), eq(TENANT_ID)))
        .thenReturn(CUSTOMER_ID);
    when(jdbcTemplate.queryForObject(
        contains("SELECT name FROM customer"), eq(String.class), eq(CUSTOMER_ID), eq(TENANT_ID)))
        .thenReturn(customerName);
  }

  @Test
  void overview_返回客户名与项目风险报告汇总() {
    stubBinding("甲方科技有限公司");
    when(jdbcTemplate.queryForObject(
        contains("SELECT COUNT(*) FROM project WHERE tenant_id = ? AND customer_id = ?"),
        eq(Long.class), eq(TENANT_ID), eq(CUSTOMER_ID))).thenReturn(2L);
    when(jdbcTemplate.queryForMap(contains("FROM finding f"), eq(TENANT_ID), eq(CUSTOMER_ID)))
        .thenReturn(Map.of("total", 7L, "critical", 1L, "high", 2L, "medium", 3L, "low", 1L));
    when(reportService.listReports(null, CUSTOMER_ID, null))
        .thenReturn(List.of(new ReportDto(
            21L, null, "cust:5", "报告", "html", "k", Instant.now(), CUSTOMER_ID, "甲方科技有限公司")));

    PortalService.PortalOverview overview = service.overview();

    assertThat(overview.customerId()).isEqualTo(CUSTOMER_ID);
    assertThat(overview.customerName()).isEqualTo("甲方科技有限公司");
    assertThat(overview.projectCount()).isEqualTo(2L);
    assertThat(overview.reportCount()).isEqualTo(1L);
    assertThat(overview.openFindings())
        .isEqualTo(new PortalService.OpenFindingSummary(7L, 1L, 2L, 3L, 1L));
  }

  @Test
  void 未绑定客户_返回403可读消息且不查询报告() {
    when(jdbcTemplate.queryForObject(
        contains("SELECT customer_id FROM sys_user"), eq(Long.class), eq(USER_ID), eq(TENANT_ID)))
        .thenReturn(null);

    assertThatThrownBy(() -> service.overview())
        .isInstanceOf(ForbiddenException.class)
        .hasMessage("当前账号未绑定客户，请联系管理员");
    verify(reportService, never()).listReports(any(), any(), any());
  }

  @Test
  void 无用户行或客户已不属于租户_按未绑定处理403() {
    when(jdbcTemplate.queryForObject(
        contains("SELECT customer_id FROM sys_user"), eq(Long.class), eq(USER_ID), eq(TENANT_ID)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.projects())
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("未绑定客户");

    when(jdbcTemplate.queryForObject(
        contains("SELECT customer_id FROM sys_user"), eq(Long.class), eq(USER_ID), eq(TENANT_ID)))
        .thenReturn(CUSTOMER_ID);
    when(jdbcTemplate.queryForObject(
        contains("SELECT name FROM customer"), eq(String.class), eq(CUSTOMER_ID), eq(TENANT_ID)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.reports())
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("未绑定客户");
  }

  @Test
  void 跨客户项目_返回404而不是403或空列表() {
    stubBinding("甲方科技有限公司");
    when(jdbcTemplate.queryForObject(
        contains("SELECT COUNT(*) FROM project WHERE id = ?"), eq(Integer.class),
        eq(99L), eq(TENANT_ID), eq(CUSTOMER_ID))).thenReturn(0);

    assertThatThrownBy(() -> service.projectFindings(99L, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("项目不存在");
  }

  @Test
  @SuppressWarnings("unchecked")
  void 项目风险_返回只读字段并支持严重度过滤() {
    stubBinding("甲方科技有限公司");
    when(jdbcTemplate.queryForObject(
        contains("SELECT COUNT(*) FROM project WHERE id = ?"), eq(Integer.class),
        eq(11L), eq(TENANT_ID), eq(CUSTOMER_ID))).thenReturn(1);
    when(jdbcTemplate.query(contains("FROM finding f"), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of(new PortalService.PortalFinding(
            101L, "Log4j RCE", "high", "OPEN", "log4j-core", "2.14.1")));

    List<PortalService.PortalFinding> findings = service.projectFindings(11L, " high ");

    assertThat(findings).hasSize(1);
    assertThat(findings.get(0).title()).isEqualTo("Log4j RCE");
    assertThat(findings.get(0).componentName()).isEqualTo("log4j-core");

    org.mockito.ArgumentCaptor<String> sql = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue())
        .contains("LOWER(f.severity) = LOWER(?)")
        .contains("SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?");
  }

  @Test
  void 报告列表只暴露只读字段并带客户过滤() {
    stubBinding("甲方科技有限公司");
    Instant createdAt = Instant.parse("2026-12-01T00:00:00Z");
    when(reportService.listReports(null, CUSTOMER_ID, null))
        .thenReturn(List.of(new ReportDto(
            21L, null, "cust:5", "标准报告", "html", "secret/object/key", createdAt,
            CUSTOMER_ID, "甲方科技有限公司")));

    List<PortalService.PortalReport> reports = service.reports();

    assertThat(reports).containsExactly(
        new PortalService.PortalReport(21L, "标准报告", "html", createdAt));
    verify(reportService).listReports(null, CUSTOMER_ID, null);
  }

  @Test
  void 报告下载_按绑定客户校验后委托ReportService() {
    stubBinding("甲方科技有限公司");
    ReportDto report = new ReportDto(
        21L, null, "cust:5", "标准报告", "html", "k", Instant.now(), CUSTOMER_ID, "甲方科技有限公司");
    ReportService.ReportDownload expected =
        new ReportService.ReportDownload(report, null, 123L, org.springframework.http.MediaType.TEXT_HTML);
    when(reportService.openDownloadForCustomer(21L, CUSTOMER_ID)).thenReturn(expected);

    ReportService.ReportDownload actual = service.reportDownload(21L);

    assertThat(actual).isSameAs(expected);
    verify(reportService).openDownloadForCustomer(21L, CUSTOMER_ID);
  }

  @Test
  void 跨客户报告下载_委托层抛404() {
    stubBinding("甲方科技有限公司");
    when(reportService.openDownloadForCustomer(99L, CUSTOMER_ID))
        .thenThrow(new NotFoundException("报告不存在: 99"));

    assertThatThrownBy(() -> service.reportDownload(99L))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("报告不存在");
  }

  @Test
  @SuppressWarnings("unchecked")
  void 项目列表_返回未关闭风险数与最近扫描时间() {
    stubBinding("甲方科技有限公司");
    PortalService.PortalProject project = new PortalService.PortalProject(
        11L, "核心业务系统", "P-1", "ACTIVE", 3L, Instant.parse("2026-12-01T08:00:00Z"));
    when(jdbcTemplate.query(contains("FROM project p"), any(RowMapper.class),
        eq(TENANT_ID), eq(CUSTOMER_ID))).thenReturn(List.of(project));

    List<PortalService.PortalProject> projects = service.projects();

    assertThat(projects).containsExactly(project);
  }
}
