package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.audit.AuditService.PageResult;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.finding.FindingService;
import com.opensca.api.report.ReportService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.SystemSettingsService;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * P3 finding / report / audit_log 查询租户谓词切换到落库 tenant_id = ?（2026-12-19）。
 *
 * <p>NULL fail-closed：tenant_id 为 NULL 的历史行（V41 推不出租户）对租户查询不可见。
 * audit 的 system 事件（无登录态）tenant_id 为 NULL，租户视图同样不可见。
 */
class StageP3TenantSwitchTest {

  private static final long TENANT_ID = 7L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  // ── finding ─────────────────────────────────────────────

  private FindingService findingService() {
    return new FindingService(jdbcTemplate, mock(JsonSupport.class), mock(AuditService.class),
        tenantScope, new CustomerScope(jdbcTemplate, tenantScope));
  }

  @Test
  void finding列表_租户谓词切到f_tenant_id() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService().listFindings(null, null, null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .contains("f.tenant_id = ?")
        .doesNotContain("IN (SELECT id FROM project");
    assertThat(args.getValue()).contains(TENANT_ID);
  }

  @Test
  void finding详情_租户谓词切到f_tenant_id() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> findingService().getFinding(5L))
        .isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .contains("f.id = ? AND f.tenant_id = ?")
        .doesNotContain("IN (SELECT id FROM project");
    assertThat(args.getValue()).containsExactly(5L, TENANT_ID);
  }

  @Test
  void finding统计_租户谓词切到f_tenant_id() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService().findingSummary(null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .contains("f.tenant_id = ?")
        .doesNotContain("IN (SELECT id FROM project");
    assertThat(args.getValue()).contains(TENANT_ID);
  }

  // ── report ──────────────────────────────────────────────

  private ReportService reportService() {
    TenantContext.set(new AuthService.SessionUser(1L, "tester", "Tester", "ADMIN", 0L, TENANT_ID));
    return new ReportService(jdbcTemplate, null, new AppProperties(), new TenantScope());
  }

  @Test
  void report列表_租户谓词切到r_tenant_id() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    reportService().listReports(null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue())
        .contains("WHERE r.tenant_id = ?")
        .doesNotContain("IN (SELECT id FROM project")
        .doesNotContain("r.assessment_id IN")
        .doesNotContain("r.customer_id IN");
    assertThat(args.getValue()).containsExactly(TENANT_ID);
  }

  @Test
  void report详情_租户谓词切到r_tenant_id() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> reportService().getReport(42L))
        .isInstanceOf(NotFoundException.class);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue()).contains("WHERE r.tenant_id = ?").contains("AND r.id = ?");
    assertThat(args.getValue()).containsExactly(TENANT_ID, 42L);
  }

  // ── audit ───────────────────────────────────────────────

  private AuditService auditService() {
    return new AuditService(jdbcTemplate, new JsonSupport(new ObjectMapper()),
        mock(SystemSettingsService.class), tenantScope);
  }

  @Test
  void audit列表_追加tenant_id过滤() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    auditService().listAudits(null, null, 50);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), args.capture());
    assertThat(sql.getValue()).contains("WHERE tenant_id = ?");
    assertThat(args.getValue()[0]).isEqualTo(TENANT_ID);
  }

  @Test
  void audit分页搜索_计数与明细都带tenant_id且参数前置() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(0L);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    PageResult result = auditService().searchAudits("SCAN_CREATED", null, null, 0, 20);

    ArgumentCaptor<String> countSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> countArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(countSql.capture(), eq(Long.class), countArgs.capture());
    assertThat(countSql.getValue()).contains("tenant_id = ?").contains("action = ?");
    assertThat(countArgs.getValue()[0]).isEqualTo(TENANT_ID);
    assertThat(countArgs.getValue()[1]).isEqualTo("SCAN_CREATED");

    ArgumentCaptor<String> listSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> listArgs = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(listSql.capture(), any(RowMapper.class), listArgs.capture());
    assertThat(listSql.getValue()).contains("tenant_id = ?");
    assertThat(listArgs.getValue()[0]).isEqualTo(TENANT_ID);
    assertThat(result.total()).isZero();
  }
}
