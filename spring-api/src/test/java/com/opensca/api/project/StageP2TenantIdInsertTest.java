package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.report.ReportGenerationService;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * P2-c（V41）：finding / report / audit_log 三处新写入补 tenant_id 的行为断言。
 *
 * <p>mock JdbcTemplate 捕获 INSERT SQL 与绑定参数（仓库既定口径，无 Spring 上下文）。
 * 锁定：① finding 入库 INSERT 带 tenant_id 列 + scan_task 链取值（失败留 NULL 不阻断）；
 * ② 标准报告登记 INSERT 带 tenant_id 列 + 入口租户优先；③ audit_log INSERT 带 tenant_id
 * 列 + 操作人链取值（system 留 NULL）。三处都不改任何查询（P2-c 刻意边界，由
 * {@link StageP2MigrationTest} 锁迁移文本）。
 */
class StageP2TenantIdInsertTest {

  private JdbcTemplate jdbcTemplate;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
  }

  /** query(sql, RowMapper, varargs) 分派：tenant 链点查返回给定值。 */
  private void stubTenantLookup(Object tenantId) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(tenantId == null ? List.of() : List.of(tenantId));
  }

  /** KeyHolder 装配路径的 INSERT 桩：应答写入自增键（ScanServiceArtifactHashTest 同款）。 */
  private void stubKeyHolderInserts(long id) {
    when(jdbcTemplate.update(
        any(org.springframework.jdbc.core.PreparedStatementCreator.class),
        any(org.springframework.jdbc.support.KeyHolder.class)))
        .thenAnswer(invocation -> {
          org.springframework.jdbc.support.KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", id));
          return 1;
        });
  }

  private String capturedVarargsSql() {
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    return sqlCaptor.getValue();
  }

  private Object[] capturedVarargsArgs() {
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    return argsCaptor.getValue();
  }

  // ── finding 入库 ─────────────────────────────────────────

  @Test
  void finding入库_INSERT带tenant_id列_经scan_task链取值() {
    stubTenantLookup(1L);
    FindingService findingService = new FindingService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), mock(AuditService.class),
        mock(TenantScope.class), new CustomerScope(jdbcTemplate, mock(TenantScope.class)));
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any(), any()))
        .thenReturn(List.of());

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(Map.of(
        "description", "lodash 原型污染", "severity", "high",
        "component_name", "lodash", "component_version", "4.17.20",
        "rule_id", "CVE-2021-44228"))));

    String sql = capturedVarargsSql();
    Object[] args = capturedVarargsArgs();
    assertThat(sql)
        .contains("INSERT INTO finding")
        .contains("tenant_id");
    // 新列追加在末尾：最后一参 = scan_task 链取到的租户 ID
    assertThat(args[args.length - 1]).isEqualTo(1L);
  }

  @Test
  void finding入库_scan_task租户读取失败_tenant_id留NULL且发现照常入库() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new RuntimeException("db glitch"));
    FindingService findingService = new FindingService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), mock(AuditService.class),
        mock(TenantScope.class), new CustomerScope(jdbcTemplate, mock(TenantScope.class)));
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any(), any()))
        .thenReturn(List.of());

    int affected = findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(Map.of(
        "description", "t", "severity", "high",
        "component_name", "lodash", "component_version", "1.0.0"))));

    assertThat(affected).as("tenant_id 是附加标识，读取失败不能吞掉风险入库").isEqualTo(1);
    Object[] args = capturedVarargsArgs();
    assertThat(args[args.length - 1]).isNull();
  }

  // ── report 登记 ──────────────────────────────────────────

  @Test
  void report登记_INSERT带tenant_id列_入口租户优先() throws Exception {
    stubTenantLookup(1L);
    stubKeyHolderInserts(11L);
    ReportGenerationService service = new ReportGenerationService(
        jdbcTemplate, mock(TenantScope.class), mock(AuditService.class),
        mock(com.opensca.api.checklist.ChecklistEngineClient.class),
        new JsonSupport(new ObjectMapper()), mock(io.minio.MinioClient.class),
        new com.opensca.api.config.AppProperties());

    var method = ReportGenerationService.class.getDeclaredMethod("insertReport",
        Long.class, long.class, String.class, String.class, String.class, String.class);
    method.setAccessible(true);
    method.invoke(service, 9L, 5L, "scan-1", "report.html", "html", "reports/standard/9/42/1.html");

    String sql = capturedKeyHolderSql();
    assertThat(sql)
        .contains("INSERT INTO report")
        .contains("tenant_id");
    // 入口租户（已验过项目归属）优先于 scan_task 链兜底：兜底点查一次都没有发生
    verify(jdbcTemplate, org.mockito.Mockito.times(0))
        .query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  void report登记_入口租户缺失_经scan_task链兜底() throws Exception {
    stubTenantLookup(1L);
    stubKeyHolderInserts(11L);
    ReportGenerationService service = new ReportGenerationService(
        jdbcTemplate, mock(TenantScope.class), mock(AuditService.class),
        mock(com.opensca.api.checklist.ChecklistEngineClient.class),
        new JsonSupport(new ObjectMapper()), mock(io.minio.MinioClient.class),
        new com.opensca.api.config.AppProperties());

    var method = ReportGenerationService.class.getDeclaredMethod("insertReport",
        Long.class, long.class, String.class, String.class, String.class, String.class);
    method.setAccessible(true);
    method.invoke(service, null, 5L, "scan-1", "report.html", "html", "reports/standard/1/42/1.html");

    assertThat(capturedKeyHolderSql()).contains("tenant_id");
    // 兜底链被点查了一次
    verify(jdbcTemplate).query(eq("SELECT tenant_id FROM scan_task WHERE id = ?"),
        any(RowMapper.class), eq(5L));
  }

  // ── audit_log ────────────────────────────────────────────

  @Test
  void auditLog_INSERT带tenant_id列_按操作人sys_user链取值() {
    stubTenantLookup(1L);
    com.opensca.api.system.SystemSettingsService settings =
        mock(com.opensca.api.system.SystemSettingsService.class);
    when(settings.auditLogEnabled()).thenReturn(true);
    AuditService auditService = new AuditService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), settings);

    auditService.record("alice", "CREATE_PROJECT", "project", "9", Map.of("name", "demo"));

    String sql = capturedVarargsSql();
    Object[] args = capturedVarargsArgs();
    assertThat(sql)
        .contains("INSERT INTO audit_log")
        .contains("tenant_id");
    assertThat(args[args.length - 1]).isEqualTo(1L);
    verify(jdbcTemplate).query(eq("SELECT tenant_id FROM sys_user WHERE username = ?"),
        any(RowMapper.class), eq("alice"));
  }

  @Test
  void auditLog_system操作人_tenant_id留NULL且不查库() {
    com.opensca.api.system.SystemSettingsService settings =
        mock(com.opensca.api.system.SystemSettingsService.class);
    when(settings.auditLogEnabled()).thenReturn(true);
    AuditService auditService = new AuditService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), settings);

    auditService.record("system", "SCAN_CREATED", "scan_task", "7", Map.of());

    Object[] args = capturedVarargsArgs();
    assertThat(args[args.length - 1]).isNull();
    verify(jdbcTemplate, org.mockito.Mockito.times(0)).query(
        anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  void auditLog_操作人租户读取失败_tenant_id留NULL且审计照常落库() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenThrow(new RuntimeException("db glitch"));
    com.opensca.api.system.SystemSettingsService settings =
        mock(com.opensca.api.system.SystemSettingsService.class);
    when(settings.auditLogEnabled()).thenReturn(true);
    AuditService auditService = new AuditService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), settings);

    auditService.record("bob", "CREATE_PROJECT", "project", "9", Map.of());

    Object[] args = capturedVarargsArgs();
    // 行已落库（审计未丢），但 tenant_id 如实留 NULL
    assertThat(args[args.length - 1]).as("tenant_id 是附加标识：取数失败如实 NULL").isNull();
    assertThat(String.valueOf(args[1])).isEqualTo("CREATE_PROJECT");
  }

  // ── helpers ──────────────────────────────────────────────

  /** KeyHolder 装配路径的 INSERT SQL 文本（mock Connection 捕获，ScanServiceArtifactHashTest 同款）。 */
  private String capturedKeyHolderSql() {
    java.util.List<String> sqls = new java.util.ArrayList<>();
    try {
      verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
          .update(org.mockito.ArgumentMatchers.argThat(
              (org.springframework.jdbc.core.PreparedStatementCreator c) -> {
                try {
                  java.sql.Connection con = mock(java.sql.Connection.class);
                  org.mockito.Mockito.when(con.prepareStatement(anyString(), any(String[].class)))
                      .thenAnswer(inv -> {
                        sqls.add(inv.getArgument(0));
                        return mock(java.sql.PreparedStatement.class);
                      });
                  c.createPreparedStatement(con);
                } catch (Exception tolerated) {
                  // mock 环境可能提前抛错；已捕获的 SQL 仍有效
                }
                return true;
              }), any(org.springframework.jdbc.support.KeyHolder.class));
    } catch (org.mockito.exceptions.verification.WantedButNotInvoked neverCalled) {
      // 没走到 KeyHolder 插入：SQL 断言自然失败
    }
    return String.join("\n", sqls);
  }
}
