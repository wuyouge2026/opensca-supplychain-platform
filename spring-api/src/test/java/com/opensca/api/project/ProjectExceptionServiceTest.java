package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantScope;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 例外审批实体（2026-12-19 P2-b，V40）。
 *
 * <p>锁定：① 创建仅限 ADMIN（AdminGuard，非 ADMIN 403 且不触达数据层）；② 列表租户隔离
 * （跨租户 404）+ 惰性到期（valid_until &lt; today 的 ACTIVE 写回 EXPIRED + 审计
 * EXCEPTION_EXPIRED）；③ 撤销仅限 ADMIN（REVOKED 终态，重复撤销 409）；
 * ④ 审计 EXCEPTION_CREATED / EXCEPTION_REVOKED。
 */
class ProjectExceptionServiceTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectExceptionService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    service = new ProjectExceptionService(jdbcTemplate, tenantScope, auditService);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("admin");
  }

  @AfterEach
  void tearDown() {
    // AdminGuard 读 ThreadLocal；用例显式 set，这里统一清理防串号
    com.opensca.api.security.TenantContext.clear();
  }

  private void loginAsAdmin() {
    com.opensca.api.security.TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, TENANT_ID));
  }

  private void loginAsUser() {
    com.opensca.api.security.TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
        9L, "user1", "业务用户", "USER", Long.MAX_VALUE, TENANT_ID));
  }

  private static ProjectExceptionService.ExceptionRow exceptionRow(
      long id, String status, LocalDate validUntil) {
    return new ProjectExceptionService.ExceptionRow(id, PROJECT_ID, 7L, "high",
        "历史遗留组件无法升级", "部署在隔离网段", "王总", validUntil, status,
        "admin", java.time.Instant.parse("2026-12-19T00:00:00Z"),
        java.time.Instant.parse("2026-12-19T00:00:00Z"));
  }

  /** 列表 SQL 分派：project 查询 → 租户校验；exception 查询 → 行；lazy 查询 → 待过期行。 */
  private void stubListSql(List<ProjectExceptionService.ExceptionRow> rows,
      List<ProjectExceptionService.ExceptionRow> expired) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_exception_approval")) {
            return rows;
          }
          if (sql.contains("FROM project")) {
            return List.of("演示项目");
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
    if (expired != null) {
      when(jdbcTemplate.query(contains("valid_until < ?"), any(RowMapper.class),
          any(), any(), any())).thenReturn(expired);
    }
  }

  private void stubKeyHolderInserts(long id) {
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(java.util.Map.of("id", id));
          return 1;
        });
  }

  // ── 创建（ADMIN 专属） ────────────────────────────────────

  @Test
  void 创建_非ADMIN_403且不触达数据层() {
    loginAsUser();
    stubListSql(List.of(), List.of());

    assertThatThrownBy(() -> service.create(PROJECT_ID, new ProjectExceptionService.CreateRequest(
        7L, "high", "历史遗留组件无法升级", "部署在隔离网段", "王总", LocalDate.now().plusDays(30))))
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("管理员");

    // 关键：拒绝发生在取数之前，不能"先查出来再判断"
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 创建_ADMIN放行_写库与审计() {
    loginAsAdmin();
    stubListSql(List.of(), List.of());
    stubKeyHolderInserts(5L);
    when(jdbcTemplate.query(contains("FROM finding"), any(RowMapper.class), any(), any()))
        .thenReturn(List.of(7L));

    ProjectExceptionService.CreateRequest request = new ProjectExceptionService.CreateRequest(
        7L, "HIGH", "历史遗留组件无法升级", "部署在隔离网段", "王总", LocalDate.now().plusDays(30));
    var created = service.create(PROJECT_ID, request);

    assertThat(created.get("id")).isEqualTo(5L);
    assertThat(created.get("status")).isEqualTo("ACTIVE");
    // risk_level 服务层归一小写（返回元数据 = 归一后落库值）
    assertThat(created.get("riskLevel")).isEqualTo("high");
    // INSERT 走 KeyHolder 装配路径（PSC + KeyHolder），桩应答已证明走到了写库
    verify(jdbcTemplate).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verify(auditService).record(eq("admin"),
        eq(ProjectExceptionService.ACTION_EXCEPTION_CREATED),
        eq("project_exception_approval"), eq("5"), any());
  }

  @Test
  void 创建_非法风险等级_400() {
    loginAsAdmin();
    stubListSql(List.of(), List.of());

    assertThatThrownBy(() -> service.create(PROJECT_ID, new ProjectExceptionService.CreateRequest(
        null, "super", "r", "c", "王总", LocalDate.now().plusDays(30))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("风险等级");
  }

  @Test
  void 创建_有效期在过去_400() {
    loginAsAdmin();
    stubListSql(List.of(), List.of());

    assertThatThrownBy(() -> service.create(PROJECT_ID, new ProjectExceptionService.CreateRequest(
        null, "high", "r", "c", "王总", LocalDate.now().minusDays(1))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("有效期");
  }

  @Test
  void 创建_关联发现不属于该项目_404() {
    loginAsAdmin();
    when(jdbcTemplate.query(contains("FROM finding"), any(RowMapper.class), any(), any()))
        .thenReturn(List.of());

    assertThatThrownBy(() -> service.create(PROJECT_ID, new ProjectExceptionService.CreateRequest(
        999L, "high", "r", "c", "王总", LocalDate.now().plusDays(30))))
        .isInstanceOf(NotFoundException.class);
  }

  // ── 列表与惰性到期 ────────────────────────────────────────

  @Test
  void 列表_租户隔离_跨租户项目404() throws Exception {
    loginAsAdmin();
    when(jdbcTemplate.query(contains("FROM project"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.list(PROJECT_ID))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  void 列表_到期惰性写回EXPIRED_带审计() throws Exception {
    loginAsAdmin();
    stubListSql(List.of(), List.of());
    // lazyExpire 的待过期查询（valid_until < ?）命中一行 ACTIVE；写回 UPDATE 返回 1；
    // 列表查询再读时该行已是 EXPIRED（读路径即复核口径）
    when(jdbcTemplate.query(contains("valid_until < ?"), any(RowMapper.class),
        any(), any(), any())).thenReturn(List.of(exceptionRow(12L, "ACTIVE",
            LocalDate.now().minusDays(1))));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_exception_approval")) {
            return List.of(
                exceptionRow(11L, "ACTIVE", LocalDate.now().plusDays(10)),
                exceptionRow(12L, "EXPIRED", LocalDate.now().minusDays(1)));
          }
          if (sql.contains("FROM project")) {
            return List.of("演示项目");
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });

    var result = service.list(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<java.util.Map<String, Object>> items =
        (List<java.util.Map<String, Object>>) result.get("items");
    // 写回后的行以 EXPIRED 状态呈现（读路径即复核口径）
    assertThat(items).extracting(i -> i.get("status")).containsExactlyInAnyOrder("ACTIVE", "EXPIRED");
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue())
        .contains("UPDATE project_exception_approval")
        .contains("EXPIRED")
        .contains("valid_until < ?");
    verify(auditService).record(eq("admin"),
        eq(ProjectExceptionService.ACTION_EXCEPTION_EXPIRED),
        eq("project_exception_approval"), eq("12"), any());
  }

  @Test
  void 列表_无到期行_不写回不审计() throws Exception {
    loginAsAdmin();
    stubListSql(
        List.of(exceptionRow(11L, "ACTIVE", LocalDate.now().plusDays(10))),
        List.of());

    service.list(PROJECT_ID);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 列表_已REVOKED的行到期限不重复过期() throws Exception {
    loginAsAdmin();
    // REVOKED 不在惰性到期查询里（WHERE status='ACTIVE'）——这里只给 ACTIVE 行
    stubListSql(
        List.of(exceptionRow(13L, "REVOKED", LocalDate.now().minusDays(5))),
        List.of());

    service.list(PROJECT_ID);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  // ── 撤销（ADMIN 专属） ────────────────────────────────────

  @Test
  void 撤销_非ADMIN_403且不触达数据层() {
    loginAsUser();
    stubListSql(List.of(), List.of());

    assertThatThrownBy(() -> service.revoke(PROJECT_ID, 11L))
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("管理员");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 撤销_ADMIN写回REVOKED_审计留痕() throws Exception {
    loginAsAdmin();
    stubListSql(List.of(), List.of());
    when(jdbcTemplate.query(contains("FROM project_exception_approval"), any(RowMapper.class),
        any(), any(), any())).thenReturn(List.of(exceptionRow(11L, "ACTIVE",
            LocalDate.now().plusDays(10))));
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    var result = service.revoke(PROJECT_ID, 11L);

    assertThat(result.get("status")).isEqualTo("REVOKED");
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue())
        .contains("UPDATE project_exception_approval")
        .contains("REVOKED");
    verify(auditService).record(eq("admin"),
        eq(ProjectExceptionService.ACTION_EXCEPTION_REVOKED),
        eq("project_exception_approval"), eq("11"), any());
  }

  @Test
  void 撤销_已撤销的行_409不重复撤销() throws Exception {
    loginAsAdmin();
    stubListSql(List.of(), List.of());
    when(jdbcTemplate.query(contains("FROM project_exception_approval"), any(RowMapper.class),
        any(), any(), any())).thenReturn(List.of(exceptionRow(11L, "REVOKED",
            LocalDate.now().plusDays(10))));

    assertThatThrownBy(() -> service.revoke(PROJECT_ID, 11L))
        .isInstanceOf(com.opensca.api.common.StateConflictException.class);
  }

  @Test
  void 撤销_证据不存在或跨租户_404() throws Exception {
    loginAsAdmin();
    stubListSql(List.of(), List.of());
    when(jdbcTemplate.query(contains("FROM project_exception_approval"), any(RowMapper.class),
        any(), any(), any())).thenReturn(List.of());

    assertThatThrownBy(() -> service.revoke(PROJECT_ID, 11L))
        .isInstanceOf(NotFoundException.class);
  }
}
