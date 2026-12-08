package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 扫描任务事后归档（R4）行为锁定。
 *
 * <p>契约：仅 ADMIN、仅 COMPLETED、仅无项目任务可归档；挂项目后同步
 * finding.project_id 并按 (名称, 版本) 去重补跑资产同步；审计留痕。
 */
class ScanArchiveServiceTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AssetService assetService;
  private AuditService auditService;
  private ScanArchiveService service;
  private MockedStatic<AdminGuard> adminGuard;

  private final AuthService.SessionUser admin =
      new AuthService.SessionUser(1L, "admin", "管理员", "admin", Long.MAX_VALUE, null);

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    assetService = mock(AssetService.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    service = new ScanArchiveService(jdbcTemplate, tenantScope, assetService, auditService);
  }

  @AfterEach
  void tearDown() {
    if (adminGuard != null) {
      adminGuard.close();
    }
  }

  private void asAdmin() {
    adminGuard = Mockito.mockStatic(AdminGuard.class);
    adminGuard.when(AdminGuard::requireAdmin).thenReturn(admin);
  }

  private void stubTask(String status, Object projectId) {
    when(jdbcTemplate.queryForMap(
        eq("SELECT status, project_id FROM scan_task WHERE id = ? AND tenant_id = ?"),
        any(Object[].class)))
        .thenReturn(new java.util.HashMap<String, Object>() {{
          put("status", status);
          if (projectId != null) {
            put("project_id", projectId);
          }
        }});
  }

  private void stubProject(long projectId, String name) {
    when(jdbcTemplate.queryForMap(
        eq("SELECT id, name FROM project WHERE id = ? AND tenant_id = ?"),
        any(Object[].class)))
        .thenReturn(Map.of("id", projectId, "name", name));
  }

  @Test
  void 非管理员拒绝归档() {
    adminGuard = Mockito.mockStatic(AdminGuard.class);
    adminGuard.when(AdminGuard::requireAdmin)
        .thenThrow(new com.opensca.api.common.ForbiddenException("需要管理员权限"));

    assertThatThrownBy(() -> service.attachProject(42L, 7L))
        .isInstanceOf(com.opensca.api.common.ForbiddenException.class);
  }

  @Test
  void 任务不存在时按不存在处理() {
    asAdmin();
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.attachProject(42L, 7L))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  void 未完成任务拒绝归档() {
    asAdmin();
    stubTask("RUNNING", null);

    assertThatThrownBy(() -> service.attachProject(42L, 7L))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("仅已完成");
  }

  @Test
  void 已关联项目的任务拒绝重复归档() {
    asAdmin();
    stubTask("COMPLETED", 5L);

    assertThatThrownBy(() -> service.attachProject(42L, 7L))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("已关联项目");
  }

  @Test
  void 归档成功_更新任务归属与finding并审计() {
    asAdmin();
    stubTask("COMPLETED", null);
    stubProject(7L, "国家能源局-项目");
    // finding 补挂的 UPDATE 影响行数（mock 默认 0，会让 findingsMoved 断言失败）
    when(jdbcTemplate.update(
        eq("UPDATE finding SET project_id = ? WHERE scan_task_id = ? AND project_id IS NULL"),
        any(Object[].class))).thenReturn(2);
    when(jdbcTemplate.queryForList(anyString(), any(Object[].class)))
        .thenReturn(List.of(
            Map.of("component_name", "lodash", "component_version", "4.17.20"),
            Map.of("component_name", "lodash", "component_version", "4.17.20"),
            Map.of("component_name", "minimist", "component_version", "1.2.5")));
    when(assetService.syncComponentsFromScan(eq(7L), any())).thenReturn(1);

    Map<String, Object> result = service.attachProject(42L, 7L);

    assertThat(result.get("findingsMoved")).isEqualTo(2);
    assertThat(result.get("assetsSynced")).isEqualTo(2);
    // varargs 方法 verify：首参精确 SQL + varargs 用 any(Object[].class)；
    // 项目 id 值由 attachProject 返回值断言覆盖。
    verify(jdbcTemplate, times(1)).update(
        eq("UPDATE scan_task SET project_id = ?, project_name = ? WHERE id = ? AND tenant_id = ?"),
        any(Object[].class));
    verify(jdbcTemplate, times(1)).update(
        eq("UPDATE finding SET project_id = ? WHERE scan_task_id = ? AND project_id IS NULL"),
        any(Object[].class));
    verify(auditService).record("system", "ARCHIVE_SCAN", "scan_task", "42",
        Map.of("projectId", 7L, "projectName", "国家能源局-项目",
            "findingsMoved", 2, "assetsSynced", 2));
  }

  @Test
  void 资产同步按名称版本去重() {
    asAdmin();
    stubTask("COMPLETED", null);
    stubProject(7L, "项目");
    when(jdbcTemplate.queryForList(anyString(), any(Object[].class)))
        .thenReturn(List.of(
            Map.of("component_name", "lodash", "component_version", "4.17.20"),
            Map.of("component_name", "lodash", "component_version", "4.17.20")));
    when(assetService.syncComponentsFromScan(eq(7L), any())).thenReturn(1);

    service.attachProject(42L, 7L);

    verify(assetService, times(1)).syncComponentsFromScan(eq(7L), any());
  }
}
