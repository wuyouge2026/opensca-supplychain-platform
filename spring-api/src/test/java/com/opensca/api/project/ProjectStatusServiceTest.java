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
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.project.ProjectController.ProjectStatusChangeRequest;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 项目状态六态流转（2026-12-18 P1）。
 *
 * <p>锁定：① 六态常量与流转矩阵（DRAFT→ACTIVE；ACTIVE⇄PENDING_FIX；
 * ACTIVE→PENDING_VERIFY→CLOSED_LOOP；CLOSED_LOOP→ARCHIVED→ACTIVE；PENDING_FIX→
 * PENDING_VERIFY），非法跃迁 409 且文案列出允许目标；② 非法状态名 400；③ 跨租户/不存在
 * 404；④ 每次合法推进写 UPDATE + 审计 PROJECT_STATUS_CHANGED（from/to/reason）；
 * ⑤ 新项目 status='DRAFT'（存量行不动）；⑥ DRAFT 只能去 ACTIVE。
 */
class ProjectStatusServiceTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    service = new ProjectService(jdbcTemplate, auditService, tenantScope,
        mock(com.opensca.api.customer.CustomerScope.class), null);
  }

  private void stubCurrentStatus(String status) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project")) {
            return List.of(status);
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  @Test
  void 流转_DRAFT到ACTIVE_合法() {
    stubCurrentStatus("DRAFT");

    Map<String, Object> result = service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("ACTIVE", null));

    assertThat(result).containsEntry("to", "ACTIVE").containsEntry("from", "DRAFT");
    verify(jdbcTemplate).update(contains("UPDATE project SET status = ?"),
        eq("ACTIVE"), eq(PROJECT_ID), eq(TENANT_ID));
  }

  @Test
  void 流转_ACTIVE到PENDING_FIX_合法并写审计() {
    stubCurrentStatus("ACTIVE");

    Map<String, Object> result = service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PENDING_FIX", "发现高危未处置"));

    assertThat(result).containsEntry("to", "PENDING_FIX").containsEntry("from", "ACTIVE");
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), eq("PENDING_FIX"),
        eq(PROJECT_ID), eq(TENANT_ID));
    assertThat(sqlCaptor.getValue()).contains("UPDATE project SET status");
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detailCaptor = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("tester"), eq("PROJECT_STATUS_CHANGED"),
        eq("project"), eq(String.valueOf(PROJECT_ID)), detailCaptor.capture());
    assertThat(detailCaptor.getValue())
        .containsEntry("from", "ACTIVE")
        .containsEntry("to", "PENDING_FIX")
        .containsEntry("reason", "发现高危未处置");
  }

  @Test
  void 流转_ACTIVE到PENDING_VERIFY_合法() {
    stubCurrentStatus("ACTIVE");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PENDING_VERIFY", null)))
        .containsEntry("to", "PENDING_VERIFY");
  }

  @Test
  void 流转_PENDING_FIX到ACTIVE_整改打回合法() {
    stubCurrentStatus("PENDING_FIX");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("ACTIVE", "整改完成回到进行中")))
        .containsEntry("to", "ACTIVE");
  }

  @Test
  void 流转_PENDING_FIX到PENDING_VERIFY_整改后待验证合法() {
    stubCurrentStatus("PENDING_FIX");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PENDING_VERIFY", "整改完成")))
        .containsEntry("to", "PENDING_VERIFY");
  }

  @Test
  void 流转_PENDING_VERIFY到CLOSED_LOOP_合法() {
    stubCurrentStatus("PENDING_VERIFY");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("CLOSED_LOOP", "验证通过")))
        .containsEntry("to", "CLOSED_LOOP");
  }

  @Test
  void 流转_CLOSED_LOOP到ARCHIVED_合法() {
    stubCurrentStatus("CLOSED_LOOP");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("ARCHIVED", null)))
        .containsEntry("to", "ARCHIVED");
  }

  @Test
  void 流转_ARCHIVED到ACTIVE_归档恢复合法() {
    stubCurrentStatus("ARCHIVED");

    assertThat(service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("ACTIVE", "重新立项")))
        .containsEntry("to", "ACTIVE");
  }

  @Test
  void 流转_ACTIVE到CLOSED_LOOP_非法409且列出允许目标() {
    stubCurrentStatus("ACTIVE");

    assertThatThrownBy(() -> service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("CLOSED_LOOP", null)))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("PENDING_FIX")
        .hasMessageContaining("PENDING_VERIFY")
        .hasMessageContaining("CLOSED_LOOP");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 流转_DRAFT到PENDING_FIX_非法409() {
    stubCurrentStatus("DRAFT");

    assertThatThrownBy(() -> service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PENDING_FIX", null)))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("ACTIVE");
  }

  @Test
  void 流转_CLOSED_LOOP到PENDING_FIX_非法409() {
    stubCurrentStatus("CLOSED_LOOP");

    assertThatThrownBy(() -> service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PENDING_FIX", null)))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("ARCHIVED");
  }

  @Test
  void 流转_非法状态名400() {
    assertThatThrownBy(() -> service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("PAUSED", null)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("PAUSED");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 流转_项目不存在或跨租户404() {
    when(jdbcTemplate.query(anyString(), any(org.springframework.jdbc.core.RowMapper.class),
        any(Object[].class)))
        .thenAnswer(inv -> List.of());

    assertThatThrownBy(() -> service.changeProjectStatus(PROJECT_ID,
        new ProjectStatusChangeRequest("ACTIVE", null)))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  void 流转_空reason归一为空串() {
    stubCurrentStatus("ARCHIVED");

    service.changeProjectStatus(PROJECT_ID, new ProjectStatusChangeRequest("ACTIVE", "  "));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detailCaptor = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("tester"), eq("PROJECT_STATUS_CHANGED"),
        eq("project"), eq(String.valueOf(PROJECT_ID)), detailCaptor.capture());
    assertThat(detailCaptor.getValue()).containsEntry("reason", "");
  }

  @Test
  void 新项目_状态默认DRAFT() {
    when(jdbcTemplate.update(any(org.springframework.jdbc.core.PreparedStatementCreator.class),
        any(org.springframework.jdbc.support.KeyHolder.class))).thenAnswer(inv -> {
          org.springframework.jdbc.support.KeyHolder holder = inv.getArgument(1);
          holder.getKeyList().add(Map.of("id", PROJECT_ID));
          return 1;
        });
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of(11L));
    when(jdbcTemplate.queryForObject(contains("FROM project"), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ProjectDto(PROJECT_ID, "新项目", "new-p", "", "", "DRAFT", "",
            null, null, null, null));

    ProjectDto created = service.createProject(new ProjectController.CreateProjectRequest(
        "新项目", null, null, null, null, null));

    ArgumentCaptor<org.springframework.jdbc.core.PreparedStatementCreator> creator =
        ArgumentCaptor.forClass(org.springframework.jdbc.core.PreparedStatementCreator.class);
    verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
        .update(creator.capture(), any(org.springframework.jdbc.support.KeyHolder.class));
    // project INSERT 的 SQL 必须带 DRAFT 状态（workspace INSERT 不带）；
    // mock PreparedStatement.toString() 不含 SQL，改从 Connection.prepareStatement 捕获
    java.util.List<String> sqls = new java.util.ArrayList<>();
    for (var c : creator.getAllValues()) {
      try {
        java.sql.Connection con = mock(java.sql.Connection.class);
        org.mockito.Mockito.when(con.prepareStatement(anyString(), any(String[].class)))
            .thenAnswer(inv -> {
              sqls.add(inv.getArgument(0));
              return mock(java.sql.PreparedStatement.class);
            });
        c.createPreparedStatement(con);
      } catch (Exception tolerated) {
        // 捕获失败不影响其它 SQL
      }
    }
    assertThat(String.join("\n", sqls))
        .as("project INSERT 写 status='DRAFT'")
        .contains("'DRAFT'");
    assertThat(created.status()).isEqualTo("DRAFT");
  }
}
