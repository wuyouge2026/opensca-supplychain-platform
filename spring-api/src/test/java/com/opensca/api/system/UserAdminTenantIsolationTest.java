package com.opensca.api.system;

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

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 用户管理 · 租户边界测试。
 *
 * <p>管理面必须和业务面一样带租户维度：列表只当前租户、按 id 的操作前先做租户归属校验
 * （跨租户 id 与不存在统一 404）、角色替换同样先校验归属。
 */
class UserAdminTenantIsolationTest {

  private static final long TENANT = 7L;
  private static final long FOREIGN_TENANT = 8L;

  private JdbcTemplate jdbcTemplate;
  private PasswordEncoder passwordEncoder;
  private UserAdminService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    passwordEncoder = mock(PasswordEncoder.class);
    when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hashed");
    when(jdbcTemplate.queryForList(anyString())).thenReturn(List.of());
    service = new UserAdminService(jdbcTemplate, passwordEncoder);
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "Administrator", Set.of("ADMIN"), 0L, TENANT));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private Map<String, Object> userRow(long id, long tenantId, String role, boolean enabled) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", id);
    user.put("username", "user" + id);
    user.put("displayName", "用户" + id);
    user.put("role", role);
    user.put("enabled", enabled);
    user.put("tenantId", tenantId);
    user.put("customerId", null);
    user.put("createdAt", "2026-01-01T00:00:00Z");
    user.put("updatedAt", "2026-01-01T00:00:00Z");
    return user;
  }

  /** 旧的无租户谓词查询形状：返回所有租户的行；用于证明当前实现确实会把别的租户带出来。 */
  @SuppressWarnings("unchecked")
  private void stubTenantlessUserQuery(Map<String, Object>... rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class))).thenReturn(List.of(rows));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any())).thenReturn(List.of(rows));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(), any())).thenReturn(List.of(rows));
  }

  @Test
  void list_只返回当前租户用户() {
    Map<String, Object> own = userRow(2L, TENANT, "USER", true);
    Map<String, Object> foreign = userRow(3L, FOREIGN_TENANT, "ADMIN", true);
    // 不带租户谓词的查询会同时返回两个租户（当前缺陷）；带 tenant_id = 7 的查询只返回自己的
    stubTenantlessUserQuery(own, foreign);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), eq(TENANT)))
        .thenReturn(List.of(own));

    List<Map<String, Object>> users = service.list();

    assertThat(users).extracting(user -> user.get("id")).containsExactly(2L);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), eq(TENANT));
    assertThat(sql.getValue()).containsIgnoringCase("WHERE tenant_id = ?");
  }

  @Test
  void list_管理员未绑定租户_拒绝且不查询() {
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "Administrator", Set.of("ADMIN"), 0L, null));

    assertThatThrownBy(() -> service.list())
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("未绑定租户");
    verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class));
    verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class), any());
  }

  /** 模拟带 tenant_id 谓词的按 id 查询：该 id 属于别的租户时查不到任何行。 */
  @SuppressWarnings("unchecked")
  private void stubForeignUser(long id) {
    stubTenantlessUserQuery(userRow(id, FOREIGN_TENANT, "USER", true));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), eq(id), eq(TENANT)))
        .thenReturn(List.of());
  }

  @Test
  @SuppressWarnings("unchecked")
  void update_跨租户重置口令_按不存在处理且不写库() {
    stubForeignUser(99L);

    assertThatThrownBy(() -> service.update(99L, null, null, null, "newpassword123"))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("用户不存在");

    verify(passwordEncoder, never()).encode(anyString());
    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void update_跨租户停用用户_按不存在处理且不写库() {
    stubForeignUser(99L);

    assertThatThrownBy(() -> service.update(99L, null, null, false, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("用户不存在");

    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void update_跨租户分配角色_按不存在处理且不改角色关联() {
    stubForeignUser(99L);

    assertThatThrownBy(() -> service.update(99L, null, null, List.of("ADMIN"), null, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("用户不存在");

    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
    verify(jdbcTemplate, never()).update(contains("DELETE FROM sys_user_role"), any(Object[].class));
    verify(jdbcTemplate, never()).update(contains("INSERT IGNORE INTO sys_user_role"), any(), any());
  }

  @Test
  void saveRoles_跨租户用户_按不存在处理且不改角色关联() {
    stubForeignUser(99L);

    assertThatThrownBy(() -> service.saveRoles(99L, Set.of("ADMIN")))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("用户不存在");

    verify(jdbcTemplate, never()).update(contains("DELETE FROM sys_user_role"), any(Object[].class));
    verify(jdbcTemplate, never()).update(contains("INSERT IGNORE INTO sys_user_role"), any(), any());
  }

  @Test
  void update_跨租户客户绑定被拒绝且不写库() {
    Map<String, Object> own = userRow(2L, TENANT, "CUSTOMER", true);
    stubTenantlessUserQuery(own);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(99L), eq(TENANT))).thenReturn(0);

    assertThatThrownBy(() -> service.update(2L, null, null, null, 99L, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("客户不存在或不属于当前租户");

    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void create_租户取自会话而不是请求() {
    long otherTenant = 42L;
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "Administrator", Set.of("ADMIN"), 0L, otherTenant));
    Map<String, Object> created = userRow(9L, otherTenant, "USER", true);
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubTenantlessUserQuery(created);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), eq(9L), eq(otherTenant)))
        .thenReturn(List.of(created));

    service.create("newuser", "password123", "新用户", "USER", true);

    verify(jdbcTemplate).update(
        contains("INSERT INTO sys_user"),
        eq("newuser"),
        eq("$2a$10$hashed"),
        eq("新用户"),
        eq("USER"),
        eq(true),
        eq(otherTenant));
  }

  @Test
  @SuppressWarnings("unchecked")
  void update_最后一个启用管理员按当前租户统计() {
    Map<String, Object> admin = userRow(2L, TENANT, "ADMIN", true);
    stubTenantlessUserQuery(admin);
    // 当前租户下除目标外没有启用的管理员
    when(jdbcTemplate.query(contains("FOR UPDATE"), any(RowMapper.class), eq(TENANT)))
        .thenReturn(new ArrayList<>());

    assertThatThrownBy(() -> service.update(2L, null, null, List.of("USER"), null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), eq(TENANT));
    assertThat(sql.getValue())
        .as("最后一个管理员的口径必须限定在当前租户内，否则别的租户有管理员会把自己租户锁死")
        .containsIgnoringCase("u.tenant_id = ?");
  }
}
