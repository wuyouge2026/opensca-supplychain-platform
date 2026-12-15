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
import com.opensca.api.security.TenantContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 用户管理 · 客户门户绑定测试（纯 Mockito）。
 *
 * <p>锁三件事：① 可创建 CUSTOMER 角色 + customerId 的账号并落库 customer_id；
 * ② 客户必须属于管理员所在租户，跨租户绑定在写库前被 400 拒绝；
 * ③ 更新 customerId 写入 sys_user.customer_id，且管理员不能改自己的客户绑定。
 */
class UserAdminCustomerBindingTest {

  private JdbcTemplate jdbcTemplate;
  private PasswordEncoder passwordEncoder;
  private UserAdminService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    passwordEncoder = mock(PasswordEncoder.class);
    when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hashed");
    service = new UserAdminService(jdbcTemplate, passwordEncoder);
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "Administrator", Set.of("ADMIN"), 0L, 7L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @SuppressWarnings("unchecked")
  private void stubUserList(Map<String, Object> user) {
    // list() 传 1 个参数（tenantId），getById() 传 2 个（id + tenantId）
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any())).thenReturn(List.of(user));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(), any())).thenReturn(List.of(user));
  }

  private Map<String, Object> userRow(long id, String role, List<String> roles, Long customerId) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", id);
    user.put("username", "cust1");
    user.put("displayName", "客户员工");
    user.put("role", role);
    user.put("enabled", true);
    user.put("tenantId", 7L);
    user.put("customerId", customerId);
    user.put("createdAt", "2026-01-01T00:00:00Z");
    user.put("updatedAt", "2026-01-01T00:00:00Z");
    List<Map<String, Object>> roleRows = new ArrayList<>();
    for (String code : roles) {
      roleRows.add(Map.of("user_id", id, "code", code));
    }
    when(jdbcTemplate.queryForList(anyString())).thenReturn(roleRows);
    return user;
  }

  @Test
  void create_可创建CUSTOMER角色并持久化customerId() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("cust1"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(5L), eq(7L))).thenReturn(1);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("cust1"))).thenReturn(9L);
    Map<String, Object> row = userRow(9L, "CUSTOMER", List.of("CUSTOMER"), 5L);
    stubUserList(row);

    Map<String, Object> created = service.create(
        "cust1", "password123", "客户员工", null, List.of("CUSTOMER"), 5L, true);

    verify(jdbcTemplate).update(
        contains("INSERT INTO sys_user"),
        eq("cust1"),
        eq("$2a$10$hashed"),
        eq("客户员工"),
        eq("CUSTOMER"),
        eq(true),
        eq(7L),
        eq(5L));
    verify(jdbcTemplate).update(
        contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("CUSTOMER"));
    assertThat(created.get("customerId")).isEqualTo(5L);
    assertThat((List<String>) created.get("roles")).containsExactly("CUSTOMER");
  }

  @Test
  void create_跨租户客户被拒绝且不创建用户() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("cust1"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(99L), eq(7L))).thenReturn(0);

    assertThatThrownBy(() -> service.create(
        "cust1", "password123", "客户员工", null, List.of("CUSTOMER"), 99L, true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("客户不存在或不属于当前租户");

    verify(jdbcTemplate, never()).update(
        contains("INSERT INTO sys_user"),
        any(), any(), any(), any(), any(), any(), any());
  }

  @Test
  void update_可更新客户绑定() {
    Map<String, Object> row = userRow(2L, "CUSTOMER", List.of("CUSTOMER"), 5L);
    stubUserList(row);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(6L), eq(7L))).thenReturn(1);

    service.update(2L, null, null, null, 6L, null, null);

    verify(jdbcTemplate).update(
        contains("UPDATE sys_user SET customer_id = ?"), eq(6L), eq(2L), eq(7L));
    // 未传角色时不动角色关联表
    verify(jdbcTemplate, never()).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
  }

  @Test
  void update_不能修改自己的客户绑定() {
    Map<String, Object> row = userRow(1L, "ADMIN", List.of("ADMIN"), null);
    stubUserList(row);

    assertThatThrownBy(() -> service.update(1L, null, null, null, 5L, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能修改自己");

    verify(jdbcTemplate, never()).update(
        contains("UPDATE sys_user SET"), any(Object[].class));
  }

  @Test
  void create_允许同时挂CUSTOMER与业务角色并校验客户() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("cust1"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(5L), eq(7L))).thenReturn(1);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("cust1"))).thenReturn(9L);
    Map<String, Object> row = userRow(9L, "CUSTOMER", List.of("CUSTOMER", "USER"), 5L);
    stubUserList(row);

    service.create("cust1", "password123", "客户员工", null,
        List.of("CUSTOMER", "USER"), 5L, true);

    verify(jdbcTemplate).update(
        contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("CUSTOMER"));
    verify(jdbcTemplate).update(
        contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("USER"));
  }
}
