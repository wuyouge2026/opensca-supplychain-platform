package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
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
 * 用户-客户绑定 · 显式解绑（clearCustomer）。
 *
 * <p>背景：更新接口里 {@code customerId: null} 语义是「不修改绑定」，因此此前没有任何
 * 通过接口解绑的途径。新增 {@code clearCustomer=true} 表示把 {@code sys_user.customer_id}
 * 置 NULL。锁三件事：① 解绑真的写 NULL；② clearCustomer 与 customerId 同时给是可读的 400
 * （两个参数不能打架）；③ 对未绑定用户解绑是幂等成功。
 */
class UserAdminCustomerUnbindTest {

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

  private Map<String, Object> userRow(long id, Long customerId) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", id);
    user.put("username", "cust1");
    user.put("displayName", "客户员工");
    user.put("role", "CUSTOMER");
    user.put("enabled", true);
    user.put("tenantId", 7L);
    user.put("customerId", customerId);
    user.put("createdAt", "2026-01-01T00:00:00Z");
    user.put("updatedAt", "2026-01-01T00:00:00Z");
    List<Map<String, Object>> roleRows = new ArrayList<>();
    roleRows.add(Map.of("user_id", id, "code", "CUSTOMER"));
    when(jdbcTemplate.queryForList(anyString())).thenReturn(roleRows);
    return user;
  }

  @Test
  void update_clearCustomer_把客户绑定清成NULL() {
    stubUserList(userRow(2L, 5L));

    Map<String, Object> updated = service.update(2L, null, null, null, null, true, null, null);

    verify(jdbcTemplate).update(contains("UPDATE sys_user SET customer_id = NULL"), eq(2L), eq(7L));
    assertThat(updated.get("customerId")).isEqualTo(5L); // 读取走同一个 stub 行，此处只看 SQL 生效
    // 未传角色时不动角色关联表
    verify(jdbcTemplate, never()).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
  }

  @Test
  void update_clearCustomer与customerId同时设置时400拒绝() {
    stubUserList(userRow(2L, 5L));
    when(jdbcTemplate.queryForObject(
        contains("FROM customer"), eq(Integer.class), eq(6L), eq(7L))).thenReturn(1);

    assertThatThrownBy(() -> service.update(2L, null, null, null, 6L, true, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("clearCustomer")
        .hasMessageContaining("customerId");

    // 两个参数打架时一个字段都不写
    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
  }

  @Test
  void update_clearCustomer_对未绑定用户幂等成功() {
    stubUserList(userRow(2L, null));

    assertThatCode(() -> service.update(2L, null, null, null, null, true, null, null))
        .doesNotThrowAnyException();

    verify(jdbcTemplate).update(contains("UPDATE sys_user SET customer_id = NULL"), eq(2L), eq(7L));
  }

  @Test
  void update_clearCustomer_不能解绑自己的客户绑定() {
    stubUserList(userRow(1L, 5L));

    assertThatThrownBy(() -> service.update(1L, null, null, null, null, true, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能修改自己");

    verify(jdbcTemplate, never()).update(contains("UPDATE sys_user SET"), any(Object[].class));
  }
}
