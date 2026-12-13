package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 用户管理的安全边界测试。
 *
 * <p>锁两类危险操作：把自己降权/停用、把最后一个启用管理员干掉——前者会让人丢掉权限，
 * 后者会让整个系统再也进不去管理面。另外确认口令落库前一律哈希。
 */
class UserAdminServiceTest {

  private JdbcTemplate jdbcTemplate;
  private PasswordEncoder passwordEncoder;
  private UserAdminService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    passwordEncoder = mock(PasswordEncoder.class);
    when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hashed");
    service = new UserAdminService(jdbcTemplate, passwordEncoder);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 7L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @SuppressWarnings("unchecked")
  private void stubUserRow(long id, String role, boolean enabled) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class))).thenReturn(java.util.List.of(Map.of(
        "id", id,
        "username", "admin",
        "displayName", "Administrator",
        "role", role,
        "enabled", enabled,
        "tenantId", 7L,
        "createdAt", "2026-01-01T00:00:00Z",
        "updatedAt", "2026-01-01T00:00:00Z")));
  }

  @Test
  void create_用户名非法_拒绝() {
    assertThatThrownBy(() -> service.create("a b", "password123", "名字", "USER", true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("用户名");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void create_口令过短_拒绝() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);

    assertThatThrownBy(() -> service.create("newuser", "short", "名字", "USER", true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("口令至少");
  }

  @Test
  void create_口令一律哈希后再落库() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubUserRow(9L, "USER", true);

    service.create("newuser", "password123", "新用户", "USER", true);

    // 落库的第二个参数必须是哈希值，而不是明文
    verify(jdbcTemplate).update(anyString(), eq("newuser"), eq("$2a$10$hashed"), eq("新用户"), eq("USER"), eq(true), eq(7L));
  }

  @Test
  void update_不能修改自己的角色或启用状态() {
    stubUserRow(1L, "ADMIN", true);

    assertThatThrownBy(() -> service.update(1L, null, "USER", null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能修改自己");

    assertThatThrownBy(() -> service.update(1L, null, null, false, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能修改自己");
  }

  @Test
  void update_不能让最后一个启用管理员停用或降权() {
    stubUserRow(2L, "ADMIN", true);
    // 除该用户外没有其他启用管理员
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(2L))).thenReturn(0);

    assertThatThrownBy(() -> service.update(2L, null, null, false, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员");

    assertThatThrownBy(() -> service.update(2L, null, "USER", null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员");
  }

  @Test
  void update_改角色同步写关联表() {
    // 身份源已迁到 sys_user_role（V25 起）：只写 sys_user.role 的话，降权/提权都只是改了展示字段，
    // 权限判定仍按旧关联走——"撤销管理员"会静默失效。这里锁住关联表的写入。
    stubUserRow(2L, "USER", true);

    service.update(2L, null, "ADMIN", null, null);

    verify(jdbcTemplate).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
    verify(jdbcTemplate)
        .update(
            org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"),
            eq(2L),
            eq("ADMIN"));
  }

  @Test
  void create_新用户同时写入关联表() {
    // 新用户若没有关联行，登录后角色集合为空，只能靠 R20 兜底读旧列——那是迁移期保险，不是正常路径。
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubUserRow(9L, "USER", true);

    service.create("newuser", "password123", "新用户", "USER", true);

    verify(jdbcTemplate)
        .update(
            org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"),
            eq(9L),
            eq("USER"));
  }

  @Test
  void 最后管理员判定读关联表而不是旧的role列() {
    // 不变式 5：sys_user.role 不再是权限来源。"会不会失去最后一个管理员"也是判权，
    // 必须与登录后的真实身份源一致（读 sys_user_role）；读旧列会在数据不一致时误判。
    stubUserRow(2L, "ADMIN", true);
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(2L))).thenReturn(0);

    assertThatThrownBy(() -> service.update(2L, null, "USER", null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员");

    org.mockito.ArgumentCaptor<String> sql = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForObject(sql.capture(), eq(Integer.class), eq(2L));
    assertThat(sql.getValue())
        .as("数管理员必须联 sys_user_role + sys_role，不能读 sys_user.role")
        .contains("sys_user_role")
        .contains("sys_role")
        .doesNotContain("UPPER(role)")
        .doesNotContain("sys_user.role");
  }

  @Test
  void update_改显示名与重置口令_允许() {
    stubUserRow(2L, "ADMIN", true);

    service.update(2L, "新名字", null, null, "newpassword123");

    verify(passwordEncoder).encode("newpassword123");
    assertThat(passwordEncoder.encode("anything")).isEqualTo("$2a$10$hashed");
  }
}
