package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import java.util.ArrayList;
import java.util.List;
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
    java.util.List<Map<String, Object>> rows = java.util.List.of(Map.of(
        "id", id,
        "username", "admin",
        "displayName", "Administrator",
        "role", role,
        "enabled", enabled,
        "tenantId", 7L,
        "createdAt", "2026-01-01T00:00:00Z",
        "updatedAt", "2026-01-01T00:00:00Z"));
    // list() 传 1 个参数（tenantId），getById() 传 2 个（id + tenantId）
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any())).thenReturn(rows);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(), any())).thenReturn(rows);
  }

  /** 模拟 {@code sys_user_role} 读侧：整批判权身份源，一次查询返回所有用户-角色行。 */
  private void stubRoleRows(long userId, String... codes) {
    List<Map<String, Object>> rows = new ArrayList<>();
    for (String code : codes) {
      rows.add(Map.of("user_id", userId, "code", code));
    }
    when(jdbcTemplate.queryForList(anyString())).thenReturn(rows);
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
    stubRoleRows(2L, "ADMIN");
    stubLockedAdmins(admins(2L, true));  // 除目标外没有别的管理员

    assertThatThrownBy(() -> service.update(2L, null, "USER", null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员");

    // getById 传 (id, tenantId) 两个参数，加锁统计传 (tenantId) 一个参数；
    // 用 getAllValues 在查询里找加锁那条，而不是假定只有一条。
    org.mockito.ArgumentCaptor<String> sql = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
        .query(sql.capture(),
            org.mockito.ArgumentMatchers.any(org.springframework.jdbc.core.RowMapper.class),
            org.mockito.ArgumentMatchers.any());
    assertThat(sql.getAllValues())
        .as("必须有一条带 FOR UPDATE 的查询去数管理员")
        .anySatisfy(statement -> assertThat(statement).contains("FOR UPDATE"));
    String lockSql = sql.getAllValues().stream()
        .filter(statement -> statement.contains("FOR UPDATE"))
        .findFirst()
        .orElseThrow();
    assertThat(lockSql)
        .as("数管理员必须联 sys_user_role + sys_role，不能读 sys_user.role")
        .contains("sys_user_role")
        .contains("sys_role")
        .doesNotContain("UPPER(role)")
        .doesNotContain("sys_user.role")
        .as("必须 FOR UPDATE 锁住 ADMIN 行：否则两个管理员并发互降会双双通过，最终 0 个管理员")
        .contains("FOR UPDATE");
  }

  @Test
  void update_改显示名与重置口令_允许() {
    stubUserRow(2L, "ADMIN", true);

    service.update(2L, "新名字", null, null, "newpassword123");

    verify(passwordEncoder).encode("newpassword123");
    assertThat(passwordEncoder.encode("anything")).isEqualTo("$2a$10$hashed");
  }

  // ────────────────────────── 多角色分配（R20–R24 收尾） ──────────────────────────

  @Test
  @SuppressWarnings("unchecked")
  void create_多角色_全部写关联表且主角色取ADMIN() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubUserRow(9L, "ADMIN", true);
    stubRoleRows(9L, "ADMIN", "USER");

    Map<String, Object> created = service.create(
        "newuser", "password123", "新用户", "USER", List.of("USER", "ADMIN"), true);

    // sys_user.role 是展示字段，但必须与关联表推出的主角色一致（含 ADMIN → ADMIN）
    verify(jdbcTemplate).update(
        anyString(), eq("newuser"), eq("$2a$10$hashed"), eq("新用户"), eq("ADMIN"), eq(true), eq(7L));
    verify(jdbcTemplate).update("DELETE FROM sys_user_role WHERE user_id = ?", 9L);
    verify(jdbcTemplate).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("USER"));
    verify(jdbcTemplate).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("ADMIN"));
    assertThat((List<String>) created.get("roles")).containsExactly("ADMIN", "USER");
  }

  @Test
  void update_角色集合整体替换关联表并同步主角色() {
    stubUserRow(2L, "USER", true);
    // 另有其他启用管理员，P2 不触发
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(2L))).thenReturn(1);

    service.update(2L, null, null, List.of("ADMIN"), null, null);

    verify(jdbcTemplate).update(anyString(), eq("ADMIN"), eq(2L), eq(7L));
    verify(jdbcTemplate).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
    verify(jdbcTemplate).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(2L), eq("ADMIN"));
  }

  @Test
  void create_没有roles时回退到单值role() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubUserRow(9L, "ADMIN", true);

    service.create("newuser", "password123", "新用户", "ADMIN", null, true);

    verify(jdbcTemplate).update(
        anyString(), eq("newuser"), eq("$2a$10$hashed"), eq("新用户"), eq("ADMIN"), eq(true), eq(7L));
    verify(jdbcTemplate).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("ADMIN"));
  }

  @Test
  void create_角色集合去空格大写并去重() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq("newuser"))).thenReturn(9L);
    stubUserRow(9L, "ADMIN", true);

    service.create("newuser", "password123", "新用户", null, List.of(" admin ", "USER", "admin"), true);

    verify(jdbcTemplate, times(1)).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("ADMIN"));
    verify(jdbcTemplate, times(1)).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(9L), eq("USER"));
  }

  @Test
  void update_不能通过角色集合修改自己的角色() {
    stubUserRow(1L, "ADMIN", true);

    assertThatThrownBy(() -> service.update(1L, null, null, List.of("USER"), null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能修改自己");

    verify(jdbcTemplate, never()).update("DELETE FROM sys_user_role WHERE user_id = ?", 1L);
  }

  @Test
  void update_角色集合移除最后启用管理员_拒绝并提示先任命管理员() {
    stubUserRow(2L, "ADMIN", true);
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(2L))).thenReturn(0);

    assertThatThrownBy(() -> service.update(2L, null, null, List.of("USER"), null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("至少保留一个启用状态的管理员")
        .hasMessageContaining("先任命另一位管理员");
  }

  @Test
  void update_移除管理员但还有其他启用管理员_允许() {
    stubUserRow(2L, "ADMIN", true);
    // currentRoles 走 queryForList：目标当前确实是 ADMIN，losesAdmin 才会成立
    stubRoleRows(2L, "ADMIN");
    // P2 现在用 SELECT ... FOR UPDATE 先锁住全部 ADMIN 行再内存统计（防并发互降导致 0 管理员）
    stubLockedAdmins(admins(2L, true, 7L, true));

    service.update(2L, null, null, List.of("USER"), null, null);

    // 证明真的走到了 P2 的加锁检查，而不是因为 losesAdmin 没成立而"恰好通过"（假绿）
    // atLeastOnce：when(...) 的匹配本身也会记一次调用，恰好一次的断言会误报
    verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
        .query(org.mockito.ArgumentMatchers.contains("FOR UPDATE"),
            org.mockito.ArgumentMatchers.any(org.springframework.jdbc.core.RowMapper.class),
            org.mockito.ArgumentMatchers.any());

    verify(jdbcTemplate).update(anyString(), eq("USER"), eq(2L), eq(7L));
    verify(jdbcTemplate).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
    verify(jdbcTemplate).update(
        org.mockito.ArgumentMatchers.contains("INSERT IGNORE INTO sys_user_role"), eq(2L), eq("USER"));
  }

  @Test
  void update_显式空角色列表是拒绝而不是回退USER() {
    stubUserRow(2L, "USER", true);

    assertThatThrownBy(() -> service.update(2L, null, null, List.of(), null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("清空");

    verify(jdbcTemplate, never()).update("DELETE FROM sys_user_role WHERE user_id = ?", 2L);
  }

  @Test
  void create_显式空角色列表是拒绝() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq("newuser"))).thenReturn(0);

    assertThatThrownBy(() -> service.create(
        "newuser", "password123", "新用户", null, List.of(), true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("清空");
  }

  @Test
  void update_未知角色码拒绝并列出允许值() {
    stubUserRow(2L, "USER", true);

    assertThatThrownBy(() -> service.update(2L, null, null, List.of("ADMIN", "SUPERUSER"), null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("SUPERUSER")
        .hasMessageContaining("ADMIN")
        .hasMessageContaining("USER");
  }

  @Test
  @SuppressWarnings("unchecked")
  void list_每个用户都带roles数组() {
    stubUserRow(2L, "USER", true);
    stubRoleRows(2L, "ADMIN", "USER");

    List<Map<String, Object>> users = service.list();

    assertThat((List<String>) users.get(0).get("roles")).containsExactly("ADMIN", "USER");
    // 主角色是展示字段，不在读侧改写；写侧负责与关联表保持一致
    assertThat(users.get(0).get("role")).isEqualTo("USER");
  }

  /**
   * 模拟 P2 的加锁查询结果：{@code id} / {@code enabled} 成对传入。
   *
   * <p>返回值必须与 {@code countOtherEnabledAdmins} 的 RowMapper 同形（键 {@code id} / {@code enabled}），
   * 并且是 {@link List} 而不是计数——P2 改成「先锁后统计」，就是为了让并发降权串行化。
   */
  private java.util.List<java.util.Map<String, Object>> admins(Object... idEnabledPairs) {
    java.util.List<java.util.Map<String, Object>> rows = new java.util.ArrayList<>();
    for (int i = 0; i < idEnabledPairs.length; i += 2) {
      java.util.Map<String, Object> row = new java.util.LinkedHashMap<>();
      row.put("id", ((Number) idEnabledPairs[i]).longValue());
      row.put("enabled", idEnabledPairs[i + 1]);
      rows.add(row);
    }
    return rows;
  }

  /**
   * 只接管 P2 那条带 FOR UPDATE 的查询。
   *
   * <p>不能用 anyString()：getById 也走 query，宽匹配会把它一起接管，导致 current 解析不出来、
   * 判权分支根本进不去——测试会假绿（本该抛却没抛）。
   */
  @SuppressWarnings("unchecked")
  private void stubLockedAdmins(java.util.List<java.util.Map<String, Object>> rows) {
    when(jdbcTemplate.query(org.mockito.ArgumentMatchers.contains("FOR UPDATE"),
            org.mockito.ArgumentMatchers.any(org.springframework.jdbc.core.RowMapper.class),
            org.mockito.ArgumentMatchers.any()))
        .thenReturn(rows);
  }
}
