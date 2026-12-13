package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.sql.ResultSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 权限查询服务的口径测试。
 *
 * <p>为什么这里要断言 SQL 文本：Mockito 的 {@code JdbcTemplate} 不执行 SQL，"DB 返回空"
 * 只证明服务会把空结果原样传递，不能证明"停用权限在联表处就被过滤掉"。若实现改成
 * "把授权全查回来、再在内存里按 enabled 丢弃"，后者在加缓存或改联表时会悄悄绕过停用位。
 * 所以同时锁住 SQL 里的 {@code p.enabled = 1}（过滤发生在数据库）与空结果的返回值。
 */
class PermissionServiceTest {

  private JdbcTemplate jdbcTemplate;
  private PermissionService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    service = new PermissionService(jdbcTemplate);
  }

  @Test
  void 已授予且启用的权限才返回() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), any()))
        .thenReturn(List.of("finding:review", "scan:create"));

    assertThat(service.grantedTo("USER"))
        .containsExactlyInAnyOrder("finding:review", "scan:create");
  }

  @Test
  void 权限被停用后视为未授予() {
    // 联表查询带 p.enabled = 1：被停用的权限行不会出现在结果里
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), any())).thenReturn(List.of());

    assertThat(service.grantedTo("USER")).isEmpty();

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForList(sql.capture(), eq(String.class), eq("USER"));
    assertThat(sql.getValue())
        .as("停用位必须在数据库联表处过滤，不能先查回停用权限再在内存里丢弃")
        .contains("JOIN permission p ON p.code = rp.permission")
        .contains("p.enabled = 1");
  }

  @Test
  void 空角色返回空集不抛异常() {
    assertThat(service.grantedTo((String) null)).isEmpty();
    assertThat(service.grantedTo("  ")).isEmpty();

    // 空白角色直接短路，不得查库（拦截器每个请求都会调到这里，空角色不该产生查询）
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 多角色授权取并集() {
    // R21：权限 = 集合里每个角色授权之和，不是"取第一个角色"也不是"取交集"。
    // 交集会让 USER+AUDITOR 的双角色用户比单角色更没权限，明显不对。
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("USER")))
        .thenReturn(List.of("finding:review", "scan:create"));
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("AUDITOR")))
        .thenReturn(List.of("scan:create", "asset:edit"));

    assertThat(service.grantedTo(java.util.Set.of("USER", "AUDITOR")))
        .containsExactlyInAnyOrder("finding:review", "scan:create", "asset:edit");
  }

  @Test
  void 空角色集合不查库且返回空集() {
    assertThat(service.grantedTo(java.util.Set.of())).isEmpty();
    assertThat(service.grantedTo((java.util.Set<String>) null)).isEmpty();

    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 单元素集合与单值重载给出相同结果() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("USER")))
        .thenReturn(List.of("finding:review"));

    assertThat(service.grantedTo(java.util.Set.of("USER")))
        .isEqualTo(service.grantedTo("USER"));
  }

  @Test
  void 集合里混入空白角色被忽略() {
    // 集合来自令牌/关联表，理论上干净；但空白项会让 grantedTo(String) 短路返回空集，
    // 这里锁住"坏元素不影响其它角色"。
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("USER")))
        .thenReturn(List.of("finding:review"));

    assertThat(service.grantedTo(new java.util.LinkedHashSet<>(java.util.Arrays.asList("USER", " ", null))))
        .containsExactly("finding:review");
  }

  @Test
  void 角色两端空白先裁剪再查库() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), any()))
        .thenReturn(List.of("finding:review"));

    assertThat(service.grantedTo(" USER ")).containsExactly("finding:review");

    verify(jdbcTemplate).queryForList(anyString(), eq(String.class), eq("USER"));
  }

  @Test
  void 小写角色与大写角色查到的授权一致() {
    // 库里 role_code 由 UserAdminService 以大写入库；但 AdminGuard 大小写不敏感，
    // 意味着 sys_user.role 里可能出现 'admin'/'user'。若不归一化，这类用户过得了管理员判定，
    // 却会拿到空授权集——每个带注解的动作都失败。这里只给大写入参打桩：
    // 小写能查到，就证明查库前确实做了归一化。
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("USER")))
        .thenReturn(List.of("finding:review"));

    assertThat(service.grantedTo("user")).isEqualTo(service.grantedTo("USER"));
    assertThat(service.grantedTo("User")).containsExactly("finding:review");

    // 三次查询都必须落在同一个大写入参上（不是"至少一次"，而是"无一例外"）
    ArgumentCaptor<String> bound = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, atLeastOnce()).queryForList(anyString(), eq(String.class), bound.capture());
    assertThat(bound.getAllValues()).containsOnly("USER");
  }

  @Test
  void 小写管理员角色也能查到授权() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq("ADMIN")))
        .thenReturn(List.of("permission:manage"));

    assertThat(service.grantedTo("admin")).containsExactly("permission:manage");
  }

  @Test
  void 按角色分组返回全部授权() {
    when(jdbcTemplate.queryForList(anyString()))
        .thenReturn(
            List.of(
                Map.of("role_code", "ADMIN", "permission", "asset:edit"),
                Map.of("role_code", "ADMIN", "permission", "finding:review"),
                Map.of("role_code", "USER", "permission", "finding:review")));

    assertThat(service.grantsByRole())
        .containsExactly(
            Map.entry("ADMIN", List.of("asset:edit", "finding:review")),
            Map.entry("USER", List.of("finding:review")));
  }

  @Test
  void 无授权时分组为空映射() {
    when(jdbcTemplate.queryForList(anyString())).thenReturn(List.of());

    assertThat(service.grantsByRole()).isEmpty();
  }

  @Test
  @SuppressWarnings("unchecked")
  void 权限清单含名称模块说明与启用位() throws Exception {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getString("code")).thenReturn("finding:review");
    when(rs.getString("name")).thenReturn("风险复核");
    when(rs.getString("module")).thenReturn("finding");
    when(rs.getString("description")).thenReturn("确认/误报/已修复/不修复");
    when(rs.getBoolean("enabled")).thenReturn(true);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class)))
        .thenAnswer(
            invocation -> {
              RowMapper<Map<String, Object>> mapper = invocation.getArgument(1);
              return List.of(mapper.mapRow(rs, 0));
            });

    assertThat(service.catalog())
        .singleElement()
        .satisfies(
            permission ->
                assertThat(permission)
                    .containsEntry("code", "finding:review")
                    .containsEntry("name", "风险复核")
                    .containsEntry("module", "finding")
                    .containsEntry("description", "确认/误报/已修复/不修复")
                    .containsEntry("enabled", true));
  }
}
