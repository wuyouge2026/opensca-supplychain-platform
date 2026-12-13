package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 角色集合查询（{@code sys_user_role} + {@code sys_role}）的口径测试。
 *
 * <p>这个类是全站唯一把"用户 → 角色集合"读出来的地方：判权、{@code /me}、启动一致性校验都靠它。
 * 因此两件事必须钉死：**查的是关联表而不是 {@code sys_user.role}**（身份源已迁移，若读回旧列，
 * 多角色就是假的多角色），以及**统一大写**（{@code sys_role.code} 是大写，但历史数据与人工维护
 * 可能混入小写，归一化必须在入口处一次做完）。
 */
class RoleServiceTest {

  private JdbcTemplate jdbcTemplate;
  private RoleService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    service = new RoleService(jdbcTemplate);
  }

  @Test
  void 用户没有关联行时返回空集() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), any())).thenReturn(List.of());

    assertThat(service.rolesOf(9L)).isEmpty();

    // 空结果必须原样返回空集（而不是 null）：调用方 everywhere 直接 stream/contains
    ArgumentCaptor<Object> bound = ArgumentCaptor.forClass(Object.class);
    verify(jdbcTemplate).queryForList(anyString(), eq(String.class), bound.capture());
    assertThat(bound.getValue()).isEqualTo(9L);
  }

  @Test
  void 多角色按授权表返回并统一大写() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq(7L)))
        .thenReturn(List.of("user", "ADMIN"));

    assertThat(service.rolesOf(7L)).containsExactlyInAnyOrder("USER", "ADMIN");
  }

  @Test
  void 查询联的是关联表与角色表而不是sys_user_role之外的旧列() {
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq(7L))).thenReturn(List.of());

    service.rolesOf(7L);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForList(sql.capture(), eq(String.class), eq(7L));
    assertThat(sql.getValue())
        .as("身份源是 sys_user_role 关联出的 sys_role.code；读 sys_user.role 等于没迁移")
        .contains("FROM sys_user_role ur")
        .contains("JOIN sys_role r ON r.id = ur.role_id")
        .contains("WHERE ur.user_id = ?")
        .doesNotContain("sys_user.role");
  }

  @Test
  void 脏数据里的空白与null被丢弃() {
    // 关联表是人工维护的配置：历史上出现过手工 INSERT 的空串角色码。让它们进集合会污染
    // 主角色推导（空串排序第一，role() 变成空串），必须在入口过滤掉。
    when(jdbcTemplate.queryForList(anyString(), eq(String.class), eq(7L)))
        .thenReturn(java.util.Arrays.asList("ADMIN", "  ", null));

    assertThat(service.rolesOf(7L)).containsExactly("ADMIN");
  }
}
