package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * {@link AuthService.SessionUser} 的主角色派生口径。
 *
 * <p>为什么专门测这条派生：31 个后端文件仍读 {@code actor.role()}（展示/日志/审计），
 * 真正判权的点已改成读 {@code roles()}。派生规则写错就是"界面上写着管理员、实际被拒"或反过来：
 * <ul>
 *   <li>集合含 {@code ADMIN} → 主角色 {@code ADMIN}（不论字典序，R20）；</li>
 *   <li>否则取字典序第一个（多角色下"主角色"只影响展示，判权看集合）；</li>
 *   <li>集合空 → {@code null}；旧调用点传单值构造器时，那个值就是集合里唯一的元素。</li>
 * </ul>
 */
class SessionUserTest {

  @Test
  void 集合含ADMIN时主角色为ADMIN() {
    // USER 的字典序在 ADMIN 之后，但集合里只要有 ADMIN 就取它——否则双角色用户在这条派生上
    // 会显示成 USER，与"任一 ADMIN 即管理员"（R21）的判权口径不一致。
    assertThat(session(Set.of("USER", "ADMIN")).role()).isEqualTo("ADMIN");
    assertThat(session(Set.of("AUDITOR", "ADMIN")).role()).isEqualTo("ADMIN");
  }

  @Test
  void 无ADMIN时取字典序第一个() {
    assertThat(session(Set.of("USER", "AUDITOR")).role()).isEqualTo("AUDITOR");
    assertThat(session(Set.of("USER")).role()).isEqualTo("USER");
  }

  @Test
  void 空集合主角色为null() {
    assertThat(session(Set.of()).role()).isNull();
    assertThat(session(null).role()).isNull();
  }

  @Test
  void 单值构造器把旧role包成单元素集合() {
    // 旧调用点（测试与历史代码）用 6 参 String 构造器：它就是"只有一个角色"的简写，
    // 包成集合后 role() 还能原样返回，31 个读 role() 的文件因此零改动。
    AuthService.SessionUser user = new AuthService.SessionUser(1L, "admin", "管理员", "ADMIN", 0L, 1L);

    assertThat(user.roles()).containsExactly("ADMIN");
    assertThat(user.role()).isEqualTo("ADMIN");
    // 大小写不在构造器里"纠正"：'admin' 今天过不了 TenantScope 的精确判定，
    // 迁移不能顺手把它变成管理员（那会扩大权限面）。
    assertThat(new AuthService.SessionUser(2L, "u", "u", "admin", 0L, 1L).role()).isEqualTo("admin");
    // 显式 (String) null：单值构造器与集合构造器都接受 6 个参数，裸 null 无法确定重载
    assertThat(new AuthService.SessionUser(3L, "u", "u", (String) null, 0L, 1L).roles()).isEmpty();
  }

  @Test
  void 集合被复制成不可变且已排序() {
    Set<String> mutable = new HashSet<>(Set.of("USER", "ADMIN"));
    AuthService.SessionUser user = session(mutable);

    mutable.clear();

    // 防御性复制：令牌解析出的集合在请求生命周期里不该被外部改写
    assertThat(user.roles()).containsExactly("ADMIN", "USER");
    assertThatThrownByUnmodifiable(() -> user.roles().add("X"));
    // 排序让 /me 的 roles 数组与日志稳定（顺序不随 HashSet 的哈希漂移）
    assertThat(new LinkedHashSet<>(user.roles())).containsExactly("ADMIN", "USER");
  }

  @Test
  void toMap同时带主角色与角色数组() {
    AuthService.SessionUser user = session(Set.of("USER", "ADMIN"));

    assertThat(user.toMap())
        .as("旧前端读 role，新前端读 roles：两个都要有，且互不矛盾")
        .containsEntry("role", "ADMIN")
        .containsEntry("roles", Set.of("ADMIN", "USER"))
        .containsEntry("username", "alice")
        .containsEntry("id", 7L);
  }

  private static AuthService.SessionUser session(Set<String> roles) {
    return new AuthService.SessionUser(7L, "alice", "爱丽丝", roles, 0L, 1L);
  }

  private static void assertThatThrownByUnmodifiable(Runnable action) {
    try {
      action.run();
    } catch (UnsupportedOperationException expected) {
      return;
    }
    throw new AssertionError("roles 必须是不可变集合，否则请求级别共享的会话对象可能被改写");
  }
}
