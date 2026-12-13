package com.opensca.api.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * 管理员准入的服务层第二道门。
 *
 * <p>迁移后的口径：**集合里任一角色为 ADMIN 即为管理员**（大小写不敏感，与迁移前的
 * {@code "admin".equalsIgnoreCase(role)} 一致）。这条对双角色用户（USER+ADMIN）是硬要求：
 * 只判主角色会漏掉"主角色恰好不是 ADMIN"的构造顺序，只判单一值则完全谈不上多角色。
 */
class AdminGuardTest {

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 任一角色为ADMIN即通过() {
    TenantContext.set(new AuthService.SessionUser(2L, "both", "双角色", Set.of("USER", "ADMIN"), 0L, 1L));

    assertThat(AdminGuard.requireAdmin().username()).isEqualTo("both");
  }

  @Test
  void 只有USER角色被拒() {
    TenantContext.set(new AuthService.SessionUser(3L, "u", "普通用户", Set.of("USER", "AUDITOR"), 0L, 1L));

    assertThatThrownBy(AdminGuard::requireAdmin).isInstanceOf(ForbiddenException.class);
  }

  @Test
  void 角色大小写不敏感保持迁移前口径() {
    // 历史数据的 sys_user.role 可能是 'admin'：迁移前这条能过，迁移后不能变严（否则管理员进不去）。
    TenantContext.set(new AuthService.SessionUser(4L, "legacy", "旧管理员", Set.of("admin"), 0L, 1L));

    assertThat(AdminGuard.requireAdmin().id()).isEqualTo(4L);
  }

  @Test
  void 未登录或空角色被拒() {
    assertThatThrownBy(AdminGuard::requireAdmin).isInstanceOf(ForbiddenException.class);

    TenantContext.set(new AuthService.SessionUser(5L, "nobody", "无角色", Set.of(), 0L, 1L));
    assertThatThrownBy(AdminGuard::requireAdmin).isInstanceOf(ForbiddenException.class);
  }

  @Test
  void 单值旧构造器的行为不变() {
    // 31 个文件里仍有按单值构造会话的调用点；它们必须继续被正确判定
    TenantContext.set(new AuthService.SessionUser(6L, "admin", "管理员", "ADMIN", 0L, 1L));

    assertThat(AdminGuard.requireAdmin().id()).isEqualTo(6L);
  }
}
