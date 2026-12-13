package com.opensca.api.security;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import java.util.Set;

/**
 * 管理员判权（供系统级管理接口复用）。
 *
 * <p>为什么集中到一处：越权是红线，判定口径必须唯一；散落多份实现迟早出现"某处忘了判"。
 * 角色大小写不敏感（令牌中为 ADMIN，库中为 ADMIN，历史数据可能是 admin）。
 *
 * <p>迁移后读**角色集合**：集合里任一角色为 ADMIN 即通过（R21）。只读主角色是不够的——
 * 主角色是按"含 ADMIN 取 ADMIN，否则字典序第一个"派生的展示值，判权应当直接看集合，
 * 这样"USER+ADMIN"与纯 ADMIN 的结论完全一致，也不会因为集合迭代顺序而变。
 */
public final class AdminGuard {

  private AdminGuard() {}

  /**
   * 要求当前请求为管理员。
   *
   * @return 当前登录用户
   * @throws ForbiddenException 未登录或非管理员
   */
  public static AuthService.SessionUser requireAdmin() {
    AuthService.SessionUser actor = TenantContext.get();
    if (actor == null || !isAdmin(actor.roles())) {
      throw new ForbiddenException("需要管理员权限");
    }
    return actor;
  }

  /**
   * 角色集合里是否含管理员。
   *
   * <p>大小写不敏感：与迁移前的 {@code "admin".equalsIgnoreCase(role)} 逐字同口径，
   * 历史数据里的小写 {@code admin} 仍能进管理面（不能因为迁移把人锁在外面）。
   *
   * @param roles 角色集合，可为 null
   * @return 任一角色（忽略大小写）等于 {@code ADMIN} 时为 true
   */
  static boolean isAdmin(Set<String> roles) {
    return roles != null && roles.stream().anyMatch(role -> "ADMIN".equalsIgnoreCase(role));
  }
}
