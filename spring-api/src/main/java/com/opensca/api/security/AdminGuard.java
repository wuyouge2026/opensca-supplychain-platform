package com.opensca.api.security;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;

/**
 * 管理员判权（供系统级管理接口复用）。
 *
 * <p>为什么集中到一处：越权是红线，判定口径必须唯一；散落多份实现迟早出现"某处忘了判"。
 * 角色大小写不敏感（令牌中为 ADMIN，库中为 ADMIN，历史数据可能是 admin）。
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
    String role = actor == null || actor.role() == null ? "" : actor.role();
    if (!"admin".equalsIgnoreCase(role)) {
      throw new ForbiddenException("需要管理员权限");
    }
    return actor;
  }
}
