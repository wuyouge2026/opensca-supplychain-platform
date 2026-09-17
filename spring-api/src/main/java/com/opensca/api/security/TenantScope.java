package com.opensca.api.security;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import org.springframework.stereotype.Component;

/**
 * 租户归属判定的统一入口（fail-closed）。
 *
 * <p>规则：**无法确认租户时一律拒绝**，不允许"缺失即放行"。
 */
@Component
public class TenantScope {

  /**
   * 取当前用户的租户 ID，用于所有业务查询的归属过滤。
   *
   * @return 非空租户 ID
   * @throws ForbiddenException 未登录、或用户未绑定租户（{@code sys_user.tenant_id} 为空）
   */
  public Long requireTenantId() {
    AuthService.SessionUser user = TenantContext.get();
    if (user == null) {
      throw new ForbiddenException("未识别到登录用户，拒绝访问业务数据");
    }
    if (user.tenantId() == null) {
      throw new ForbiddenException("当前用户未绑定租户（sys_user.tenant_id 为空），拒绝访问业务数据");
    }
    return user.tenantId();
  }

  /** 当前用户名（审计用）；未登录时返回 {@code system}。 */
  public String currentUsername() {
    AuthService.SessionUser user = TenantContext.get();
    if (user == null || user.username() == null || user.username().isBlank()) {
      return "system";
    }
    return user.username();
  }

  /** 当前用户是否为管理员。 */
  public boolean isAdmin() {
    AuthService.SessionUser user = TenantContext.get();
    return user != null && "ADMIN".equals(user.role());
  }
}
