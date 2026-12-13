package com.opensca.api.audit;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * 审计查询的管理员准入（2026-12-13 补的服务层第二道门）。
 *
 * <p>为什么需要这道门：`/api/audit` 是 {@code AuthInterceptor.ADMIN_ENDPOINTS} 的前缀规则
 * 管的，而前缀规则依赖路径匹配的正确性——同分支的最终评审就逮到过「匹配未解码 URI 导致
 * 编码路径绕过前缀规则」的真实越权。审计日志含全平台操作痕迹，是同类绕过里最值得兜底的目标，
 * 因此这里再加一道不依赖路径的判定。
 */
class AuditControllerAdminGuardTest {

  private final AuditService auditService = mock(AuditService.class);
  private final AuditController controller = new AuditController(auditService);

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 非管理员查询审计被拒且不触达数据层() {
    TenantContext.set(new AuthService.SessionUser(
        9L, "user1", "业务用户", "USER", Long.MAX_VALUE, 1L));

    assertThatThrownBy(() -> controller.list(null, null, 100))
        .isInstanceOf(ForbiddenException.class);

    // 关键：拒绝发生在取数之前，不能"先查出来再判断"
    verifyNoInteractions(auditService);
  }

  @Test
  void 未登录查询审计被拒() {
    assertThatThrownBy(() -> controller.list(null, null, 100))
        .isInstanceOf(ForbiddenException.class);
    verifyNoInteractions(auditService);
  }

  @Test
  void 管理员放行() {
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, 1L));

    controller.list(any(), any(), anyInt());

    // 没有抛异常即视为放行；此处只断言"走到了数据层"
    org.mockito.Mockito.verify(auditService).listAudits(any(), any(), anyInt());
  }
}
