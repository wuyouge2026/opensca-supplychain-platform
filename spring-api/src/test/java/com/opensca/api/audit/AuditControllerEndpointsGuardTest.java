package com.opensca.api.audit;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * 审计中心新端点（GET /api/audit/search、GET /api/audit/actions）的管理员准入。
 *
 * <p>为什么补这个测试：两个新端点都在 {@code /api/audit} 前缀下，AuthInterceptor 的
 * 前缀规则是第一道门；这里的断言对应 {@link AuditControllerAdminGuardTest} 的既有口径——
 * <b>不依赖路径</b>的 AdminGuard 第二道门必须同样覆盖新端点，拒绝发生在取数之前。
 */
class AuditControllerEndpointsGuardTest {

  private final AuditService auditService = mock(AuditService.class);
  private final AuditController controller = new AuditController(auditService);

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void 非管理员不能走search() {
    TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
        9L, "user1", "业务用户", "USER", Long.MAX_VALUE, 1L));

    assertThatThrownBy(() -> controller.search(null, null, null, 0, 20))
        .isInstanceOf(ForbiddenException.class);
    verifyNoInteractions(auditService);
  }

  @Test
  void 未登录不能走actions() {
    assertThatThrownBy(() -> controller.actions())
        .isInstanceOf(ForbiddenException.class);
    verifyNoInteractions(auditService);
  }

  @Test
  void 管理员走search与actions都放行() {
    TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, 1L));

    controller.search(null, null, null, 0, 20);
    controller.actions();

    verify(auditService).searchAudits(null, null, null, 0, 20);
    verify(auditService).listActions();
  }

  @Test
  void 旧接口仍然可用且向后兼容() {
    TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, 1L));

    controller.list(any(), any(), anyInt());

    verify(auditService).listAudits(any(), any(), anyInt());
  }
}
