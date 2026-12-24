package com.opensca.api.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.io.OutputStream;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** 流式导出回调在异步线程执行时必须继承会话客户上下文，不能只继承租户/用户。 */
class EvidenceControllerCustomerScopeTest {

  private final EvidenceService evidenceService = mock(EvidenceService.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final EvidenceController controller = new EvidenceController(evidenceService, tenantScope);

  @BeforeEach
  void setUp() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void exportAsyncBody_keepsSessionCustomerContext() throws Exception {
    AtomicReference<Long> seenCustomer = new AtomicReference<>();
    doAnswer(invocation -> {
      seenCustomer.set(TenantContext.customerId());
      return null;
    }).when(evidenceService).writeZip(anyLong(), anyLong(), any(OutputStream.class), anyString());

    var response = controller.export(9L);
    TenantContext.clear();
    response.getBody().writeTo(OutputStream.nullOutputStream());

    assertThat(seenCustomer.get()).isEqualTo(7L);
  }
}
