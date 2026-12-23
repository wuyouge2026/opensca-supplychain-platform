package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantContext;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** 客户中心按 id 的操作必须服从当前会话客户上下文。 */
class CustomerControllerCustomerScopeTest {

  private final CustomerService customerService = mock(CustomerService.class);
  private final CustomerReportService reportService = mock(CustomerReportService.class);
  private final CustomerController controller = new CustomerController(customerService, reportService);

  @BeforeEach
  void setUp() {
    TenantContext.set(new AuthService.SessionUser(
        1L, "analyst", "分析师", Set.of("USER"), 0L, 1L));
    TenantContext.setCustomerId(7L);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void getOtherCustomerIsNotFound() {
    assertThatThrownBy(() -> controller.get(8L)).isInstanceOf(NotFoundException.class);
  }

  @Test
  void getActiveCustomerDelegates() {
    controller.get(7L);
    verify(customerService).get(7L);
  }
}
