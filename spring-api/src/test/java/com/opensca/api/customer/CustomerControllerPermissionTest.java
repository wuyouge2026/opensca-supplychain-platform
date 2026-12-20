package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.auth.AuthService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.RequirePermission;
import com.opensca.api.security.TenantContext;
import io.minio.MinioClient;
import java.lang.reflect.Method;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Customer 写端点的动作权限锁定（2026-12 审计 P1-1）。
 *
 * <p>背景：{@code CustomerController} 的 5 个写端点（create / generateReport / linkSoftware /
 * update / delete）此前没有任何权限注解，而 {@code PermissionGuard.allows} 对无注解端点
 * （permission == null）直接放行——任意登录 USER 都能写客户，{@code ?cascade=true} 还能
 * 物理级联删除且不可逆。
 *
 * <p>两层断言，口径不同：
 * <ul>
 *   <li>注解层（反射）：{@code @RequirePermission} 是拦截器读的，直接 new Controller
 *       不会触发拦截器——所以存在性/取值用反射钉死，权限串逐字与 V23/V30 种子码一致
 *       （project:edit / report:export），防搬移/拼错；</li>
 *   <li>服务层（直调）：{@code delete} 的 ADMIN 判定在服务层 {@code AdminGuard.requireAdmin()}——
 *       注解表达不了「严格/级联两模式」的差异，服务层判定对两模式一刀切生效
 *       （同 {@code AuditController} 的"第二道门"模式）。</li>
 * </ul>
 *
 * <p>风格仿 {@code AuditControllerAdminGuardTest}：纯 JUnit + Mockito，不起 Spring 上下文。
 */
class CustomerControllerPermissionTest {

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /** 端点方法 → 期望权限码：写端点必须逐字对上 V23/V30 种子码（权限表没有 customer:edit）。 */
  @ParameterizedTest(name = "[{index}] {0} 要求 {2}")
  @CsvSource({
      "create, create, project:edit",
      "generateReport, generateReport, report:export",
      "linkSoftware, linkSoftware, project:edit",
      "update, update, project:edit"
  })
  void 写端点标注了种子权限码(String testLabel, String methodName, String expectedCode)
      throws Exception {
    // create 是控制器唯一入口（重载在 CustomerService 层），按参数类型解析方法即可
    Method method = switch (methodName) {
      case "create" -> CustomerController.class.getMethod("create",
          CustomerController.CreateCustomerRequest.class);
      case "generateReport" -> CustomerController.class.getMethod("generateReport",
          long.class, CustomerController.GenerateReportRequest.class);
      case "linkSoftware" -> CustomerController.class.getMethod("linkSoftware",
          long.class, CustomerController.LinkSoftwareRequest.class);
      case "update" -> CustomerController.class.getMethod("update", long.class, Map.class);
      default -> throw new IllegalStateException("未知端点: " + methodName);
    };

    RequirePermission annotation = method.getAnnotation(RequirePermission.class);

    assertThat(annotation)
        .as("%s 缺少 @RequirePermission——无注解端点会被 PermissionGuard 静默放行（P1 旁路）", testLabel)
        .isNotNull();
    assertThat(annotation.value())
        .as("%s 的权限码必须逐字为种子码 %s（拼错=要求不存在的权限，除 ADMIN 外全员 403）",
            testLabel, expectedCode)
        .isEqualTo(expectedCode);
  }

  @Test
  void delete端点显式豁免动作权限_ADMIN判定在服务层() throws Exception {
    Method method = CustomerController.class.getMethod("delete", long.class, boolean.class);

    // delete 的权限口径是 ADMIN（服务层 AdminGuard），不是动作权限码。I1（评审修复环）：
    // 显式挂 @NoPermissionRequired 登记"动作权限不适用"——防"漏标"（静默放行形态），
    // 也防有人误挂 @RequirePermission 把"USER 拿到对应码就能删客户"合法化。
    assertThat(method.getAnnotation(RequirePermission.class))
        .as("delete 不得挂动作权限注解（ADMIN 判定由服务层 AdminGuard 承担，见对应用例）")
        .isNull();
    assertThat(method.getAnnotation(NoPermissionRequired.class))
        .as("delete 必须显式豁免动作权限（保护在服务层 AdminGuard，豁免登记让覆盖测试认识它）")
        .isNotNull();
  }

  @Test
  void controller直调delete_拦截器不触发_服务层守卫兜底拒绝() {
    // 直调即注解断言只能反射的原因：@RequirePermission 由拦截器读，直接 new Controller
    // 不会经过它——此时唯一生效的是服务层 AdminGuard（真实 service + mock 数据层），USER
    // 会话在这里被拒，证明绕过拦截器的调用路径也兜得住。
    TenantContext.set(new AuthService.SessionUser(
        9L, "user1", "业务用户", "USER", Long.MAX_VALUE, 1L));
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    CustomerController realController = new CustomerController(
        newService(jdbcTemplate, mock(AuditService.class)), mock(CustomerReportService.class));

    assertThatThrownBy(() -> realController.delete(7L, true))
        .isInstanceOf(ForbiddenException.class);

    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void delete服务层_未登录被拒且不触达数据层() {
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    CustomerService service = newService(jdbcTemplate, mock(AuditService.class));

    assertThatThrownBy(() -> service.delete(7L))
        .isInstanceOf(ForbiddenException.class);

    // 关键：拒绝发生在任何取数/删除之前（tenantScope.requireTenantId 都不能先跑）
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void delete服务层_非管理员被拒且不触达数据层() {
    TenantContext.set(new AuthService.SessionUser(
        9L, "user1", "业务用户", "USER", Long.MAX_VALUE, 1L));
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    CustomerService service = newService(jdbcTemplate, mock(AuditService.class));

    assertThatThrownBy(() -> service.delete(7L))
        .isInstanceOf(ForbiddenException.class);

    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void delete服务层_管理员放行走通严格删除() {
    TenantContext.set(new AuthService.SessionUser(
        1L, "admin", "管理员", "ADMIN", Long.MAX_VALUE, 1L));
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    // 严格删除的最小可走通桩：客户存在 + 零引用 + 删行命中（与 CustomerServiceTest 同款 stub 形态）
    when(jdbcTemplate.queryForObject(
            eq("SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?"),
            eq(Integer.class), eq(7L), eq(1L)))
        .thenReturn(1);
    when(jdbcTemplate.queryForObject(
            eq("SELECT COUNT(*) FROM project WHERE customer_id = ?"), eq(Integer.class), eq(7L)))
        .thenReturn(0);
    when(jdbcTemplate.queryForObject(
            eq("SELECT COUNT(*) FROM checklist_assessment WHERE customer_id = ?"),
            eq(Integer.class), eq(7L)))
        .thenReturn(0);
    when(jdbcTemplate.update(
            eq("DELETE FROM customer WHERE id = ? AND tenant_id = ?"), eq(7L), eq(1L)))
        .thenReturn(1);
    AuditService auditService = mock(AuditService.class);
    CustomerService service = newService(jdbcTemplate, auditService);

    Map<String, Object> result = service.delete(7L);

    assertThat(result).containsEntry("deleted", true).containsEntry("cascade", false);
    verify(jdbcTemplate).update(
        eq("DELETE FROM customer WHERE id = ? AND tenant_id = ?"), eq(7L), eq(1L));
    verify(auditService).record(eq(null), eq(AuditService.ACTION_CUSTOMER_DELETE),
        eq("customer"), eq("7"), eq(Map.of()));
  }

  private static CustomerService newService(JdbcTemplate jdbcTemplate, AuditService auditService) {
    return new CustomerService(jdbcTemplate,
        new com.opensca.api.security.TenantScope(), auditService,
        new JsonSupport(new ObjectMapper()), mock(MinioClient.class), new AppProperties());
  }
}
