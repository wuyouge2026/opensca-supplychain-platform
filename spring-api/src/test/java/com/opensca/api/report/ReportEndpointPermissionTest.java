package com.opensca.api.report;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.permission.PermissionGuard;
import com.opensca.api.permission.RequirePermission;
import java.lang.reflect.Method;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * 人工报告端点的 report:export 权限锁定（2026-12-17 审计 P1）。
 *
 * <p>背景：report:export 在矩阵里可见可勾选，但三个报告端点此前都没有注解——
 * 管理员在矩阵里回收 USER 的 report:export 后，人工下载/生成报告仍然放行，矩阵形同装饰。
 *
 * <p>三条断言各守一件事：
 * <ol>
 *   <li>三个端点的注解存在且逐字为 {@code report:export}（防搬移/拼错）；</li>
 *   <li>判定走 {@link PermissionGuard#allows}：USER 无授权 403（fail-closed）、
 *       有授权放行、ADMIN 恒放行（权限表配错时的死锁兜底）；</li>
 *   <li>门户下载豁免被显式钉住：{@code /api/portal/reports/{id}/download} 是
 *       portal:view 的独立端点，若有人给 PortalController#download 加上 report:export，
 *       只持 portal:view 的门户账号会被锁死——这里是"防误伤"的反向断言。</li>
 * </ol>
 *
 * <p>Copilot 确认路径（CopilotActionService.executeReport 直调 ReportGenerationService，
 * 不经控制器）的注解不可见性由构造保证：注解长在控制器方法上，服务直调不经过拦截器；
 * 动作级判权在提案闸门（CopilotActionRegistry 的 report:export）完成，由
 * CopilotActionService*Test 既有用例锁定。
 */
class ReportEndpointPermissionTest {

  private static final String CODE = "report:export";

  private Method endpoint(Class<?> controller, String name, Class<?>... params) throws Exception {
    return controller.getDeclaredMethod(name, params);
  }

  @Test
  void 三个报告端点都要求reportExport() throws Exception {
    Method download = endpoint(ReportController.class, "download", long.class);
    Method generate = endpoint(ReportGenerationController.class, "generate", long.class,
        ReportGenerationController.GenerateReportRequest.class);
    Method composite = endpoint(ReportCompositeController.class, "generate", long.class,
        ReportCompositeController.CompositeReportRequest.class);

    for (Method method : new Method[] {download, generate, composite}) {
      RequirePermission required = method.getAnnotation(RequirePermission.class);
      assertThat(required)
          .as("%s#%s 缺少 @RequirePermission——矩阵对该端点的管控会变成装饰",
              method.getDeclaringClass().getSimpleName(), method.getName())
          .isNotNull();
      assertThat(required.value())
          .as("%s#%s 的权限码必须是 report:export（逐字，防止拼错成要求不存在的权限）",
              method.getDeclaringClass().getSimpleName(), method.getName())
          .isEqualTo(CODE);
    }
  }

  @Test
  void 无reportExport的USER在判定层被拒() throws Exception {
    Method download = endpoint(ReportController.class, "download", long.class);
    String required = PermissionGuard.requiredPermission(download);

    assertThat(PermissionGuard.allows(Set.of("USER"), required, Set.of())).isFalse();
    assertThat(PermissionGuard.allows(Set.of("USER"), required, Set.of("scan:create"))).isFalse();
    // granted == null 是 fail-closed 的另一面：拿不到授权就拒绝，不让 NPE 变成放行
    assertThat(PermissionGuard.allows(Set.of("USER"), required, null)).isFalse();
  }

  @Test
  void 有reportExport的USER放行且ADMIN恒放行() throws Exception {
    Method generate = endpoint(ReportGenerationController.class, "generate", long.class,
        ReportGenerationController.GenerateReportRequest.class);
    String required = PermissionGuard.requiredPermission(generate);

    assertThat(PermissionGuard.allows(Set.of("USER"), required, Set.of(CODE))).isTrue();
    assertThat(PermissionGuard.allows(Set.of("ADMIN"), required, Set.of())).isTrue();
    // 多角色按授权并集（R21）：USER+AUDITOR 只要并集里有就放行
    assertThat(PermissionGuard.allows(Set.of("USER", "CUSTOMER"), required, Set.of(CODE))).isTrue();
  }

  @Test
  void 门户下载端点保持portalView豁免() throws Exception {
    Method portalDownload = endpoint(com.opensca.api.portal.PortalController.class,
        "download", long.class);
    RequirePermission required = portalDownload.getAnnotation(RequirePermission.class);

    // 门户账号只有 portal:view（V28）：给它加 report:export 等于把门户下载锁死
    assertThat(required.value())
        .as("门户下载必须保持 portal:view——门户账号没有被授予 report:export")
        .isEqualTo("portal:view");
    assertThat(PermissionGuard.allows(Set.of("CUSTOMER"), required.value(), Set.of("portal:view")))
        .as("CUSTOMER + portal:view 必须能下载门户报告")
        .isTrue();
  }
}
