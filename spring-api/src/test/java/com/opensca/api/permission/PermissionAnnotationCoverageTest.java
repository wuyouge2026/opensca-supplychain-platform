package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.ai.RemediationDraftController;
import com.opensca.api.asset.AssetController;
import com.opensca.api.finding.FindingController;
import com.opensca.api.project.ProjectController;
import com.opensca.api.scan.ScanController;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;

/**
 * 写端点的权限注解结构覆盖。
 *
 * <p>为什么用反射而不是起 Spring 上下文：本仓库的测试约定是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest}/{@code MockMvc} 基建；而"哪个方法标了什么注解"本身就是编译产物里的
 * 静态事实，不需要容器。真正跑一遍拦截器由 {@code AuthInterceptorPermissionTest} 覆盖，
 * 这里守的是另一件事——<b>有没有人新加写接口却忘了标注</b>。忘了标不会报错、不会变慢，
 * 只会让接口静默地不受动作权限约束，这是本模型最危险的失败模式。
 *
 * <p>三个断言各自对应一种失败：
 * <ul>
 *   <li>漏标（写端点既无 {@link RequirePermission} 也无 {@link NoPermissionRequired}）→ 静默放行
 *   <li>双标（两个注解同时出现）→ 运行期已被拦截器 fail-closed 拒绝，这里让它在 CI 就红
 *   <li>拼错权限串（如 {@code finding:reviews}）→ 除 ADMIN 外全员 403，等于把接口锁死
 * </ul>
 */
class PermissionAnnotationCoverageTest {

  /** 本轮纳入动作权限的 5 个控制器；其它控制器由 {@code AuthInterceptor.ADMIN_ENDPOINTS} 等既有规则管。 */
  private static final List<Class<?>> CONTROLLERS =
      List.of(
          FindingController.class,
          ScanController.class,
          ProjectController.class,
          AssetController.class,
          RemediationDraftController.class);

  /**
   * 本轮 7 个动作权限码，与 {@code V23__role_permission.sql} 的种子逐字一致。
   *
   * <p>刻意写成字面量而不是引用常量：注解的 {@code value()} 是字符串，引用常量会让"改常量就
   * 悄悄改了端点要求"变得可能；这里列死，改权限模型必须同时改这张表，改动可见。
   */
  private static final Set<String> KNOWN_CODES =
      Set.of(
          "finding:review",
          "finding:retest",
          "remediation:draft",
          "scan:create",
          "scan:cancel",
          "project:edit",
          "asset:edit");

  @Test
  void 每个写端点都标注了权限或显式豁免() {
    List<String> unguarded = new ArrayList<>();
    for (Method method : writeMethods()) {
      boolean guarded =
          method.isAnnotationPresent(RequirePermission.class)
              || method.isAnnotationPresent(NoPermissionRequired.class);
      if (!guarded) {
        unguarded.add(describe(method));
      }
    }

    assertThat(unguarded)
        .as(
            "写端点必须标注 @RequirePermission 或 @NoPermissionRequired；"
                + "漏标 = 接口静默不受动作权限约束。缺失清单（Controller#method）：")
        .isEmpty();
  }

  @Test
  void 没有写端点同时标注要求权限与不需要权限() {
    List<String> conflicts = new ArrayList<>();
    for (Method method : writeMethods()) {
      if (method.isAnnotationPresent(RequirePermission.class)
          && method.isAnnotationPresent(NoPermissionRequired.class)) {
        conflicts.add(describe(method));
      }
    }

    assertThat(conflicts)
        .as(
            "R14：@RequirePermission 与 @NoPermissionRequired 互斥；"
                + "同时标注会被拦截器按声明冲突拒绝，等于把接口锁死。冲突清单（Controller#method）：")
        .isEmpty();
  }

  @Test
  void 每个要求权限的端点都使用已知的七个权限码() {
    List<String> unknown = new ArrayList<>();
    for (Method method : writeMethods()) {
      RequirePermission required = method.getAnnotation(RequirePermission.class);
      if (required != null && !KNOWN_CODES.contains(required.value())) {
        unknown.add(describe(method) + " -> " + required.value());
      }
    }

    assertThat(unknown)
        .as(
            "权限串必须是 V23 种子里的 7 个码之一；拼错一个字符不是笔误，是"
                + "「要求一个不存在的权限」——除 ADMIN 外全员 403。未知取值清单"
                + "（Controller#method -> 实际值）：")
        .isEmpty();
  }

  /** 5 个控制器里所有的写方法（{@code @PostMapping}/{@code @PutMapping}/{@code @DeleteMapping}）。 */
  private static List<Method> writeMethods() {
    List<Method> writes = new ArrayList<>();
    for (Class<?> controller : CONTROLLERS) {
      for (Method method : controller.getDeclaredMethods()) {
        if (isWriteEndpoint(method)) {
          writes.add(method);
        }
      }
    }
    return writes;
  }

  private static boolean isWriteEndpoint(Method method) {
    return method.isAnnotationPresent(PostMapping.class)
        || method.isAnnotationPresent(PutMapping.class)
        || method.isAnnotationPresent(DeleteMapping.class);
  }

  /** 失败信息里的可定位标识：重载方法（如 ScanController 的两个 create）会带参数类型区分。 */
  private static String describe(Method method) {
    StringBuilder params = new StringBuilder();
    for (Class<?> type : method.getParameterTypes()) {
      if (params.length() > 0) {
        params.append(", ");
      }
      params.append(type.getSimpleName());
    }
    return method.getDeclaringClass().getSimpleName()
        + "#"
        + method.getName()
        + "("
        + params
        + ")";
  }
}
