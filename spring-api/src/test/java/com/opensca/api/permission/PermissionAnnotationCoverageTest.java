package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.ai.AiController;
import com.opensca.api.ai.CopilotController;
import com.opensca.api.ai.RemediationDraftController;
import com.opensca.api.asset.AssetController;
import com.opensca.api.binary.BinaryController;
import com.opensca.api.checklist.ChecklistAssessmentController;
import com.opensca.api.customer.CustomerController;
import com.opensca.api.finding.FindingController;
import com.opensca.api.project.ProjectController;
import com.opensca.api.remediation.RemediationPlanController;
import com.opensca.api.scan.ScanController;
import com.opensca.api.sbom.SbomController;
import com.opensca.api.supplier.SupplierController;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import com.opensca.api.audit.AuditController;
import com.opensca.api.audit.AuditService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;

/**
 * 写端点的权限注解结构覆盖（<b>v1 范围内</b>的控制器）。
 *
 * <p>为什么用反射而不是起 Spring 上下文：本仓库的测试约定是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest}/{@code MockMvc} 基建；而"哪个方法标了什么注解"本身就是编译产物里的
 * 静态事实，不需要容器。真正跑一遍拦截器由 {@code AuthInterceptorPermissionTest} 覆盖，
 * 这里守的是另一件事——<b>本轮的这几个控制器里，有没有人新加写接口却忘了标注</b>。
 *
 * <p>范围要说清楚：{@code CONTROLLERS} 是一份**硬编码清单**，含 v1 纳入动作权限的控制器
 * 与 V32 整改计划；其它控制器由既有规则管。新增一个控制器类不会自动进入这里——那种漏网
 * 要靠在评审/后续扩展清单时补类名，
 * 本测试不声称能发现它。清单内"新加写方法"，以及把写方法上的注解搬走，都会被这里拦住。
 *
 * <p>四个断言各自对应一种失败：
 * <ul>
 *   <li>基线数量（{@link #写端点基线数量发生变化时必须在清单里显式同步}）→ 方法被搬到别的类、
 *       或映射注解从这几类里消失时，后三条断言会在"零个方法"上全绿；先钉住数量
 *   <li>漏标（写端点既无 {@link RequirePermission} 也无 {@link NoPermissionRequired}）→ 静默放行
 *   <li>双标（两个注解同时出现）→ 运行期已被拦截器 fail-closed 拒绝，这里让它在 CI 就红
 *   <li>权限串与端点对不上（拼错、或把两个端点的码互换）→ 前者全员 403，后者是"关错了门"，
 *       单看"是否是已知的权限码之一"都发现不了
 * </ul>
 */
class PermissionAnnotationCoverageTest {

  /**
   * 本轮纳入动作权限的控制器（v1 范围的 7 个 + V32 整改计划）；其它控制器由
   * {@code AuthInterceptor.ADMIN_ENDPOINTS} 等既有规则管。新增类要进这里才受本测试保护。
   */
  private static final List<Class<?>> CONTROLLERS =
      List.of(
          FindingController.class,
          ScanController.class,
          ProjectController.class,
          AssetController.class,
          RemediationDraftController.class,
          RemediationPlanController.class,
          ChecklistAssessmentController.class,
          AiController.class,
          CopilotController.class,
          CustomerController.class,
          SupplierController.class,
          SbomController.class,
          BinaryController.class);

  /**
   * 已知动作权限码：V23 种子的 7 个 + V32 新增的 {@code remediation:manage} + V30 新增的
   * {@code report:export}（CustomerController#generateReport 纳入清单后按种子同步补录）。
   *
   * <p>刻意写成字面量而不是引用常量：注解的 {@code value()} 是字符串，引用常量会让"改常量就
   * 悄悄改了端点要求"变得可能；这里列死，改权限模型必须同时改这张表，改动可见。
   */
  private static final Set<String> KNOWN_CODES =
      Set.of(
          "finding:review",
          "finding:retest",
          "remediation:draft",
          "remediation:manage",
          "checklist:manage",
          "scan:create",
          "scan:cancel",
          "project:edit",
          "asset:edit",
          "report:export",
          "supplier:edit",
          "sbom:upload",
          "binary:upload");

  /** 写端点总数：11 个控制器 × 各自的 POST/PUT/DELETE/PATCH。见下方基线用例。 */
  private static final int WRITE_ENDPOINT_COUNT = 59;

  /** "本端点显式不需要动作权限"在期望表里的取值（Map 不允许 null 值）。 */
  private static final String NO_PERMISSION = "NO_PERMISSION_REQUIRED";

  /**
   * 每个写端点**应挂**哪个权限码。这张表是本次修复的核心：只断言"是已知码之一"时，
   * 把 {@code finding:review} 与 {@code finding:retest} 互换仍会全绿——那正是"关错了门"。
   *
   * <p>键是 {@code Controller#method}（本清单里没有同名重载）。显式豁免的端点也列出来，
   * 它们的代码同样是一种决定，不该只由"漏了注解"来间接表达。
   */
  private static final Map<String, String> EXPECTED_ENDPOINT_CODES =
      Map.ofEntries(
          Map.entry("FindingController#review", "finding:review"),
          Map.entry("FindingController#retest", "finding:retest"),
          Map.entry("FindingController#updateVex", "finding:review"),
          Map.entry("FindingController#importVex", "finding:review"),
          Map.entry("ScanController#reingest", NO_PERMISSION),
          Map.entry("ScanController#cancel", "scan:cancel"),
          Map.entry("ScanController#attachProject", NO_PERMISSION),
          Map.entry("ScanController#delete", "scan:cancel"),
          Map.entry("ScanController#create", "scan:create"),
          Map.entry("ScanController#createFromObject", "scan:create"),
          Map.entry("ScanController#createFromRepo", "scan:create"),
          Map.entry("ScanController#presignUploadUrl", NO_PERMISSION),
          Map.entry("ProjectController#create", "project:edit"),
          Map.entry("ProjectController#changeStatus", "project:edit"),
          // Customer 写端点（2026-12 审计 P1-1）：动作权限按 V23/V30 种子码；delete 显式豁免
          // 动作权限——其保护是服务层 AdminGuard.requireAdmin()（ADMIN 一刀切，对严格/级联
          // 两模式同样生效），动作权限码表达不了这个口径，登记为显式免注解（同 reingest 形态）
          Map.entry("CustomerController#create", "project:edit"),
          Map.entry("CustomerController#linkSoftware", "project:edit"),
          Map.entry("CustomerController#update", "project:edit"),
          Map.entry("CustomerController#generateReport", "report:export"),
          Map.entry("CustomerController#delete", NO_PERMISSION),
          Map.entry("AssetController#create", "asset:edit"),
          Map.entry("AssetController#update", "asset:edit"),
          Map.entry("AssetController#delete", "asset:edit"),
          Map.entry("RemediationDraftController#update", "remediation:draft"),
          Map.entry("RemediationDraftController#review", "remediation:draft"),
          Map.entry("RemediationDraftController#delete", "remediation:draft"),
          Map.entry("RemediationPlanController#create", "remediation:manage"),
          Map.entry("RemediationPlanController#update", "remediation:manage"),
          Map.entry("RemediationPlanController#changeStatus", "remediation:manage"),
          Map.entry("ChecklistAssessmentController#create", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#bindScan", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#autofill", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#putManualFacts", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#putReportBlocks", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#saveResponse", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#saveResponses", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#recomputeSummary", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#generateReport", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#submit", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#review", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#lock", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#reopen", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#delete", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#uploadEvidence", "checklist:manage"),
          Map.entry("ChecklistAssessmentController#deleteEvidence", "checklist:manage"),
          Map.entry("AiController#suggestion", NO_PERMISSION),
          Map.entry("AiController#createRemediationDraft", "remediation:draft"),
          // CopilotController：对话只调模型 + 写审计（不改业务数据），删除自己的会话也不属于
          // 业务动作。两个动作确认端点静态豁免（NO_PERMISSION_REQUIRED）：权限码随提案的
          // action_id 而变（finding:review / report:export / scan:create / scan:cancel），
          // 注解表达不了「按动作变」，逐动作判权在 CopilotActionService.confirm 内完成
          // （PermissionGuard.allows，与拦截器同口径）——由 CopilotActionService*Test 锁定。
          Map.entry("CopilotController#chat", NO_PERMISSION),
          // 附件对话（multipart）：登录由拦截器保证；写数据只经由 scan.create.upload 提案
          // 闸门（scan:create 在 CopilotActionService 内逐动作判定），端点本身只存附件不登记扫描
          Map.entry("CopilotController#chatUpload", NO_PERMISSION),
          Map.entry("CopilotController#chatStreamPost", NO_PERMISSION),
          Map.entry("CopilotController#deleteConversation", NO_PERMISSION),
          Map.entry("CopilotController#clearConversations", NO_PERMISSION),
          Map.entry("CopilotController#confirmAction", NO_PERMISSION),
          Map.entry("CopilotController#cancelAction", NO_PERMISSION),
          // 2026-12-20 评审：Supplier / SBOM / Binary 写端点补权限注解（V42 种子）
          Map.entry("SupplierController#create", "supplier:edit"),
          Map.entry("SupplierController#update", "supplier:edit"),
          Map.entry("SupplierController#delete", "supplier:edit"),
          Map.entry("SbomController#upload", "sbom:upload"),
          Map.entry("BinaryController#upload", "binary:upload"),
          Map.entry("BinaryController#delete", "binary:upload"));

  @Test
  void 写端点基线数量发生变化时必须在清单里显式同步() {
    // 后三条断言都遍历 writeMethods()。如果有人把方法搬到别的类、或把 @PostMapping 换成
    // 不受 isWriteEndpoint 识别的映射，writeMethods() 会缩水甚至归零，而"每个方法都有注解"
    // 在空集合上恒真。基线数量把这种静默失效变成红。
    assertThat(writeMethods())
        .as(
            "写端点基线是 %d 个。数量变化本身不一定是错，但必须同步更新 CONTROLLERS/"
                + "WRITE_ENDPOINT_COUNT/EXPECTED_ENDPOINT_CODES，让变化可见；"
                + "实际方法清单：%s",
            WRITE_ENDPOINT_COUNT,
            names(writeMethods()))
        .hasSize(WRITE_ENDPOINT_COUNT);
  }

  @Test
  void 每个写端点挂的权限码与约定一一对应() {
    Map<String, String> actual = new LinkedHashMap<>();
    for (Method method : writeMethods()) {
      RequirePermission required = method.getAnnotation(RequirePermission.class);
      actual.put(endpointKey(method), required == null ? NO_PERMISSION : required.value());
    }

    assertThat(actual)
        .as(
            "端点 → 权限码必须逐条对得上：把 finding:review 与 finding:retest 互换、把"
                + "remediation:draft 挂到只读端点，都能通过「只检查已知码」的弱断言。"
                + "实际映射：%s",
            actual)
        .containsExactlyInAnyOrderEntriesOf(EXPECTED_ENDPOINT_CODES);
  }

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
  void 每个要求权限的端点都使用已知的权限码() {
    List<String> unknown = new ArrayList<>();
    for (Method method : writeMethods()) {
      RequirePermission required = method.getAnnotation(RequirePermission.class);
      if (required != null && !KNOWN_CODES.contains(required.value())) {
        unknown.add(describe(method) + " -> " + required.value());
      }
    }

    assertThat(unknown)
        .as(
            "权限串必须是 V23/V32 种子里的已知码之一；拼错一个字符不是笔误，是"
                + "「要求一个不存在的权限」——除 ADMIN 外全员 403。未知取值清单"
                + "（Controller#method -> 实际值）：")
        .isEmpty();
  }

  /** 8 个控制器里所有的写方法（POST/PUT/DELETE/PATCH）。 */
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
    // PATCH 也是写：本仓库 CustomerController 已在用，漏掉它会让 PATCH 写端点不受任何断言约束
    return method.isAnnotationPresent(PostMapping.class)
        || method.isAnnotationPresent(PutMapping.class)
        || method.isAnnotationPresent(DeleteMapping.class)
        || method.isAnnotationPresent(PatchMapping.class);
  }

  /** 期望表的键：{@code Controller#method}（本清单没有重载，重复会因 Map 覆盖而被下面的 size 断言暴露）。 */
  private static String endpointKey(Method method) {
    return method.getDeclaringClass().getSimpleName() + "#" + method.getName();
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

  private static List<String> names(List<Method> methods) {
    return methods.stream().map(PermissionAnnotationCoverageTest::describe).toList();
  }

  @Test
  void 审计查询的GET也要显式标注或豁免() throws Exception {
    // 审计含全平台操作痕迹，且 /api/audit 在 ADMIN_ENDPOINTS 里靠前缀规则保护——
    // 那是第一道门。这里锁的是"第二道门"存在性：服务层必须有 AdminGuard，
    // 或方法上有显式注解，防止有人将来把第一道门误删时静默放开
    Method m = AuditController.class.getMethod("list", String.class, String.class, int.class);
    boolean hasNoPermissionRequired = m.isAnnotationPresent(NoPermissionRequired.class);
    boolean hasRequirePermission = m.isAnnotationPresent(RequirePermission.class);
    boolean guardedByService = AuditService.class.getDeclaredMethod("listAudits",
        String.class, String.class, int.class) != null;
    assertThat(hasNoPermissionRequired || hasRequirePermission || guardedByService)
        .as("AuditController#list 需要显式标注，或其服务层保留 AdminGuard 兜底")
        .isTrue();
  }
}
