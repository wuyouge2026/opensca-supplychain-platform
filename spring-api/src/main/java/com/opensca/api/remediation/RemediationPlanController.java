package com.opensca.api.remediation;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.LocalDate;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 整改计划接口（业务域，与 AI 草稿域 {@code /api/ai/remediation-drafts} 隔离）。
 *
 * <p>鉴权：{@code AuthInterceptor} 要求登录；读写均按当前租户过滤（跨租户按不存在 404）。
 * 写操作统一要求 {@code remediation:manage}——该权限点由 V32 迁移写入 permission 表并授予
 * ADMIN/USER，避免 fail-closed 的权限守卫因未知权限码拒绝所有用户。
 *
 * <p>为什么不提供 DELETE：整改计划是审计证据，软关闭通过状态机推进到 CLOSED；
 * 删除整行会让“当时怎么处置、谁验证关闭”不可追溯。
 */
@RestController
@RequestMapping("/api/remediation-plans")
public class RemediationPlanController {

  private final RemediationPlanService remediationPlanService;

  public RemediationPlanController(RemediationPlanService remediationPlanService) {
    this.remediationPlanService = remediationPlanService;
  }

  /**
   * 整改计划列表 + 管理计数。
   *
   * <p>{@code total}/{@code byStatus}/{@code overdue} 是租户+项目范围内的口径（不受
   * {@code status} 过滤影响，便于管理层看到全量分布）；{@code items} 才应用
   * {@code status}/{@code overdue} 过滤；{@code matched} 是本次过滤后的条数。
   *
   * @param projectId 可选：只看某个项目
   * @param status    可选：OPEN/IN_PROGRESS/DONE/VERIFIED/CLOSED（大小写不敏感）
   * @param overdue   可选：传 true 只看逾期计划
   */
  @GetMapping
  public Map<String, Object> list(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String status,
      @RequestParam(required = false) Boolean overdue) {
    return remediationPlanService.listPlans(projectId, status, overdue);
  }

  /** 新建整改计划（初始状态固定为 OPEN；请求体里若传 status 只能是 OPEN）。 */
  @PostMapping
  @RequirePermission("remediation:manage")
  public RemediationPlanDto create(@Valid @RequestBody CreateRemediationPlanRequest request) {
    return remediationPlanService.createPlan(request);
  }

  /** 编辑计划内容（title/strategy/owner/dueDate/measures）；不改状态与归属。 */
  @PutMapping("/{id}")
  @RequirePermission("remediation:manage")
  public RemediationPlanDto update(
      @PathVariable long id,
      @Valid @RequestBody UpdateRemediationPlanRequest request) {
    return remediationPlanService.updatePlan(id, request);
  }

  /** 推进状态（OPEN→IN_PROGRESS→DONE→VERIFIED→CLOSED；DONE→IN_PROGRESS 可打回）。 */
  @PostMapping("/{id}/status")
  @RequirePermission("remediation:manage")
  public RemediationPlanDto changeStatus(
      @PathVariable long id,
      @Valid @RequestBody StatusChangeRequest request) {
    return remediationPlanService.changeStatus(id, request);
  }

  /**
   * 新建请求。
   *
   * @param projectId  必填；必须属于当前租户
   * @param findingId  可选；若提供必须属于同一项目与租户
   * @param assetId    可选；若提供必须属于同一项目与租户
   * @param title      标题，必填，最长 500
   * @param strategy   MITIGATE/ACCEPT/TRANSFER/AVOID
   * @param owner      负责人，可选，最长 120
   * @param dueDate    计划完成日（ISO yyyy-MM-dd），可选
   * @param measures   防护/整改措施，可选
   * @param status     可选；只接受 OPEN（缺省即 OPEN），其余状态须走状态推进接口
   */
  public record CreateRemediationPlanRequest(
      Long projectId,
      Long findingId,
      Long assetId,
      @NotBlank(message = "整改计划标题不能为空") String title,
      @NotBlank(message = "整改策略不能为空") String strategy,
      String owner,
      LocalDate dueDate,
      String measures,
      String status) {}

  /**
   * 编辑请求（整条提交；不包含 projectId/findingId/assetId/status，归属与状态不可通过小修改篡改）。
   */
  public record UpdateRemediationPlanRequest(
      @NotBlank(message = "整改计划标题不能为空") String title,
      @NotBlank(message = "整改策略不能为空") String strategy,
      String owner,
      LocalDate dueDate,
      String measures) {}

  /**
   * 状态推进请求。
   *
   * @param status           目标状态（必填）
   * @param verificationNote 验证说明；进入 DONE/VERIFIED 时必须非空（可直接随请求提交）
   */
  public record StatusChangeRequest(
      @NotBlank(message = "目标状态不能为空") String status,
      String verificationNote) {}
}
