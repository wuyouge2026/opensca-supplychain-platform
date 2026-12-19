package com.opensca.api.project;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.LocalDate;
import java.util.Map;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 例外审批接口（2026-12-19 P2-b，V40）。
 *
 * <p>挂 {@code /api/projects/{projectId}/exceptions}：列表对所有可访问项目的登录用户开放
 * （与 GET /projects/stages 同一面）；创建与撤销是 <b>ADMIN 专属</b>——控制器先经
 * {@code project:edit} 拦截普通只读用户，服务层再用 {@code AdminGuard} 判管理员角色
 * （文档明确例外审批是管理员动作）。读写都按当前租户过滤，跨租户按不存在 404。
 */
@RestController
@RequestMapping("/api/projects/{projectId}/exceptions")
public class ProjectExceptionController {

  private final ProjectExceptionService exceptionService;

  public ProjectExceptionController(ProjectExceptionService exceptionService) {
    this.exceptionService = exceptionService;
  }

  /**
   * 例外列表（含已过期标记；到期复核在读路径惰性写回 + 审计 EXCEPTION_EXPIRED）。
   *
   * @param projectId 项目 ID（必须属于当前租户，否则 404）
   * @return {@code {projectId, projectName, items: [{id, projectId, findingId, riskLevel,
   *         reason, compensation, approver, validUntil, expired, status, createdBy, createdAt}]}}
   */
  @GetMapping
  public Map<String, Object> list(@PathVariable long projectId) {
    return exceptionService.list(projectId);
  }

  /**
   * 创建例外（ADMIN 专属）。
   *
   * @param projectId 项目 ID（必须属于当前租户）
   * @param request   发现关联（可空 = 项目级例外）/ 风险等级 / 原因 / 补偿措施 / 审批人 / 有效期
   * @return 创建后的例外行
   */
  @PostMapping
  @RequirePermission("project:edit")
  public Map<String, Object> create(
      @PathVariable long projectId,
      @Valid @RequestBody CreateRequest request) {
    return exceptionService.create(projectId, request.toServiceRequest());
  }

  /**
   * 撤销例外（ADMIN 专属；REVOKED 终态，重复撤销 409）。
   *
   * @return {@code {id, status: REVOKED}}
   */
  @PostMapping("/{exceptionId}/revoke")
  @RequirePermission("project:edit")
  public Map<String, Object> revoke(
      @PathVariable long projectId,
      @PathVariable long exceptionId) {
    return exceptionService.revoke(projectId, exceptionId);
  }

  /** 创建体（JSON；findingId 可空 = 项目级例外）。 */
  public record CreateRequest(
      Long findingId,
      @NotBlank(message = "风险等级不能为空") String riskLevel,
      @NotBlank(message = "例外原因不能为空") String reason,
      @NotBlank(message = "补偿措施不能为空") String compensation,
      @NotBlank(message = "审批人不能为空") String approver,
      @NotNull(message = "有效期不能为空")
      @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate validUntil) {

    /** 转服务层请求（字段一一对应；校验已在注解与服务层两道完成）。 */
    ProjectExceptionService.CreateRequest toServiceRequest() {
      return new ProjectExceptionService.CreateRequest(
          findingId, riskLevel, reason, compensation, approver, validUntil);
    }
  }
}
