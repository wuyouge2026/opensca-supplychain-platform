package com.opensca.api.project;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 项目七阶段编排接口（P1：数据门禁 + 回环标记，2026-12-18）。
 *
 * <p>读取对所有可访问项目的登录用户开放（与 GET /projects 同一面）；状态推进要求
 * {@code project:edit}（V23 已种子的既有权限点，不新增权限串）。读写都按当前租户过滤，
 * 跨租户按不存在 404。
 *
 * <p>P1 新增：COMPLETED 推进经数据门禁判定（未过 409，body 带全量失败规则）；
 * 列表响应的 COMPLETED 阶段 2/3/4 带只读 {@code reopened}/{@code reopenReason}
 * 回环标记。项目状态六态流转在 ProjectController。
 */
@RestController
@RequestMapping("/api/projects/{projectId}/stages")
public class ProjectStageController {

  private final ProjectStageService projectStageService;

  public ProjectStageController(ProjectStageService projectStageService) {
    this.projectStageService = projectStageService;
  }

  /**
   * 七阶段列表（含每阶段 dataSummary 与项目名）。
   *
   * <p>存量项目 0 行时惰性实例化（ensureStages），首次访问即补齐。
   *
   * @param projectId 项目 ID（必须属于当前租户，否则 404）
   * @return {@code {projectId, projectName, items:[{stageNo, stageKey, stageName, status,
   *         owner, note, startedAt, completedAt, dataSummary}]}}
   */
  @GetMapping
  public Map<String, Object> list(@PathVariable long projectId) {
    return projectStageService.listStages(projectId);
  }

  /**
   * 推进阶段状态（P0 最小状态机 + P1 数据门禁：PENDING→IN_PROGRESS→COMPLETED；
   * 任意→BLOCKED；BLOCKED→IN_PROGRESS；COMPLETED 终态；顺序门禁 + 阶段准出门禁）。
   *
   * <p>门禁 409 的留痕：推进事务因 {@code GateRejectedException} 回滚，note 标记与
   * 审计（{@code PROJECT_STAGE_GATE_REJECTED}）在 catch 里经
   * {@link ProjectStageService#recordGateRejection} 补记（独立调用）；留痕自身失败
   * 只记 warn，绝不把 409 变成 500。
   *
   * @param projectId 项目 ID（必须属于当前租户）
   * @param stageNo   阶段号 1..7
   * @param request   目标状态（必填）+ owner/note（可选，传值则覆盖）
   * @return 推进后的该阶段行（不含 dataSummary）
   */
  @PostMapping("/{stageNo}/status")
  @RequirePermission("project:edit")
  public Map<String, Object> changeStatus(
      @PathVariable long projectId,
      @PathVariable int stageNo,
      @Valid @RequestBody StatusChangeRequest request) {
    try {
      return projectStageService.changeStatus(projectId, stageNo, request);
    } catch (com.opensca.api.common.GateRejectedException rejected) {
      projectStageService.recordGateRejection(projectId, stageNo, rejected.failures());
      throw rejected;
    }
  }

  /**
   * 状态推进请求。
   *
   * @param status 目标状态 PENDING/IN_PROGRESS/COMPLETED/BLOCKED（大小写不敏感）
   * @param owner  负责人（可选；空白/null 保留原值）
   * @param note   备注（可选；空白/null 保留原值）
   */
  public record StatusChangeRequest(
      @NotBlank(message = "目标状态不能为空") String status,
      String owner,
      String note) {}
}
