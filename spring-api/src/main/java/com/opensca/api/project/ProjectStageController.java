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
 * 项目七阶段编排接口（P0 骨架，2026-12-18）。
 *
 * <p>读取对所有可访问项目的登录用户开放（与 GET /projects 同一面）；状态推进要求
 * {@code project:edit}（V23 已种子的既有权限点，不新增权限串）。读写都按当前租户过滤，
 * 跨租户按不存在 404。
 *
 * <p>阶段门禁自动判定（准入/准出数据驱动）与六态流转是 P1——本控制器只暴露
 * P0 的实例化读取与最小状态推进。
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
   * 推进阶段状态（P0 最小状态机：PENDING→IN_PROGRESS→COMPLETED；任意→BLOCKED；
   * BLOCKED→IN_PROGRESS；COMPLETED 终态；顺序门禁骨架——前序未全部 COMPLETED 时 409）。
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
    return projectStageService.changeStatus(projectId, stageNo, request);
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
