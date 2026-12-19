package com.opensca.api.project;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/projects")
public class ProjectController {
  private final ProjectService projectService;

  public ProjectController(ProjectService projectService) {
    this.projectService = projectService;
  }

  @GetMapping
  public List<ProjectDto> list(@RequestParam(required = false) Long customerId) {
    return projectService.listProjects(customerId);
  }

  @GetMapping("/{id}")
  public ProjectDto get(@PathVariable long id) {
    return projectService.getProject(id);
  }

  @PostMapping
  @RequirePermission("project:edit")
  public ProjectDto create(@Valid @RequestBody CreateProjectRequest request) {
    return projectService.createProject(request);
  }

  /**
   * 项目状态六态流转（P1，2026-12-18）：{@code POST /api/projects/{id}/status}。
   *
   * <p>矩阵见 {@link ProjectService#changeProjectStatus} 的 javadoc（DRAFT→ACTIVE；
   * ACTIVE⇄PENDING_FIX；ACTIVE/PENDING_FIX→PENDING_VERIFY→CLOSED_LOOP→ARCHIVED→ACTIVE）。
   * 非法跃迁 409（列出允许目标）；非法状态名 400。要求 {@code project:edit}；
   * 审计 {@code PROJECT_STATUS_CHANGED}（from/to/reason）。前端创建项目后调本端点
   * 把 DRAFT 激活为 ACTIVE（创建端点写 status='DRAFT'）。
   *
   * @param request {@code {status, reason?}}
   * @return {@code {projectId, from, to, reason}}
   */
  @PostMapping("/{id}/status")
  @RequirePermission("project:edit")
  public Map<String, Object> changeStatus(
      @PathVariable long id,
      @Valid @RequestBody ProjectStatusChangeRequest request) {
    return projectService.changeProjectStatus(id, request);
  }

  /** 项目状态流转请求：目标状态（必填）+ 可选原因（审计留痕）。 */
  public record ProjectStatusChangeRequest(
      @NotBlank(message = "目标状态不能为空") String status,
      String reason) {}

  public record CreateProjectRequest(
      @NotBlank(message = "项目名称不能为空") String name,
      String code,
      String supplierName,
      String owner,
      String description,
      Long customerId) {}
}
