package com.opensca.api.project;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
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

  public record CreateProjectRequest(
      @NotBlank(message = "项目名称不能为空") String name,
      String code,
      String supplierName,
      String owner,
      String description,
      Long customerId) {}
}
