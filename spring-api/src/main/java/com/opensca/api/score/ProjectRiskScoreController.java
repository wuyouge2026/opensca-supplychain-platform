package com.opensca.api.score;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 统一项目风险评分端点。
 *
 * <p>租户归属与不存在性由 {@link ProjectRiskScoreService} 统一校验（跨租户与不存在返回
 * 同一个 404/NotFoundException）。权限沿用项目读取的登录态校验，不额外加写权限。
 */
@RestController
@RequestMapping("/api/projects")
public class ProjectRiskScoreController {

  private final ProjectRiskScoreService projectRiskScoreService;

  public ProjectRiskScoreController(ProjectRiskScoreService projectRiskScoreService) {
    this.projectRiskScoreService = projectRiskScoreService;
  }

  /**
   * 取项目的统一风险评分（一个项目 = 一个总分 + 等级 + 分解）。
   *
   * @param projectId 项目 ID
   * @return 统一风险评分
   */
  @GetMapping("/{projectId}/risk-score")
  public ProjectRiskScoreDto riskScore(@PathVariable long projectId) {
    return projectRiskScoreService.getProjectRiskScore(projectId);
  }
}
