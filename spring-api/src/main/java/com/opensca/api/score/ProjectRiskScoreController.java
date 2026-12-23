package com.opensca.api.score;

import com.opensca.api.permission.RequirePermission;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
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

  /** 显式记录一次项目评分快照（GET /risk-score 不再写库）。 */
  @PostMapping("/{projectId}/risk-score/snapshot")
  @RequirePermission("project:edit")
  public ProjectRiskScoreDto recordRiskScoreSnapshot(@PathVariable long projectId) {
    return projectRiskScoreService.recordProjectRiskScoreSnapshot(projectId);
  }

  /**
   * 项目评分历史趋势。
   *
   * <p>每次评分计算（{@link #riskScore}）在 {@code basis != NONE} 时会落一行快照（V29）；
   * 这里按 {@code computed_at DESC, id DESC} 回放。项目不存在/跨租户与评分端点同样返回
   * 404；尚无快照时返回空 {@code items}（新项目首次评分前趋势本来就是空的）。
   *
   * @param limit 返回条数上限，缺省 30、上限 200（超出按 200 夹取）
   */
  @GetMapping("/{projectId}/risk-score/history")
  public ProjectRiskScoreHistoryDto riskScoreHistory(
      @PathVariable long projectId,
      @RequestParam(required = false) Integer limit) {
    return projectRiskScoreService.getProjectRiskScoreHistory(projectId, limit);
  }
}
