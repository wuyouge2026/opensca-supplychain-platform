package com.opensca.api.ai;

import java.util.Map;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * AI 分析接口（单一前门架构）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 统一完成；租户归属判定与对扫描服务的内部调用
 * 见 {@link AiService} 与 {@link RemediationDraftService}。
 */
@RestController
@RequestMapping("/api/ai")
public class AiController {

  private final AiService aiService;
  private final RemediationDraftService remediationDraftService;

  public AiController(AiService aiService, RemediationDraftService remediationDraftService) {
    this.aiService = aiService;
    this.remediationDraftService = remediationDraftService;
  }

  /**
   * 对指定风险发现给出 AI 误报分析建议（**只算不存**，刷新即丢）。
   *
   * @param findingId 风险发现 id（本服务侧）
   * @return 含 suggestion 的分析结果
   */
  @PostMapping("/findings/{findingId}/suggestion")
  public Map<String, Object> suggestion(@PathVariable long findingId) {
    return aiService.suggestForFinding(findingId);
  }

  /**
   * 针对指定风险发现生成「修复建议草稿」。
   *
   * <p>与 {@code /suggestion}（误报判定）是**两个不同能力**：这里产出"该怎么修"，
   * 并落库为草稿供人工审核；审核不会回写任何业务数据。
   *
   * @param findingId 风险发现 id（经租户过滤，越权/不存在 → 404）
   * @return 新建草稿详情
   */
  @PostMapping("/findings/{findingId}/remediation-drafts")
  public Map<String, Object> createRemediationDraft(@PathVariable long findingId) {
    return remediationDraftService.createDraft(findingId);
  }
}
