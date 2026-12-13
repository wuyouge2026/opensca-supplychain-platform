package com.opensca.api.ai;

import com.opensca.api.permission.RequirePermission;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * AI 修复建议草稿接口（**草稿域**，与业务域物理隔离）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成（本前缀不在放行名单内，因此全部端点都要求登录）；
 * 归属隔离、状态机与"零业务回写"约束见 {@link RemediationDraftService}。
 *
 * <p><b>生成入口不在本类</b>：它是一个"针对某个 finding"的动作，挂在
 * {@code POST /api/ai/findings/{findingId}/remediation-drafts}（见 {@link AiController}）。
 * 审核动作**不会**调用 {@code POST /findings/{id}/review}——那会把"认可一段 AI 文本"
 * 误记成风险事实（设计文档 §2 红线）。
 */
@RestController
@RequestMapping("/api/ai/remediation-drafts")
public class RemediationDraftController {

  private final RemediationDraftService draftService;

  public RemediationDraftController(RemediationDraftService draftService) {
    this.draftService = draftService;
  }

  /**
   * 功能与可用性状态（前端据此决定是否渲染入口）。
   *
   * @return {@code enabled|llmAvailable|available|maxContentChars}
   */
  @GetMapping("/status")
  public Map<String, Object> status() {
    return draftService.status();
  }

  /**
   * 我的草稿箱（仅本人；按更新时间倒序）。
   *
   * @param status 可选状态过滤（DRAFT/APPROVED/REJECTED/SUPERSEDED）
   * @param limit 返回条数（1~100，默认 30）
   * @return {@code {items: [...]}}（列表项**不含正文**）
   */
  @GetMapping
  public Map<String, Object> list(
      @RequestParam(name = "status", required = false) String status,
      @RequestParam(name = "limit", required = false) Integer limit) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("items", draftService.listDrafts(status, limit));
    return body;
  }

  /**
   * 草稿详情（含正文，仅本人可见）。
   *
   * @throws com.opensca.api.common.NotFoundException 越权或不存在（统一 404）
   */
  @GetMapping("/{id}")
  public Map<String, Object> detail(@PathVariable("id") long id) {
    return draftService.getDraft(id);
  }

  /**
   * 人工修正草稿正文（只有 DRAFT 状态可改；改后标记为已人工修改）。
   */
  @PutMapping("/{id}")
  @RequirePermission("remediation:draft")
  public Map<String, Object> update(
      @PathVariable("id") long id, @RequestBody UpdateDraftRequest request) {
    return draftService.updateContent(id, request.content());
  }

  /**
   * 人工审核（认可/驳回）。**只改草稿自身状态，不回写任何业务数据。**
   */
  @PostMapping("/{id}/review")
  @RequirePermission("remediation:draft")
  public Map<String, Object> review(
      @PathVariable("id") long id, @RequestBody ReviewDraftRequest request) {
    return draftService.review(id, request.decision(), request.comment());
  }

  /** 删除草稿（仅本人；任何状态都可删）。 */
  @DeleteMapping("/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @RequirePermission("remediation:draft")
  public void delete(@PathVariable("id") long id) {
    draftService.deleteDraft(id);
  }

  /** 编辑正文请求体。 */
  public record UpdateDraftRequest(String content) {}

  /** 审核请求体：{@code decision} 取 {@code APPROVE} 或 {@code REJECT}。 */
  public record ReviewDraftRequest(String decision, String comment) {}
}
