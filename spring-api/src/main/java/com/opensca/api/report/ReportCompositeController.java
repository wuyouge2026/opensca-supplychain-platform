package com.opensca.api.report;

import com.opensca.api.audit.AuditService;
import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.util.Map;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 综合报告端点：按项目 + 检测表评估作业生成《软件供应链安全风险评估报告（综合）》。
 *
 * <p>口径（技术评分/检测表计分/docx 渲染）在扫描服务侧（CON-1）；本控制器只做
 * 参数校验与编排。下载复用既有 {@code GET /api/reports/{id}/download}（attachment 策略
 * 见决策记录 export-attachment-policy-2026-09-24），不再另开下载端点。
 *
 * <p>权限口径（2026-12-17 审计 P1）：生成端点挂 {@code report:export}。Copilot 的
 * composite 提案确认同样经 {@code CopilotActionService.executeReport} 直调服务层，
 * 不受本注解影响（动作级判权已在提案闸门完成）。
 */
@RestController
@RequestMapping("/api/projects/{projectId}/reports")
public class ReportCompositeController {

  private final ReportCompositeService compositeService;

  public ReportCompositeController(ReportCompositeService compositeService) {
    this.compositeService = compositeService;
  }

  /**
   * 生成综合报告。
   *
   * @param projectId 项目 ID（当前租户）
   * @param request 评估作业 ID + 可选报告参数（编号/密级/日期/签署栏）
   * @return {@code {reportId, objectKey, sizeBytes}}
   */
  @PostMapping("/composite")
  @RequirePermission("report:export")
  public Map<String, Object> generate(@PathVariable long projectId,
                                      @Valid @RequestBody CompositeReportRequest request) {
    return compositeService.generate(projectId, request.assessmentId(), request.params());
  }

  /** 生成请求体：作业必选；params 可选（缺省自动生成编号与评估日期）。 */
  public record CompositeReportRequest(
      @NotNull Long assessmentId,
      Map<String, Object> params) {}
}
