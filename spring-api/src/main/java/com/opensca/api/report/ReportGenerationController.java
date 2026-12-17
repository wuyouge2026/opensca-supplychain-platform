package com.opensca.api.report;

import com.opensca.api.permission.RequirePermission;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 按项目生成标准报告端点：复用该项目最近一次已完成扫描的 {@code report.json}，
 * 由扫描服务渲染 html/json/pdf 后落对象存储并登记 report 行。
 *
 * <p>与 {@link ReportCompositeController}（{@code /composite} 综合报告）并列，
 * 互不影响；下载复用既有 {@code GET /api/reports/{id}/download}。
 *
 * <p>权限口径（2026-12-17 审计 P1）：生成端点挂 {@code report:export}。Copilot 的
 * report.generate 确认路径<b>不走本控制器</b>——{@code CopilotActionService.executeReport}
 * 直接调用 {@link ReportGenerationService}，其动作级判权（{@code report:export}）在
 * 提案闸门完成，因此本注解不影响 Copilot 路径。
 */
@RestController
@RequestMapping("/api/projects/{projectId}/reports")
public class ReportGenerationController {

  private final ReportGenerationService generationService;

  public ReportGenerationController(ReportGenerationService generationService) {
    this.generationService = generationService;
  }

  /**
   * 生成标准报告。
   *
   * @param projectId 项目 ID（当前租户）
   * @param request 请求格式列表（html/json/pdf）
   * @return {@code {projectId, scanTaskId, reports: [{id, name, format}], failures: [{format, reason}]}}
   */
  @PostMapping
  @RequirePermission("report:export")
  public Map<String, Object> generate(
      @PathVariable long projectId,
      @RequestBody(required = false) GenerateReportRequest request) {
    List<String> formats = request == null ? null : request.formats();
    return generationService.generate(projectId, formats);
  }

  /** 生成请求体：formats 至少一项；可用值 html / json / pdf（未知值由扫描服务给出 400 文案）。 */
  public record GenerateReportRequest(List<String> formats) {}
}
