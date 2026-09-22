package com.opensca.api.checklist;

import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * 检查表模板接口（设计文档 §4.2；第 ① 段只交付解析与入库两个端点）。
 *
 * <p>鉴权由 {@code AuthInterceptor} 统一完成（本前缀不在放行名单内，因此所有端点都要求登录，
 * 且 {@code /api/**} 已挂拦截器，无需改注册配置）；<b>管理员限权在本模块内校验</b>
 * （{@link ChecklistTemplateService} 的 {@code requireAdmin}），刻意不动共享拦截器。
 *
 * <p>租户归属由服务层用 {@code TenantScope.requireTenantId()} 强制，所有 SQL 带 {@code tenant_id}。
 */
@RestController
@RequestMapping("/api/checklist/templates")
public class ChecklistTemplateController {

  private final ChecklistTemplateService templateService;

  public ChecklistTemplateController(ChecklistTemplateService templateService) {
    this.templateService = templateService;
  }

  /**
   * 模板列表（含最新版本）——供建评估作业时选版本。
   *
   * @return 每个模板一行：{templateId, code, name, domainLabel, status, latestVersion?}
   */
  @GetMapping
  public List<Map<String, Object>> listTemplates() {
    return templateService.listTemplates();
  }

  /**
   * 解析检查表并暂存原件（**不落库**）。
   *
   * @param file 检查表 docx（multipart 字段名 {@code file}）
   * @return 扫描服务的解析结果 + {@code objectKey}
   */
  @PostMapping(value = "/import/preview", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  public Map<String, Object> previewImport(@RequestPart("file") MultipartFile file) {
    return templateService.preview(file);
  }

  /**
   * 模板入库：建模板/版本（DRAFT）、落分组树与条款（含 {@code auto_rule_code}）。
   *
   * <p>幂等：同 {@code templateCode + checksum} 重复提交返回既有版本。
   *
   * @param request 载荷来自 {@code import/preview} 的返回
   * @return {@code {templateId, versionId, versionNo, itemCount, sectionCount, boundCount, idempotent}}
   */
  @PostMapping("/import/commit")
  public Map<String, Object> commitImport(@Valid @RequestBody ImportCommitRequest request) {
    return templateService.commit(request);
  }

  /**
   * 发布模板版本（DRAFT → RELEASED）。发布是建作业的前置条件（设计 §4.2）。
   *
   * @param versionId 版本 ID
   * @return {@code {versionId, status, itemCount}}
   */
  @PostMapping("/versions/{versionId}/release")
  public Map<String, Object> releaseVersion(@PathVariable long versionId) {
    return templateService.releaseVersion(versionId);
  }
}