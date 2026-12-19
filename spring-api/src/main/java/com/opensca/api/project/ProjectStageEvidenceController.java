package com.opensca.api.project;

import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * 跨阶段证据接口（2026-12-19 P2-a，V39）。
 *
 * <p>挂 {@code /api/projects/{projectId}/stages/{stageNo}/evidence}：读取对所有可访问项目
 * 的登录用户开放（与 GET /projects/stages 同一面）；手工上传要求 {@code project:edit}
 * （V23 已种子的既有权限点）；删除仅创建者或 ADMIN（服务层判定）。读写都按当前租户过滤，
 * 跨租户按不存在 404。
 */
@RestController
@RequestMapping("/api/projects/{projectId}/stages/{stageNo}/evidence")
public class ProjectStageEvidenceController {

  private final ProjectStageEvidenceService evidenceService;

  public ProjectStageEvidenceController(ProjectStageEvidenceService evidenceService) {
    this.evidenceService = evidenceService;
  }

  /**
   * 某阶段的证据列表（自动采集与手工登记都在这里，按登记时间倒序）。
   *
   * @param projectId 项目 ID（必须属于当前租户，否则 404）
   * @param stageNo   阶段号 1..7（越界 400）
   * @return {@code {projectId, stageNo, projectName, items: [{id, stageNo, evidenceType,
   *         fileOrLink, sha256, description, createdBy, createdAt}]}}
   */
  @GetMapping
  public Map<String, Object> list(@PathVariable long projectId, @PathVariable int stageNo) {
    return evidenceService.list(projectId, stageNo);
  }

  /**
   * 手工上传证据（multipart 文件；description 可选）。
   *
   * <p>2026-12-19 P3 修复：原实现把 multipart 与 JSON 链接放在同一个 @PostMapping 里，
   * 方法上同时带 @RequestBody(required=false) 时 Spring 会把 multipart/form-data 判成
   * 不支持的 Content-Type 返回 415（实测）。按 consumes 拆成两个映射后两条通道各自可用。
   *
   * @param projectId 项目 ID（必须属于当前租户）
   * @param stageNo   阶段号 1..7
   * @param file      multipart 文件（必填）
   * @param description 可选说明
   * @return 登记后的证据元数据
   */
  @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  @RequirePermission("project:edit")
  public Map<String, Object> addManualFile(
      @PathVariable long projectId,
      @PathVariable int stageNo,
      @RequestParam(value = "file", required = false) MultipartFile file,
      @RequestParam(value = "description", required = false) String description) {
    return evidenceService.addManual(projectId, stageNo, file, null, description);
  }

  /**
   * 手工登记链接型证据（JSON 体：link 必填，description 可选）。
   *
   * @param projectId 项目 ID（必须属于当前租户）
   * @param stageNo   阶段号 1..7
   * @param request   JSON 链接体
   * @return 登记后的证据元数据
   */
  @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
  @RequirePermission("project:edit")
  public Map<String, Object> addManualLink(
      @PathVariable long projectId,
      @PathVariable int stageNo,
      @Valid @RequestBody EvidenceLinkRequest request) {
    return evidenceService.addManual(
        projectId, stageNo, null, request.link(), request.description());
  }

  /**
   * 下载回读上传型证据（P3，2026-12-19）：从 MinIO 流式返回，附件文件名取对象键尾段，
   * {@code Content-Type: application/octet-stream}；链接型证据 400，跨租户/不存在/对象缺失 404。
   * 审计 {@code STAGE_EVIDENCE_DOWNLOADED}（best-effort，只记 metadata）。
   *
   * @return 上传型证据文件流（attachment）
   */
  @GetMapping("/{evidenceId}/download")
  public ResponseEntity<InputStreamResource> download(
      @PathVariable long projectId,
      @PathVariable int stageNo,
      @PathVariable long evidenceId) {
    ProjectStageEvidenceService.EvidenceDownload download =
        evidenceService.openDownload(projectId, stageNo, evidenceId);
    return ResponseEntity.ok()
        .contentType(download.mediaType())
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment()
                .filename(download.fileName(), StandardCharsets.UTF_8)
                .build().toString())
        .body(download.resource());
  }

  /**
   * 删除证据（仅创建者或 ADMIN；审计 {@code STAGE_EVIDENCE_DELETED}）。
   *
   * @return {@code {evidenceId, deleted: true}}
   */
  @DeleteMapping("/{evidenceId}")
  @RequirePermission("project:edit")
  public Map<String, Object> delete(
      @PathVariable long projectId,
      @PathVariable int stageNo,
      @PathVariable long evidenceId) {
    return evidenceService.delete(projectId, stageNo, evidenceId);
  }

  /** JSON 链接登记体（multipart 的另一路；link 必填，description 可选）。 */
  public record EvidenceLinkRequest(
      @NotBlank(message = "链接不能为空") String link,
      String description) {}
}
