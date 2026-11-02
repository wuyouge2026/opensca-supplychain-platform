package com.opensca.api.checklist;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import com.opensca.api.report.ReportService;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

/**
 * 检查表评估作业接口（设计 §4.3 的 P0 部分：建作业、绑扫描、自动回填、逐条查询）。
 *
 * <p>鉴权由 {@code AuthInterceptor} 统一完成（本前缀要求登录）；租户归属由服务层强制。
 * 这些动作是 **USER 级**（设计 §4.5），因此不进 {@code ADMIN_ACTIONS}；
 * 复核/锁定/重开/冲突豁免属 ADMIN 动作，随状态机切片补。
 *
 * <p>本切片尚未实现：填写（PUT/batch）、证据上传、提交/复核/锁定/重开、分页。
 */
@RestController
@RequestMapping("/api/checklist/assessments")
public class ChecklistAssessmentController {

  private final ChecklistAssessmentService assessmentService;
  private final ReportService reportService;

  public ChecklistAssessmentController(ChecklistAssessmentService assessmentService,
                                       ReportService reportService) {
    this.assessmentService = assessmentService;
    this.reportService = reportService;
  }

  /**
   * 创建作业。
   *
   * @param request 项目 + 已发布的模板版本 + 作业名 + 被评估方
   * @return {@code {assessmentId, status, itemTotal}}
   */
  @PostMapping
  public Map<String, Object> create(@Valid @RequestBody CreateAssessmentRequest request) {
    return assessmentService.create(request.scope(), request.projectId(), request.customerId(),
        request.templateVersionId(), request.name(), request.assessorOrg());
  }

  /**
   * 作业列表（含进度与冲突数）。
   *
   * @param projectId 可选项目过滤
   * @return 作业行列表
   */
  @GetMapping
  public List<Map<String, Object>> list(@RequestParam(required = false) Long projectId) {
    return assessmentService.list(projectId);
  }

  /**
   * 作业详情（含已绑定的扫描任务）。
   *
   * @param id 作业 ID
   * @return 作业头 + 绑定扫描
   */
  @GetMapping("/{id}")
  public Map<String, Object> get(@PathVariable long id) {
    return assessmentService.get(id);
  }

  /**
   * 绑定扫描任务（技术事实的基准）。
   *
   * @param id 作业 ID
   * @param request 扫描任务 ID + 是否为主扫描
   * @return {@code {assessmentId, scanTaskId, isPrimary}}
   */
  @PostMapping("/{id}/scans")
  public Map<String, Object> bindScan(@PathVariable long id,
                                      @Valid @RequestBody BindScanRequest request) {
    return assessmentService.bindScan(id, request.scanTaskId(),
        request.isPrimary() == null || request.isPrimary());
  }

  /**
   * 执行自动回填并落库（只写机器判定与生效值，不动人工判定）。
   *
   * @param id 作业 ID
   * @return {@code {filled, skippedCount, skippedSample[], effectiveChanges, autoRulesStatus}}
   */
  @PostMapping("/{id}/autofill")
  public Map<String, Object> autofill(@PathVariable long id) {
    return assessmentService.autofill(id);
  }

  /**
   * 读取该作业已确认的人工事实（未确认的键不出现，不是 false）。
   *
   * @param id 作业 ID
   * @return 已确认事实（键 → Boolean / List&lt;String&gt;）
   */
  @GetMapping("/{id}/manual-facts")
  public Map<String, Object> manualFacts(@PathVariable long id) {
    return assessmentService.manualFacts(id);
  }

  /**
   * 写入（或清除）人工确认事实：R7/R9/R10/R11 的判据平台查不到，只能由评估人确认。
   *
   * <p>值为 {@code null} 表示**清除该确认**（回到“未确认”），而不是存成 false。
   *
   * @param id 作业 ID
   * @param body 键限于五个布尔事实与 {@code eol_components}（**用事实键本身，不用驼峰**，
   *     与 Facts 契约同名，避免一个东西两个名字）；
   *     例：{@code {"external_registry_only": true, "audit_report_present": null}}
   * @return 更新后的完整确认集合
   */
  @PutMapping("/{id}/manual-facts")
  public Map<String, Object> putManualFacts(@PathVariable long id,
                                            @RequestBody Map<String, Object> body) {
    return assessmentService.putManualFacts(id, body);
  }

  /**
   * 读该作业已保存的报告章节数据（12 张无事实源的表的真值）。
   *
   * @param id 作业 ID
   * @return 根键 → 章节数据（没存过返回空对象）
   */
  @GetMapping("/{id}/report-blocks")
  public Map<String, Object> reportBlocks(@PathVariable long id) {
    return assessmentService.reportBlocks(id);
  }

  /**
   * 保存报告章节数据（整体覆盖；传空对象即清空）。
   *
   * @param id 作业 ID
   * @param body 根键 → 章节数据
   * @return 保存后的内容
   */
  @PutMapping("/{id}/report-blocks")
  public Map<String, Object> putReportBlocks(@PathVariable long id,
                                             @RequestBody Map<String, Object> body) {
    return assessmentService.putReportBlocks(id, body);
  }

  /**
   * 保存单条人工应答（填写），并当场重算生效判定与冲突。
   *
   * <p>留空 = 未评估（不会写成“不符合”）；生效值/冲突由扫描服务算。
   *
   * @param id 作业 ID
   * @param itemNo 条款号
   * @param request 判定（枚举名，可空）+ 情况说明 + 应答人
   * @return 该条的完整判定（含 machine/effective/conflict/score）
   */
  @PutMapping("/{id}/responses/{itemNo}")
  public Map<String, Object> saveResponse(@PathVariable long id, @PathVariable String itemNo,
                                          @Valid @RequestBody SaveResponseRequest request) {
    return assessmentService.saveResponse(id, itemNo, request.verdict(),
        request.situationNote(), request.responder());
  }

  /**
   * 批量保存人工应答（部分成功：个别失败不影响其余，原因逐条回传）。
   *
   * @param id 作业 ID
   * @param request 条目列表（单次 ≤ 200）
   * @return {@code {saved, failed:[{itemNo, reason}]}}
   */
  @PostMapping("/{id}/responses:batch")
  public Map<String, Object> saveResponses(@PathVariable long id,
                                           @Valid @RequestBody BatchResponseRequest request) {
    return assessmentService.saveResponses(id, request.items());
  }

  /**
   * 重算合成并落快照。
   *
   * @param id 作业 ID
   * @return 引擎返回的完整摘要（含模块得分/覆盖率/否决门/结论/材料缺口）
   */
  @PostMapping("/{id}/summary:recompute")
  public Map<String, Object> recomputeSummary(@PathVariable long id) {
    return assessmentService.recomputeSummary(id);
  }

  /**
   * 读合成快照（快照是报告口径的冻结结果；没有快照就明说“尚未合成”）。
   *
   * @param id 作业 ID
   * @return 快照（标量列 + persisted=true）
   */
  @GetMapping("/{id}/summary")
  public Map<String, Object> summary(@PathVariable long id) {
    return assessmentService.summarySnapshot(id);
  }

  /**
   * 材料缺口清单（实时算：它随填写进度变化，不承担报告口径）。
   *
   * @param id 作业 ID
   * @return 未评估/未提供材料的条款
   */
  @GetMapping("/{id}/missing-materials")
  public List<Map<String, Object>> missingMaterials(@PathVariable long id) {
    return assessmentService.missingMaterials(id);
  }

  /**
   * 生成检查表报告（docx 落对象存储 + 登记 report 行）。
   *
   * @param id 作业 ID
   * @param request 可选的章节数据（标准清单/产品清单/风险与处置/证据清单等）与报告参数
   * @return {@code {reportId, objectKey, sizeBytes}}
   */
  @PostMapping("/{id}/report")
  public Map<String, Object> generateReport(@PathVariable long id,
                                            @RequestBody(required = false) ReportRequest request) {
    ReportRequest body = request == null ? new ReportRequest(null, null) : request;
    return assessmentService.generateReport(id, body.blocks(), body.params());
  }

  /**
   * 下载该作业最近一次生成的报告（复用 {@code ReportService.openDownload}：流式 + 租户校验）。
   *
   * @param id 作业 ID
   * @return 报告流
   */
  @GetMapping("/{id}/report/download")
  public ResponseEntity<InputStreamResource> downloadReport(@PathVariable long id) {
    long reportId = assessmentService.latestReportId(id);
    ReportService.ReportDownload download = reportService.openDownload(reportId);
    String fileName = "checklist-report-" + id + ".docx";
    return ResponseEntity.ok()
        .contentType(download.mediaType())
        .contentLength(download.contentLength())
        .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment()
            .filename(fileName, java.nio.charset.StandardCharsets.UTF_8).build().toString())
        .body(download.resource());
  }

  /**
   * 报告生成请求。
   *
   * @param blocks 引擎无法推导的章节数据（缺省则引擎会 400 并列出缺哪些根键）
   * @param params 报告参数（编号/密级/日期/签署栏）
   */
  public record ReportRequest(Map<String, Object> blocks, Map<String, Object> params) {}

  /**
   * 单条填写请求。
   *
   * @param verdict 人工判定枚举名（CONFORM/PARTIAL/NON_CONFORM/NOT_ASSESSED/NOT_APPLICABLE）；
   *     **空 = 未评估**（不是“不符合”）
   * @param situationNote 情况说明
   * @param responder 应答人
   */
  public record SaveResponseRequest(String verdict, String situationNote, String responder) {}

  /**
   * 批量填写请求。
   *
   * @param items 每条 {@code {itemNo, verdict?, situationNote?, responder?}}
   */
  public record BatchResponseRequest(
      @NotEmpty List<Map<String, Object>> items) {}

  /**
   * 逐条应答（条款 + 人工/机器/生效判定 + 冲突标记）。
   *
   * @param id 作业 ID
   * @return 应答行列表（按检查表顺序）
   */
  @GetMapping("/{id}/responses")
  public List<Map<String, Object>> responses(@PathVariable long id) {
    return assessmentService.listResponses(id);
  }

  /**
   * 创建作业请求。
   *
   * @param projectId 项目 ID
   * @param templateVersionId 模板版本 ID（必须已发布）
   * @param name 作业名
   * @param assessorOrg 被评估方
   */
  public record CreateAssessmentRequest(
      String scope,
      Long projectId,
      Long customerId,
      @NotNull Long templateVersionId,
      String name,
      String assessorOrg) {}

  /**
   * 绑定扫描请求。
   *
   * @param scanTaskId 扫描任务 ID（必须属于本租户且属于该作业的项目）
   * @param isPrimary 是否设为主扫描（默认 true）
   */
  public record BindScanRequest(@NotNull Long scanTaskId, Boolean isPrimary) {}
}