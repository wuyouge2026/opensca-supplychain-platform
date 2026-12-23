package com.opensca.api.scan;

import com.opensca.api.permission.NoPermissionRequired;
import com.opensca.api.permission.RequirePermission;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/scans")
public class ScanController {
  private final ScanService scanService;
  private final ScanArchiveService scanArchiveService;

  public ScanController(ScanService scanService, ScanArchiveService scanArchiveService) {
    this.scanService = scanService;
    this.scanArchiveService = scanArchiveService;
  }

  /**
   * 任务列表；带 {@code limit} 时按页切片（{@code offset} 默认 0）。
   *
   * <p>返回体仍是数组，保持既有前端/集成兼容；调用方用"返回条数是否等于 limit"
   * 判断是否还有下一页。不传 limit 时行为与历史一致（整表）。
   */
  @GetMapping
  public List<ScanTaskDto> list(
      @RequestParam(required = false) Integer limit,
      @RequestParam(required = false) Integer offset) {
    return scanService.listTasks(limit, offset);
  }

  /**
   * 重放历史任务的明细入库（运维用，仅 ADMIN，仅 COMPLETED）。
   *
   * <p>用于把修复前入库不完整的任务按 report.json 重新入一次（同一段入库代码），
   * 返回本次写入/改挂的风险条数。
   *
   * <p>重放为运维入口，动作权限不适用（{@code @NoPermissionRequired} 显式豁免并登记于
   * {@code PermissionAnnotationCoverageTest}），服务层 {@code AdminGuard} 兜底（仅 ADMIN）。
   */
  @PostMapping("/{id}/reingest")
  @NoPermissionRequired
  public java.util.Map<String, Object> reingest(@PathVariable long id) {
    int ingested = scanService.reingestFindings(id);
    return java.util.Map.of("id", id, "ingested", ingested);
  }

  @GetMapping("/{id}")
  public ScanTaskDto get(@PathVariable long id) {
    return scanService.getTask(id);
  }

  /**
   * 「选择已上传制品」（方案 A）：最近上传过的制品列表，供前端免重复上传直接再次扫描。
   *
   * <p>权限与任务列表一致（登录 + 租户过滤在 service 层，无专用动作码——读端点不消耗
   * scan:create）。对象可能已被存储回收：不在列表阶段校验存在性（N 次 statObject），
   * 而在创建任务时拦截并返回可读 400；前端据此清除选中回到重新上传。
   */
  @GetMapping("/recent-uploads")
  public java.util.Map<String, Object> recentUploads(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String q) {
    return java.util.Map.of("items", scanService.recentUploads(projectId, q));
  }

  @PostMapping("/{id}/cancel")
  @RequirePermission("scan:cancel")
  public ScanTaskDto cancel(@PathVariable long id) {
    return scanService.cancelTask(id);
  }

  /**
   * 事后归档（R4，仅 ADMIN）：把无项目的已完成任务挂到指定项目，并补跑资产同步。
   *
   * <p>用于修复历史数据（扫描创建不带 projectId 的缺陷遗留）；已关联项目的任务
   * 会收到 409。返回补挂的 finding 条数与同步的资产条数。
   *
   * <p>事后归档为运维入口，动作权限不适用（{@code @NoPermissionRequired} 显式豁免并登记于
   * {@code PermissionAnnotationCoverageTest}），服务层 {@code AdminGuard} 兜底（仅 ADMIN）。
   */
  @PostMapping("/{id}/attach-project")
  @NoPermissionRequired
  public java.util.Map<String, Object> attachProject(
      @PathVariable long id,
      @RequestParam("projectId") long projectId) {
    return scanArchiveService.attachProject(id, projectId);
  }

  /**
   * 删除扫描任务（仅终态：COMPLETED/FAILED/CANCELLED）。
   * 运行中/排队中任务会收到 409，请先取消；子记录（findings/reports/sbom 等）随主记录一起删除。
   *
   * <p>权限复用 {@code scan:cancel}：7 个权限码里没有删除专用项。**这个映射不是"保守方向"，
   * 而是明确放宽**——持有「取消扫描」的人因此也获得「删除扫描」：取消只是让任务停下来，
   * 删除会连同 findings/reports/sbom 等子记录一起物理删除，是更重的动作。之所以接受这个代价：
   * 删除只允许终态任务（运行中先取消），且目前不存在「能取消但不能删除」的调用方；
   * 一旦出现只该取消、不该删除的角色，必须新增独立的 {@code scan:delete} 权限码，而不是继续借用。
   */
  @org.springframework.web.bind.annotation.DeleteMapping("/{id}")
  @RequirePermission("scan:cancel")
  public java.util.Map<String, Object> delete(@PathVariable long id) {
    scanService.deleteTask(id);
    return java.util.Map.of("deleted", true, "id", id);
  }

  /**
   * 创建扫描任务（multipart：上传制品）。
   *
   * <p><b>引擎勾选：{@code enabledEngines} 用重复参数传递</b>（
   * {@code enabledEngines=trivy&enabledEngines=semgrep}）——这是本接口的规范形态；
   * 单个值里带逗号（{@code enabledEngines=trivy,semgrep}）也会被拆开兼容，但不要依赖它。
   * 不传 = 全部引擎按现有逻辑跑（老调用方零改动）。空列表或未知引擎名直接 400 并列出
   * 合法值（见 {@link ScanEngines}），不静默忽略。
   *
   * @throws IllegalArgumentException 引擎勾选为空或含未知引擎名（由全局异常处理转 400）
   */
  @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  @RequirePermission("scan:create")
  public ScanTaskDto create(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) String projectName,
      @RequestParam(required = false, defaultValue = "json,html,cyclonedx") String formats,
      @RequestParam(required = false, defaultValue = "default") String reportTemplate,
      @RequestParam(required = false, defaultValue = "false") boolean enableAi,
      @RequestParam(required = false, defaultValue = "false") boolean enableCicdCheck,
      @RequestParam(required = false, defaultValue = "true") boolean enableCnVuln,
      @RequestParam(required = false, defaultValue = "true") boolean enableMalicious,
      @RequestParam(required = false, defaultValue = "true") boolean enableSourceRisk,
      @RequestParam(required = false, defaultValue = "true") boolean enableVersionPolicy,
      @RequestParam(required = false, defaultValue = "true") boolean enableLicenseCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableSecretScan,
      @RequestParam(required = false, defaultValue = "false") boolean enableProvenanceCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableCodeClone,
      @RequestParam(required = false, defaultValue = "false") boolean enableContainerCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableLifecycleCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableActivityCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableMisconfigCheck,
      @RequestParam(required = false, defaultValue = "false") boolean enableSummary,
      @RequestParam(required = false, defaultValue = "false") boolean enableCompliance,
      @RequestParam(required = false, defaultValue = "") String dastUrl,
      @RequestParam(required = false, defaultValue = "") String dastPath,
      @RequestParam(required = false, defaultValue = "false") boolean enableIast,
      @RequestParam(required = false, defaultValue = "") String iastPath,
      @RequestParam(required = false, defaultValue = "") String iastReportPath,
      @RequestParam(required = false, defaultValue = "false") boolean enableFuzzing,
      @RequestParam(required = false, defaultValue = "") String fuzzingPath,
      @RequestParam(required = false, defaultValue = "") String fuzzingCorpusPath,
      @RequestParam(required = false, defaultValue = "") String customRulesPath,
      @RequestParam(required = false, defaultValue = "all") String scanScope,
      @RequestParam(required = false) List<String> enabledEngines,
      @RequestPart("file") MultipartFile file) {
    return scanService.createTask(new CreateScanRequest(
        projectId,
        projectName,
        formats,
        reportTemplate,
        enableAi,
        ScanEngines.normalize(enabledEngines),
        new ScanFlags(
            enableCnVuln,
            enableMalicious,
            enableSourceRisk,
            enableVersionPolicy,
            enableLicenseCheck,
            enableSecretScan,
            enableProvenanceCheck,
            enableCodeClone,
            enableContainerCheck,
            enableLifecycleCheck,
            enableActivityCheck,
            enableCicdCheck,
            enableMisconfigCheck,
            enableSummary,
            enableCompliance),
        customRulesPath,
        dastUrl,
        dastPath,
        enableIast,
        iastPath,
        iastReportPath,
        enableFuzzing,
        fuzzingPath,
        fuzzingCorpusPath,
        scanScope,
        file));
  }

  /**
   * 创建扫描任务（JSON：已直传对象存证）。
   *
   * <p>{@code enabledEngines} 在 JSON 体里是字符串数组；同样是"不传 = 全部引擎"。
   * 非法值在进入 Service 前就抛 {@link IllegalArgumentException}（→ 400 可读文案），
   * 避免带着坏参数落一条 FAILED 任务。
   */
  @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
  @RequirePermission("scan:create")
  public ScanTaskDto createFromObject(@Valid @org.springframework.web.bind.annotation.RequestBody CreateObjectScanRequest request) {
    // 只做校验：非法引擎名在这里就变成 400，规范化统一在 ScanService 做一次
    ScanEngines.normalize(request.enabledEngines());
    return scanService.createObjectTask(request);
  }

  /**
   * 按仓库创建扫描：CI/PR 触发的场景，平台本地没有制品。
   *
   * <p>平台不拿代码，只下仓库地址；扫描器 clone 后走与手动扫描完全相同的流程（含回调），
   * 这样 findings 才能进平台库并参与风险中心/报告/门禁/复测。
   * 仓库地址仍受扫描器侧 SSRF 护栏与白名单约束（内网仓库需在扫描器侧放行）。
   */
  @PostMapping(value = "/repo", consumes = MediaType.APPLICATION_JSON_VALUE)
  @RequirePermission("scan:create")
  public ScanTaskDto createFromRepo(
      @Valid @org.springframework.web.bind.annotation.RequestBody CreateRepoScanRequest request) {
    ScanEngines.normalize(request.enabledEngines());
    return scanService.createRepoTask(request);
  }

  /**
   * A-04：大文件直传第一步——签发 MinIO 预签名 PUT URL。
   * 浏览器拿到 URL 后 PUT 直传对象存储（不经过 nginx/Spring），
   * 完成后调 {@code POST /api/scans}（JSON 体，inputObjectKey）登记任务。
   *
   * <p>预签名签发是上传通道的辅助步骤，动作权限不适用（{@code @NoPermissionRequired} 显式豁免
   * 并登记于 {@code PermissionAnnotationCoverageTest}）；本端点只签发 URL 不改数据，真正的
   * 授权闸门在任务登记端点 POST /api/scans（{@code scan:create}）。
   */
  @PostMapping("/upload-url")
  @NoPermissionRequired
  public java.util.Map<String, String> presignUploadUrl(
      @org.springframework.web.bind.annotation.RequestParam String fileName) {
    return scanService.presignUploadUrl(fileName);
  }

  public record CreateScanRequest(
      Long projectId,
      String projectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      List<String> enabledEngines,
      ScanFlags flags,
      /**
       * 自定义规则目录（2026-12-17 断链修复）：multipart 入口此前没有这个参数，
       * 前端提交的值在绑定层被丢弃。缺省 "" = 仅内置规则与 RuleHub 分发的规则库。
       */
      String customRulesPath,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      String scanScope,
      MultipartFile file) {

    /** 兼容旧调用方（未暴露动态测试/扫描范围字段时的 8 参形态）。 */
    public CreateScanRequest(
        Long projectId,
        String projectName,
        String formats,
        String reportTemplate,
        boolean enableAi,
        List<String> enabledEngines,
        ScanFlags flags,
        MultipartFile file) {
      this(projectId, projectName, formats, reportTemplate, enableAi, enabledEngines, flags,
          "", "", "", false, "", "", false, "", "", "all", file);
    }

    /** 兼容既有调用方/单测（17 参形态：无 customRulesPath）。 */
    public CreateScanRequest(
        Long projectId,
        String projectName,
        String formats,
        String reportTemplate,
        boolean enableAi,
        List<String> enabledEngines,
        ScanFlags flags,
        String dastUrl,
        String dastPath,
        boolean enableIast,
        String iastPath,
        String iastReportPath,
        boolean enableFuzzing,
        String fuzzingPath,
        String fuzzingCorpusPath,
        String scanScope,
        MultipartFile file) {
      this(projectId, projectName, formats, reportTemplate, enableAi, enabledEngines, flags,
          "", dastUrl, dastPath, enableIast, iastPath, iastReportPath, enableFuzzing,
          fuzzingPath, fuzzingCorpusPath, scanScope, file);
    }
  }

  public record CreateObjectScanRequest(
      Long projectId,
      String projectName,
      @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
      String sourceObjectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      List<String> enabledEngines,
      ScanFlags flags,
      /**
       * 自定义规则目录（2026-12-17 断链修复）：JSON 体此前发的 {@code custom_rules_path}
       * 没有后端字段接住（camelCase 是本 record 族的既有命名风格）。缺省 "" = 仅内置规则。
       */
      String customRulesPath,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      String scanScope) {

    /** 兼容既有调用方/单测（9 参形态）。 */
    public CreateObjectScanRequest(
        Long projectId,
        String projectName,
        @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
        String sourceObjectName,
        String formats,
        String reportTemplate,
        boolean enableAi,
        List<String> enabledEngines,
        ScanFlags flags) {
      this(projectId, projectName, inputObjectKey, sourceObjectName, formats, reportTemplate,
          enableAi, enabledEngines, flags, "", "", "", false, "", "", false, "", "", "all");
    }

    /** 兼容既有调用方/单测（10 参形态：仅追加 customRulesPath）。 */
    public CreateObjectScanRequest(
        Long projectId,
        String projectName,
        @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
        String sourceObjectName,
        String formats,
        String reportTemplate,
        boolean enableAi,
        List<String> enabledEngines,
        ScanFlags flags,
        String customRulesPath) {
      this(projectId, projectName, inputObjectKey, sourceObjectName, formats, reportTemplate,
          enableAi, enabledEngines, flags, customRulesPath, "", "", false, "", "",
          false, "", "", "all");
    }

    /** 兼容既有调用方/单测（18 参形态：无 customRulesPath）。 */
    public CreateObjectScanRequest(
        Long projectId,
        String projectName,
        @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
        String sourceObjectName,
        String formats,
        String reportTemplate,
        boolean enableAi,
        List<String> enabledEngines,
        ScanFlags flags,
        String dastUrl,
        String dastPath,
        boolean enableIast,
        String iastPath,
        String iastReportPath,
        boolean enableFuzzing,
        String fuzzingPath,
        String fuzzingCorpusPath,
        String scanScope) {
      this(projectId, projectName, inputObjectKey, sourceObjectName, formats, reportTemplate,
          enableAi, enabledEngines, flags, "", dastUrl, dastPath, enableIast, iastPath,
          iastReportPath, enableFuzzing, fuzzingPath, fuzzingCorpusPath, scanScope);
    }
  }

  /** 按代码仓库创建扫描（CI/PR 触发；平台不拿代码，由扫描器 clone 后照常回调平台）。 */
  public record CreateRepoScanRequest(
      Long projectId,
      String projectName,
      @NotBlank(message = "repoUrl 不能为空") String repoUrl,
      String repoBranch,
      String formats,
      String reportTemplate,
      boolean enableAi,
      List<String> enabledEngines,
      ScanFlags flags,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      String scanScope,
      /**
       * 是否标为“预览”（PR 分支的扫描）：true 时不计入风险统计与列表（口径 3，决定 7）。
       * 为 null 视为 false（向后兼容：不传就不改变现有行为）。
       */
      Boolean preview) {}

  /**
   * 单次扫描的开关集合（规则级 + 引擎级）。
   *
   * <p>为什么要单独分组：这些开关以前在 ScannerTaskRequest 里被写死（规则级恒为 true），
   * 前端点了也不生效；两个创建接口又各需要一份，散着写会再次出现「UI 有开关、后端没字段」。
   * 集中成一个 record 后，新增开关只需改一处加调用点。
   *
   * <p>默认值定在接口层（HTTP 参数默认值），这里不设默认，避免两处默认值不一致。
   */
  public record ScanFlags(
      boolean cnVuln,
      boolean malicious,
      boolean sourceRisk,
      boolean versionPolicy,
      boolean licenseCheck,
      boolean secretScan,
      boolean provenanceCheck,
      boolean codeClone,
      boolean containerCheck,
      boolean lifecycleCheck,
      boolean activityCheck,
      boolean cicdCheck,
      boolean misconfig,
      boolean summary,
      boolean compliance) {

    /** 兼容既有调用方/单测（13 参形态：摘要/合规默认关闭）。 */
    public ScanFlags(
        boolean cnVuln,
        boolean malicious,
        boolean sourceRisk,
        boolean versionPolicy,
        boolean licenseCheck,
        boolean secretScan,
        boolean provenanceCheck,
        boolean codeClone,
        boolean containerCheck,
        boolean lifecycleCheck,
        boolean activityCheck,
        boolean cicdCheck,
        boolean misconfig) {
      this(cnVuln, malicious, sourceRisk, versionPolicy, licenseCheck, secretScan,
          provenanceCheck, codeClone, containerCheck, lifecycleCheck, activityCheck, cicdCheck,
          misconfig, false, false);
    }
  }
}