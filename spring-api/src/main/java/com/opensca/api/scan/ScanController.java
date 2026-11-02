package com.opensca.api.scan;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;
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

  public ScanController(ScanService scanService) {
    this.scanService = scanService;
  }

  @GetMapping
  public List<ScanTaskDto> list() {
    return scanService.listTasks();
  }

  @GetMapping("/{id}")
  public ScanTaskDto get(@PathVariable long id) {
    return scanService.getTask(id);
  }

  @PostMapping("/{id}/cancel")
  public ScanTaskDto cancel(@PathVariable long id) {
    return scanService.cancelTask(id);
  }

  @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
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
      // G-14：IaC/镜像配置合规扫描（trivy config）开关
      @RequestParam(required = false, defaultValue = "false") boolean enableMisconfigCheck,
      // 动态测试接入通道：这两个参数此前完全缺失，web 提交的同名字段被静默丢弃
      @RequestParam(required = false, defaultValue = "") String dastUrl,
      @RequestParam(required = false, defaultValue = "") String dastPath,
      // IAST（运行时探针产物回传）与模糊测试（工具 + 语料）的接入通道
      @RequestParam(required = false, defaultValue = "false") boolean enableIast,
      @RequestParam(required = false, defaultValue = "") String iastPath,
      @RequestParam(required = false, defaultValue = "") String iastReportPath,
      @RequestParam(required = false, defaultValue = "false") boolean enableFuzzing,
      @RequestParam(required = false, defaultValue = "") String fuzzingPath,
      @RequestParam(required = false, defaultValue = "") String fuzzingCorpusPath,
      // G-17：扫描范围（all | direct_only 仅直接依赖）
      @RequestParam(required = false, defaultValue = "all") String scanScope,
      @RequestPart("file") MultipartFile file) {
    return scanService.createTask(new CreateScanRequest(
        projectId,
        projectName,
        formats,
        reportTemplate,
        enableAi,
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
            enableMisconfigCheck),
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

  @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
  public ScanTaskDto createFromObject(@Valid @org.springframework.web.bind.annotation.RequestBody CreateObjectScanRequest request) {
    return scanService.createObjectTask(request);
  }

  /**
   * A-04：签发 MinIO 直传预签名 URL。
   *
   * <p>大文件（>50MB 建议）前端先取 URL 直传对象存储，再拿返回的 objectKey
   * 走 {@code createFromObject} 建扫描——600MB 级安装包不经过应用进程，
   * nginx/Spring 的 multipart 限制链整体绕开。
   */
  @PostMapping("/upload-url")
  public Map<String, Object> presignUpload(
      @RequestParam("fileName") String fileName) {
    return scanService.presignUpload(fileName);
  }

  /**
   * 按仓库创建扫描：CI/PR 触发的场景，平台本地没有制品。
   *
   * <p>平台不拿代码，只下仓库地址；扫描器 clone 后走与手动扫描完全相同的流程（含回调），
   * 这样 findings 才能进平台库并参与风险中心/报告/门禁/复测。
   * 仓库地址仍受扫描器侧 SSRF 护栏与白名单约束（内网仓库需在扫描器侧放行）。
   */
  @PostMapping(value = "/repo", consumes = MediaType.APPLICATION_JSON_VALUE)
  public ScanTaskDto createFromRepo(
      @Valid @org.springframework.web.bind.annotation.RequestBody CreateRepoScanRequest request) {
    return scanService.createRepoTask(request);
  }

  public record CreateScanRequest(
      Long projectId,
      String projectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      ScanFlags flags,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      // G-17：扫描范围（all | direct_only 仅直接依赖）
      String scanScope,
      MultipartFile file) {}

  public record CreateObjectScanRequest(
      Long projectId,
      String projectName,
      @NotBlank(message = "inputObjectKey 不能为空") String inputObjectKey,
      String sourceObjectName,
      String formats,
      String reportTemplate,
      boolean enableAi,
      ScanFlags flags,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
      // G-17：扫描范围（缺省 all）
      String scanScope) {}

  /** 按代码仓库创建扫描（CI/PR 触发；平台不拿代码，由扫描器 clone 后照常回调平台）。 */
  public record CreateRepoScanRequest(
      Long projectId,
      String projectName,
      @NotBlank(message = "repoUrl 不能为空") String repoUrl,
      String repoBranch,
      String formats,
      String reportTemplate,
      boolean enableAi,
      ScanFlags flags,
      String dastUrl,
      String dastPath,
      boolean enableIast,
      String iastPath,
      String iastReportPath,
      boolean enableFuzzing,
      String fuzzingPath,
      String fuzzingCorpusPath,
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
    // G-14：IaC/镜像配置合规（trivy config）开关
    boolean misconfigCheck) {}
}