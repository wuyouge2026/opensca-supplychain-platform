package com.opensca.api.system;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * 模型管理接口（单一前门架构，仅管理员）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 完成；管理员判权、参数收敛、转发与审计见
 * {@link ModelAdminService}。前端对应「AI 大模型配置 → 模型管理」。
 */
@RestController
@RequestMapping("/api/system/models")
public class ModelAdminController {

  private final ModelAdminService modelAdminService;

  public ModelAdminController(ModelAdminService modelAdminService) {
    this.modelAdminService = modelAdminService;
  }

  /** 数据集列表。 */
  @GetMapping("/datasets")
  public List<Map<String, Object>> datasets() {
    return modelAdminService.listDatasets();
  }

  /** 上传并校验数据集（CSV/JSON/JSONL）。 */
  @PostMapping(value = "/datasets", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
  public Map<String, Object> uploadDataset(@RequestPart("file") MultipartFile file) {
    return modelAdminService.uploadDataset(file);
  }

  /** 数据集详情。 */
  @GetMapping("/datasets/{datasetId}")
  public Map<String, Object> dataset(@PathVariable String datasetId) {
    return modelAdminService.getDataset(datasetId);
  }

  /** 训练作业列表。 */
  @GetMapping("/training-jobs")
  public List<Map<String, Object>> jobs() {
    return modelAdminService.listJobs();
  }

  /** 提交微调作业。 */
  @PostMapping("/training-jobs")
  public Map<String, Object> submitJob(@RequestBody Map<String, Object> payload) {
    return modelAdminService.submitJob(payload);
  }

  /** 训练作业详情（状态/进度/消息）。 */
  @GetMapping("/training-jobs/{jobId}")
  public Map<String, Object> job(@PathVariable String jobId) {
    return modelAdminService.getJob(jobId);
  }

  /** 模型产物列表（含指纹与评估指标）。 */
  @GetMapping("/artifacts")
  public List<Map<String, Object>> artifacts() {
    return modelAdminService.listArtifacts();
  }

  /** 启用某个模型产物（切回旧版本即为回滚）。 */
  @PostMapping("/artifacts/{version}/activate")
  public Map<String, Object> activate(@PathVariable String version) {
    return modelAdminService.activateArtifact(version);
  }

  /** 导出某个模型产物为 ONNX（加速推理，随产物交付）。 */
  @PostMapping("/artifacts/{version}/export-onnx")
  public Map<String, Object> exportOnnx(
      @PathVariable String version,
      @RequestParam(value = "quantize", required = false, defaultValue = "") String quantize) {
    return modelAdminService.exportOnnx(version, quantize);
  }

  /**
   * 把已导出的 ONNX 包以**附件**下载到本地（仅管理员）。
   *
   * <p>交付形态统一为“附件下载”：响应带 {@code Content-Disposition: attachment}，
   * 浏览器直接落盘；响应体流式写回（临时 ZIP 写完即删），不把整包读进堆。
   *
   * <p>为什么还要先调导出：本端点只负责交付上游已打好的包；界面上的“导出 ONNX”会先触发
   * 导出（刷新指纹与元数据），再调本端点下载，用户一次点击即拿到文件。
   */
  @GetMapping("/artifacts/{version}/onnx/download")
  public ResponseEntity<StreamingResponseBody> downloadOnnx(
      @PathVariable String version,
      @RequestParam(value = "quantize", required = false, defaultValue = "") String quantize) {
    ModelAdminService.OnnxDownload download = modelAdminService.prepareOnnxDownload(version, quantize);
    StreamingResponseBody body = output -> {
      try (InputStream in = Files.newInputStream(download.file())) {
        in.transferTo(output);
      } finally {
        Files.deleteIfExists(download.file());
      }
    };
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment()
                .filename(download.filename(), StandardCharsets.UTF_8)
                .build()
                .toString())
        .contentType(MediaType.parseMediaType("application/zip"))
        .body(body);
  }
}