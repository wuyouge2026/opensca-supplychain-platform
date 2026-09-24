package com.opensca.api.system;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.AdminGuard;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/**
 * 模型管理（数据集 / 微调作业 / 模型产物）——单一前门下的管理员接口。
 *
 * <p>职责边界：本服务只做「管理员判权 + 参数收敛 + 转发（内部凭据）+ 审计」；
 * 数据集校验、训练执行、产物指纹与启用均在扫描服务侧完成（那里才有模型与训练依赖）。
 *
 * <p>安全要点：
 * <ul>
 *   <li>全部端点仅管理员可用（{@link AdminGuard}）；</li>
 *   <li>路径参数只接受服务端生成形态的 id（白名单字符集），不接受任意路径；</li>
 *   <li>提交作业的载荷按白名单键裁剪（dataset_id / params / base_model），
 *       训练参数本身由扫描服务再做区间校验；</li>
 *   <li>审计只记录 id 与参数，不记录数据集内容。</li>
 * </ul>
 */
@Service
public class ModelAdminService {

  /** 服务端生成的 id 形态：ds_/job_/ft_ 前缀 + 字母数字与 . _ - */
  private static final Pattern ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
  private static final Set<String> JOB_PAYLOAD_KEYS = Set.of("dataset_id", "params", "base_model");

  private final ScannerBusinessClient scanner;
  private final AuditService auditService;

  public ModelAdminService(ScannerBusinessClient scanner, AuditService auditService) {
    this.scanner = scanner;
    this.auditService = auditService;
  }

  /** 数据集列表。 */
  public List<Map<String, Object>> listDatasets() {
    AdminGuard.requireAdmin();
    return scanner.getList("/internal/models/datasets");
  }

  /** 数据集详情。 */
  public Map<String, Object> getDataset(String datasetId) {
    AdminGuard.requireAdmin();
    return scanner.getMap("/internal/models/datasets/" + safeId(datasetId));
  }

  /**
   * 上传并校验数据集（multipart 转发，不把整文件读入内存）。
   *
   * @param file 上传文件（表单字段 file）
   * @return 数据集元数据（含统计与 sha256）
   */
  public Map<String, Object> uploadDataset(MultipartFile file) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    if (file == null || file.isEmpty()) {
      throw new IllegalArgumentException("未提供数据集文件");
    }
    String filename = file.getOriginalFilename() == null ? "dataset.json" : file.getOriginalFilename();

    MultipartBodyBuilder builder = new MultipartBodyBuilder();
    builder.part("file", file.getResource()).filename(filename);
    Map<String, Object> meta = scanner.postMultipart("/internal/models/datasets", builder.build());

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("dataset_id", String.valueOf(meta.get("dataset_id")));
    detail.put("filename", filename);
    detail.put("stats", String.valueOf(meta.get("stats")));
    auditService.record(actor.username(), "UPLOAD_TRAINING_DATASET", "dataset",
        String.valueOf(meta.get("dataset_id")), detail);
    return meta;
  }

  /** 训练作业列表。 */
  public List<Map<String, Object>> listJobs() {
    AdminGuard.requireAdmin();
    return scanner.getList("/internal/models/training-jobs");
  }

  /** 训练作业详情。 */
  public Map<String, Object> getJob(String jobId) {
    AdminGuard.requireAdmin();
    return scanner.getMap("/internal/models/training-jobs/" + safeId(jobId));
  }

  /**
   * 提交微调作业。
   *
   * @param payload 仅允许 dataset_id / params / base_model
   * @return 作业元数据（status=queued）
   */
  public Map<String, Object> submitJob(Map<String, Object> payload) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    if (payload == null || payload.isEmpty()) {
      throw new IllegalArgumentException("请求体不能为空");
    }
    Map<String, Object> body = new LinkedHashMap<>();
    for (String key : JOB_PAYLOAD_KEYS) {
      if (payload.containsKey(key) && payload.get(key) != null) {
        body.put(key, payload.get(key));
      }
    }
    if (!body.containsKey("dataset_id")) {
      throw new IllegalArgumentException("缺少 dataset_id");
    }
    body.put("dataset_id", safeId(String.valueOf(body.get("dataset_id"))));

    Map<String, Object> job = scanner.postMap("/internal/models/training-jobs", body);
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("job_id", String.valueOf(job.get("job_id")));
    detail.put("dataset_id", String.valueOf(job.get("dataset_id")));
    detail.put("params", String.valueOf(job.get("params")));
    auditService.record(actor.username(), "SUBMIT_TRAINING_JOB", "training_job",
        String.valueOf(job.get("job_id")), detail);
    return job;
  }

  /** 模型产物列表。 */
  public List<Map<String, Object>> listArtifacts() {
    AdminGuard.requireAdmin();
    return scanner.getList("/internal/models/artifacts");
  }
  /**
   * 启用某个模型产物（等价于把全局 ai_model_path 切到该版本；切回旧版本即为回滚）。
   *
   * @param version 产物版本名
   * @return 启用结果（含新的 ai_model_path）
   */
  public Map<String, Object> activateArtifact(String version) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    String safeVersion = safeId(version);
    Map<String, Object> result =
        scanner.postMap("/internal/models/artifacts/" + safeVersion + "/activate", Map.of());

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("version", safeVersion);
    detail.put("aiModelPath", String.valueOf(result.get("ai_model_path")));
    auditService.record(actor.username(), "ACTIVATE_MODEL_ARTIFACT", "model_artifact", safeVersion, detail);
    return result;
  }

  /**
   * 导出某个模型产物为 ONNX（写入产物目录 onnx/，并刷新指纹与元数据）。
   *
   * @param version 产物版本名
   * @return 导出结果（含 onnx 文件列表）
   */
  public Map<String, Object> exportOnnx(String version, String quantize) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    String safeVersion = safeId(version);
    String mode = normalizeQuantize(quantize);
    String uri = "/internal/models/artifacts/" + safeVersion + "/export-onnx"
        + (mode.isEmpty() ? "" : "?quantize=" + mode);
    Map<String, Object> result = scanner.postMap(uri, Map.of());

    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("version", safeVersion);
    detail.put("quantize", mode.isEmpty() ? "none" : mode);
    auditService.record(actor.username(), "EXPORT_MODEL_ONNX", "model_artifact", safeVersion, detail);
    return result;
  }

  /**
   * 准备 ONNX 包的交付：把上游打好的 ZIP 落到临时文件，返回文件与建议附件名。
   *
   * <p>为什么要单独一步而不是在“导出”里直接回流：导出会刷新指纹与元数据（写操作），
   * 交付是读上下游已打好的包；拆开后端职责单一，也能把“导出失败”与“下载失败”分开定位。
   *
   * <p>为什么落临时文件而不是 [byte[]]：ONNX 包可达数百 MB，进堆会把服务顶爆；
   * 调用方（{@code ModelAdminController.downloadOnnx}）负责在流式写回后删除它。
   *
   * @param version 产物版本名
   * @param quantize 量化变体（空 / int8），仅用于选择文件名与向上游声明
   * @return 待交付的临时 ZIP 与建议文件名
   */
  public OnnxDownload prepareOnnxDownload(String version, String quantize) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    String safeVersion = safeId(version);
    String mode = normalizeQuantize(quantize);
    Path archive;
    try {
      archive = Files.createTempFile("opensca-onnx-", ".zip");
    } catch (IOException e) {
      throw new IllegalStateException("创建临时文件失败: " + e.getMessage(), e);
    }
    String uri = "/internal/models/artifacts/" + safeVersion + "/onnx/zip"
        + (mode.isEmpty() ? "" : "?quantize=" + mode);
    try {
      scanner.downloadTo(uri, archive);
    } catch (RuntimeException e) {
      // 失败不能留下孤儿临时文件（同时也避免了下次“文件已存在”的困惑）
      try {
        Files.deleteIfExists(archive);
      } catch (IOException ignored) {
        // 删除失败不影响错误上抛；临时目录由操作系统清理
      }
      throw e;
    }
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("version", safeVersion);
    detail.put("quantize", mode.isEmpty() ? "none" : mode);
    auditService.record(actor.username(), "DOWNLOAD_MODEL_ONNX", "model_artifact", safeVersion, detail);
    return new OnnxDownload(archive, "model-" + safeVersion + "-onnx"
        + (mode.isEmpty() ? "" : "-" + mode) + ".zip");
  }

  /** 待交付的 ONNX 包（临时文件 + 建议文件名；调用方用完负责删除）。 */
  public record OnnxDownload(Path file, String filename) {}

  /** 量化选项白名单：只允许空或 int8，避免把任意参数透传给上游。 */
  private String normalizeQuantize(String quantize) {
    String mode = quantize == null ? "" : quantize.trim().toLowerCase();
    if (!mode.isEmpty() && !"int8".equals(mode)) {
      throw new IllegalArgumentException("不支持的量化选项: " + quantize);
    }
    return mode;
  }

  /** 路径参数白名单校验：只接受服务端生成的 id 形态，避免路径穿越/任意路由。 */
  private String safeId(String value) {
    String text = value == null ? "" : value.trim();
    if (!ID_PATTERN.matcher(text).matches()) {
      throw new IllegalArgumentException("非法的资源标识: " + value);
    }
    return text;
  }
}