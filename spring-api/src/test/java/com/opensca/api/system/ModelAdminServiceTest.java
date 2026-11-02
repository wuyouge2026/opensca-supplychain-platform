package com.opensca.api.system;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.multipart.MultipartFile;

/**
 * 模型管理接口的安全边界测试：仅管理员、路径参数白名单、载荷裁剪、审计。
 */
class ModelAdminServiceTest {

  private ScannerBusinessClient scanner;
  private AuditService auditService;
  private ModelAdminService service;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    auditService = mock(AuditService.class);
    service = new ModelAdminService(scanner, auditService);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /**
   * ONNX 的交付形态：导出功能的产物必须落到**用户本地**。这里锁三件事：
   * 走的是打包端点（ONNX 是目录，单文件会漏）、文件名带变体、失败不留孤儿临时文件。
   */
  @Test
  void prepareOnnxDownloadStreamsZipWithVariantFilename() throws Exception {
    doAnswer(invocation -> {
      Path target = invocation.getArgument(1);
      Files.writeString(target, "zip-bytes");
      return null;
    }).when(scanner).downloadTo(anyString(), any(Path.class));

    ModelAdminService.OnnxDownload download = service.prepareOnnxDownload("ft_demo", "");
    try {
      assertEquals("model-ft_demo-onnx.zip", download.filename());
      assertEquals("zip-bytes", Files.readString(download.file()));
    } finally {
      Files.deleteIfExists(download.file());
    }

    ArgumentCaptor<String> uri = ArgumentCaptor.forClass(String.class);
    verify(scanner).downloadTo(uri.capture(), any(Path.class));
    assertTrue(uri.getValue().endsWith("/internal/models/artifacts/ft_demo/onnx/zip"), uri.getValue());
    verify(auditService).record(eq("admin"), eq("DOWNLOAD_MODEL_ONNX"), eq("model_artifact"),
        eq("ft_demo"), any());
  }

  @Test
  void prepareOnnxDownloadUsesInt8FilenameAndPassesQuantize() throws Exception {
    doAnswer(invocation -> {
      Path target = invocation.getArgument(1);
      Files.writeString(target, "zip-bytes");
      return null;
    }).when(scanner).downloadTo(anyString(), any(Path.class));

    ModelAdminService.OnnxDownload download = service.prepareOnnxDownload("ft_demo", "INT8");
    assertEquals("model-ft_demo-onnx-int8.zip", download.filename());
    Files.deleteIfExists(download.file());

    ArgumentCaptor<String> uri = ArgumentCaptor.forClass(String.class);
    verify(scanner).downloadTo(uri.capture(), any(Path.class));
    assertTrue(uri.getValue().contains("quantize=int8"), uri.getValue());
  }

  @Test
  void prepareOnnxDownloadDeletesTempFileOnUpstreamFailure() {
    doThrow(new IllegalStateException("该产物还没导出 ONNX"))
        .when(scanner).downloadTo(anyString(), any(Path.class));

    assertThrows(IllegalStateException.class, () -> service.prepareOnnxDownload("ft_demo", ""));

    ArgumentCaptor<Path> target = ArgumentCaptor.forClass(Path.class);
    verify(scanner).downloadTo(anyString(), target.capture());
    assertFalse(Files.exists(target.getValue()), "失败时不能留下孤儿临时文件");
  }

  @Test
  void prepareOnnxDownloadRejectsUnknownQuantize() {
    assertThrows(IllegalArgumentException.class, () -> service.prepareOnnxDownload("ft_demo", "fp16"));
    verify(scanner, never()).downloadTo(anyString(), any(Path.class));
  }

  @Test
  void nonAdminIsForbiddenOnAllEntryPoints() {
    TenantContext.set(new AuthService.SessionUser(2L, "viewer", "Viewer", "USER", 0L, 1L));

    assertThrows(ForbiddenException.class, () -> service.listDatasets());
    assertThrows(ForbiddenException.class, () -> service.listJobs());
    assertThrows(ForbiddenException.class, () -> service.listArtifacts());
    assertThrows(ForbiddenException.class, () -> service.getDataset("ds_1"));
    assertThrows(ForbiddenException.class, () -> service.submitJob(new HashMap<>(Map.of("dataset_id", "ds_1"))));
    assertThrows(ForbiddenException.class, () -> service.activateArtifact("ft_1"));

    verify(scanner, never()).getMap(anyString());
    verify(scanner, never()).postMap(anyString(), any());
  }

  @Test
  void submitJobDropsUnknownKeysAndRequiresDatasetId() {
    when(scanner.postMap(eq("/internal/models/training-jobs"), any()))
        .thenReturn(Map.of("job_id", "job_1", "dataset_id", "ds_1", "params", Map.of("num_epochs", 1)));

    Map<String, Object> payload = new HashMap<>();
    payload.put("dataset_id", "ds_1");
    payload.put("params", Map.of("num_epochs", 1));
    payload.put("base_model", "/models/chinese-roberta-wwm-ext");
    payload.put("cmd", "rm -rf /");
    payload.put("outputDir", "/etc");

    Map<String, Object> job = service.submitJob(payload);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object> body = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/models/training-jobs"), body.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> sent = (Map<String, Object>) body.getValue();
    assertEquals("ds_1", sent.get("dataset_id"));
    assertTrue(sent.containsKey("params"));
    assertFalse(sent.containsKey("cmd"), "非白名单键必须被裁剪");
    assertFalse(sent.containsKey("outputDir"));

    assertEquals("job_1", job.get("job_id"));
    verify(auditService).record(eq("admin"), eq("SUBMIT_TRAINING_JOB"), eq("training_job"), eq("job_1"), any());

    assertThrows(IllegalArgumentException.class, () -> service.submitJob(new HashMap<>(Map.of("params", Map.of()))));
  }

  @Test
  void pathParametersAreWhitelisted() {
    // 路径穿越/任意路由必须被拒
    assertThrows(IllegalArgumentException.class, () -> service.getDataset("../../etc/passwd"));
    assertThrows(IllegalArgumentException.class, () -> service.getJob("job_1/../../x"));
    assertThrows(IllegalArgumentException.class, () -> service.activateArtifact("ft_1; rm -rf /"));
    assertThrows(IllegalArgumentException.class, () -> service.submitJob(new HashMap<>(Map.of("dataset_id", "../x"))));
    verify(scanner, never()).getMap(anyString());
  }

  @Test
  @SuppressWarnings("unchecked")
  void uploadDatasetForwardsFileAndAudits() {
    when(scanner.postMultipart(eq("/internal/models/datasets"), any()))
        .thenReturn(Map.of("dataset_id", "ds_9", "stats", Map.of("valid", 12)));
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getOriginalFilename()).thenReturn("dataset.json");
    when(file.getResource()).thenReturn(new ByteArrayResource("{\"samples\":[]}".getBytes()));

    Map<String, Object> meta = service.uploadDataset(file);

    ArgumentCaptor<MultiValueMap<String, HttpEntity<?>>> parts = ArgumentCaptor.forClass(MultiValueMap.class);
    verify(scanner).postMultipart(eq("/internal/models/datasets"), parts.capture());
    HttpEntity<?> part = (HttpEntity<?>) parts.getValue().getFirst("file");
    assertEquals("dataset.json", part.getHeaders().getContentDisposition().getFilename());
    assertEquals("ds_9", meta.get("dataset_id"));
    verify(auditService).record(eq("admin"), eq("UPLOAD_TRAINING_DATASET"), eq("dataset"), eq("ds_9"), any());

    MultipartFile empty = mock(MultipartFile.class);
    when(empty.isEmpty()).thenReturn(true);
    assertThrows(IllegalArgumentException.class, () -> service.uploadDataset(empty));
  }

  @Test
  void activateArtifactForwardsAndAudits() {
    when(scanner.postMap(eq("/internal/models/artifacts/ft_1/activate"), any()))
        .thenReturn(Map.of("status", "ok", "ai_model_path", "/app/data/models/ft_1"));

    Map<String, Object> result = service.activateArtifact("ft_1");

    assertEquals("/app/data/models/ft_1", result.get("ai_model_path"));
    verify(auditService).record(eq("admin"), eq("ACTIVATE_MODEL_ARTIFACT"), eq("model_artifact"), eq("ft_1"), any());
  }

  @Test
  void exportOnnxForwardsAndAudits() {
    when(scanner.postMap(eq("/internal/models/artifacts/ft_1/export-onnx"), any()))
        .thenReturn(Map.of("status", "ok"));

    Map<String, Object> result = service.exportOnnx("ft_1", "");

    assertEquals("ok", result.get("status"));
    verify(auditService).record(eq("admin"), eq("EXPORT_MODEL_ONNX"), eq("model_artifact"), eq("ft_1"), any());
    // 路径参数仍受白名单约束
    assertThrows(IllegalArgumentException.class, () -> service.exportOnnx("../../etc/passwd", ""));
  }
}