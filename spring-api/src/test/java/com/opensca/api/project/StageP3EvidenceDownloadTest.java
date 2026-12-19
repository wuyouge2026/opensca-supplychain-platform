package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.GetObjectArgs;
import io.minio.GetObjectResponse;
import io.minio.MinioClient;
import java.io.ByteArrayInputStream;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * P3 证据下载回读（2026-12-19）：
 * <ul>
 *   <li>上传型（file_or_link 以 {@code evidence/} 开头）从 MinIO 流式回读 + 审计留痕；</li>
 *   <li>链接型 400 可读文案；跨租户/不存在/对象缺失 404；</li>
 *   <li>控制器响应头：octet-stream + attachment filename。</li>
 * </ul>
 */
class StageP3EvidenceDownloadTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;
  private static final int STAGE_NO = 2;
  private static final long EVIDENCE_ID = 7L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private MinioClient minioClient;
  private ProjectStageEvidenceService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    minioClient = mock(MinioClient.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("alice");
    service = ProjectStageEvidenceService.createForTest(
        jdbcTemplate, tenantScope, auditService, minioClient, new AppProperties());
  }

  private void stubProjectExists() {
    when(jdbcTemplate.query(contains("FROM project WHERE"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of("演示项目"));
  }

  private void stubEvidence(ProjectStageEvidenceService.EvidenceRow row) {
    when(jdbcTemplate.query(contains("FROM project_stage_evidence"), any(RowMapper.class),
        any(Object[].class))).thenReturn(row == null ? List.of() : List.of(row));
  }

  private static ProjectStageEvidenceService.EvidenceRow row(String type, String fileOrLink) {
    return new ProjectStageEvidenceService.EvidenceRow(
        EVIDENCE_ID, STAGE_NO, type, fileOrLink, "ab".repeat(32), "说明", "alice",
        Instant.parse("2026-12-19T01:00:00Z"));
  }

  @Test
  void 上传型证据_从MinIO流式回读_附件文件名取对象键尾段_审计不记内容() throws Exception {
    stubProjectExists();
    String key = "evidence/1/42/2/abc.pdf";
    stubEvidence(row("manual_upload", key));
    byte[] bytes = "evidence-content".getBytes();
    when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(
        new GetObjectResponse(new okhttp3.Headers.Builder().build(), "bucket", null, key,
            new ByteArrayInputStream(bytes)));

    ProjectStageEvidenceService.EvidenceDownload download =
        service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID);

    assertThat(download.fileName()).isEqualTo("abc.pdf");
    assertThat(download.mediaType()).isEqualTo(MediaType.APPLICATION_OCTET_STREAM);
    assertThat(download.resource().getInputStream().readAllBytes()).isEqualTo(bytes);

    ArgumentCaptor<GetObjectArgs> args = ArgumentCaptor.forClass(GetObjectArgs.class);
    verify(minioClient).getObject(args.capture());
    assertThat(args.getValue().object()).isEqualTo(key);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_DOWNLOADED),
        eq("project_stage_evidence"),
        eq(String.valueOf(EVIDENCE_ID)),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("evidenceId", EVIDENCE_ID)
        .containsEntry("objectKey", key)
        .doesNotContainKeys("content", "bytes");
  }

  @Test
  void 链接型证据_400可读文案_不触达MinIO() throws Exception {
    stubProjectExists();
    stubEvidence(row("manual_upload", "https://example.com/report.pdf"));

    assertThatThrownBy(() -> service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("链接型证据无对象内容，请直接访问链接");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void 跨租户项目_404() {
    when(jdbcTemplate.query(contains("FROM project WHERE"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("项目不存在或不属于当前租户");
  }

  @Test
  void 证据不存在或不属于该项目阶段_404() throws Exception {
    stubProjectExists();
    stubEvidence(null);

    assertThatThrownBy(() -> service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("证据不存在");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void 对象缺失_404可读文案() throws Exception {
    stubProjectExists();
    stubEvidence(row("manual_upload", "evidence/1/42/2/missing.pdf"));
    when(minioClient.getObject(any(GetObjectArgs.class)))
        .thenThrow(new RuntimeException("NoSuchKey: The specified key does not exist."));

    assertThatThrownBy(() -> service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("证据对象不存在");
  }

  @Test
  void 审计失败_best_effort_不阻断下载() throws Exception {
    stubProjectExists();
    String key = "evidence/1/42/2/ok.pdf";
    stubEvidence(row("manual_upload", key));
    when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(
        new GetObjectResponse(new okhttp3.Headers.Builder().build(), "bucket", null, key,
            new ByteArrayInputStream("ok".getBytes())));
    org.mockito.Mockito.doThrow(new RuntimeException("audit down")).when(auditService)
        .record(anyString(), anyString(), anyString(), anyString(), any());

    ProjectStageEvidenceService.EvidenceDownload download =
        service.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID);

    assertThat(download.fileName()).isEqualTo("ok.pdf");
  }

  @Test
  void 控制器_下载响应头_octet_stream与attachment文件名() throws Exception {
    ProjectStageEvidenceService mockService = mock(ProjectStageEvidenceService.class);
    ProjectStageEvidenceController controller = new ProjectStageEvidenceController(mockService);
    ProjectStageEvidenceService.EvidenceDownload download =
        new ProjectStageEvidenceService.EvidenceDownload(
            row("manual_upload", "evidence/1/42/2/report.pdf"),
            new InputStreamResource(new ByteArrayInputStream("x".getBytes())),
            "report.pdf",
            MediaType.APPLICATION_OCTET_STREAM);
    when(mockService.openDownload(PROJECT_ID, STAGE_NO, EVIDENCE_ID)).thenReturn(download);

    ResponseEntity<InputStreamResource> response =
        controller.download(PROJECT_ID, STAGE_NO, EVIDENCE_ID);

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    assertThat(response.getHeaders().getContentType())
        .isEqualTo(MediaType.APPLICATION_OCTET_STREAM);
    assertThat(response.getHeaders().getFirst(HttpHeaders.CONTENT_DISPOSITION))
        .contains("attachment")
        .contains("report.pdf");
    assertThat(response.getBody()).isNotNull();
  }
}
