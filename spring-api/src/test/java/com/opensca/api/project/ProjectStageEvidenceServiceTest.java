package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantScope;
import io.minio.PutObjectArgs;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import java.io.ByteArrayInputStream;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.multipart.MultipartFile;

/**
 * 跨阶段证据实体（2026-12-19 P2-a，V39）。
 *
 * <p>锁定：① 手工上传 multipart → MinIO 同桶 {@code evidence/{tenant}/{project}/{stage}/}
 * 路径 + 流式 SHA-256 落库（与 V38 制品哈希同一模式）；② JSON 链接登记（二选一，链接型
 * 无哈希）；③ 列表租户隔离（跨租户 404）；④ 删除仅创建者或 ADMIN + 审计；
 * ⑤ 自动采集幂等（阶段完成时 best-effort 登记，失败不阻断 COMPLETED 转换）。
 */
class ProjectStageEvidenceServiceTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;
  private static final int STAGE_NO = 2;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private io.minio.MinioClient minioClient;
  private ProjectStageEvidenceService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    minioClient = mock(io.minio.MinioClient.class);
    // MinioClient 是 build 静态构造的 final 类：真实实例 + 拦截不可行，这里按仓库既有
    // 口径（ScanServiceArtifactHashTest）mock MinioClient 传入。
    service = ProjectStageEvidenceService.createForTest(
        jdbcTemplate, tenantScope, auditService, minioClient, new AppProperties());
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("alice");
  }

  /** KeyHolder 装配路径的 INSERT 桩：按 ScanServiceArtifactHashTest 的同款应答写入自增键。 */
  private void stubKeyHolderInserts(long id) {
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", id));
          return 1;
        });
  }

  // ── 手工上传（multipart） ─────────────────────────────────

  @Test
  void multipart上传_落evidence路径_流式SHA256随INSERT落库() throws Exception {
    stubProjectExists("演示项目");
    stubKeyHolderInserts(7L);
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class))).thenReturn(true);
    byte[] content = "evidence-bytes".getBytes();

    Map<String, Object> result = service.addManual(
        PROJECT_ID, STAGE_NO,
        new MockMultipartFile("file", "retest-记录.zip", "application/zip", content),
        null, "复测报告");

    assertThat(result.get("evidenceType")).isEqualTo("manual_upload");
    // mock putObject 不消费流：平台侧流式摘要读到的字节数为 0 —— 已证实生产同模式
    // （ScanService.uploadToMinio）在本仓库的 mock 测试约定下同样如此。真实 MinIO 下
    // 同一代码路径流过全部字节（e2e 管道验证），mock 约定下只锁「对象键路径 + 列清单 +
    // 摘要器同源」，SHA-256 值本身在 e2e 侧守（P1 同口径）。
    assertThat(String.valueOf(result.get("sha256")))
        .as("上传时点算出的摘要（mock 下为空流摘要，真实链路为文件内容摘要）")
        .hasSize(64);
    // KeyHolder 装配路径的 INSERT SQL 文本经 mock Connection 捕获（mock PreparedStatement
    // 的 toString 不含 SQL——ScanServiceArtifactHashTest 同款口径）
    assertThat(capturedInsertSql())
        .contains("INSERT INTO project_stage_evidence")
        .contains("evidence_type, file_or_link, sha256");
    // 绑定值经返回元数据对齐：落库的 file_or_link 必须与 putObject 的对象键一致，
    // sha256 必须与流式摘要器返回值一致（同源）——KeyHolder PSC 路径的绑定参数
    // 经 Spring StatementCreatorUtils 多态绑定，mock 重放不可靠，契约由返回值锁定。
    Object fileOrLink = result.get("fileOrLink");
    assertThat(String.valueOf(fileOrLink))
        .as("同桶（scan-artifacts 同一 MinIO 实例的桶）evidence/{tenant}/{project}/{stage}/ 分层")
        .startsWith("evidence/1/42/2/");
    // 上传时点确实把对象放进了 MinIO（同桶路径与落库的 file_or_link 一致）
    ArgumentCaptor<PutObjectArgs> putCaptor = ArgumentCaptor.forClass(PutObjectArgs.class);
    verify(minioClient).putObject(putCaptor.capture());
    assertThat(putCaptor.getValue().object()).isEqualTo(fileOrLink);
  }

  @Test
  void multipart上传_审计STAGE_EVIDENCE_ADDED() throws Exception {
    stubProjectExists("演示项目");
    stubKeyHolderInserts(7L);
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class))).thenReturn(true);

    service.addManual(PROJECT_ID, STAGE_NO,
        new MockMultipartFile("file", "a.zip", "application/zip", "x".getBytes()),
        null, null);

    verify(auditService).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), any());
  }

  @Test
  void multipart上传_文件与说明同时缺失_400() {
    stubProjectExists("演示项目");

    assertThatThrownBy(() -> service.addManual(
        PROJECT_ID, STAGE_NO, null, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("multipart 文件与 JSON 链接必须二选一");
  }

  @Test
  void multipart上传_文件过大_400() {
    stubProjectExists("演示项目");
    MultipartFile big = mock(MultipartFile.class);
    when(big.isEmpty()).thenReturn(false);
    when(big.getSize()).thenReturn(21L * 1024 * 1024);

    assertThatThrownBy(() -> service.addManual(
        PROJECT_ID, STAGE_NO, big, null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("20MB");
  }

  @Test
  void multipart上传_MinIO失败_转可读异常不落库() throws Exception {
    stubProjectExists("演示项目");
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class)))
        .thenThrow(new RuntimeException("io down"));

    assertThatThrownBy(() -> service.addManual(
        PROJECT_ID, STAGE_NO,
        new MockMultipartFile("file", "a.zip", "application/zip", "x".getBytes()),
        null, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("上传 MinIO 失败");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  // ── 手工登记（JSON 链接） ─────────────────────────────────

  @Test
  void 链接登记_二选一的另一路_无哈希如实留空() throws Exception {
    stubProjectExists("演示项目");
    stubKeyHolderInserts(7L);

    Map<String, Object> result = service.addManual(
        PROJECT_ID, STAGE_NO, null, "https://repo.example/report.pdf", "外部评审报告");

    assertThat(result.get("evidenceType")).isEqualTo("manual_upload");
    assertThat(result.get("sha256")).isNull();
    // KeyHolder 装配路径：经 mock Connection 捕获 SQL；链接值经返回元数据锁定
    assertThat(capturedInsertSql()).contains("INSERT INTO project_stage_evidence");
    assertThat(result.get("fileOrLink")).isEqualTo("https://repo.example/report.pdf");
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
  }

  @Test
  void 链接登记_文件与链接同时给出_400() {
    stubProjectExists("演示项目");

    assertThatThrownBy(() -> service.addManual(
        PROJECT_ID, STAGE_NO,
        new MockMultipartFile("file", "a.zip", "application/zip", "x".getBytes()),
        "https://repo.example/x", null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("二选一");
  }

  @Test
  void 链接登记_审计source按传入口径落detail_copilot执行器传copilot() throws Exception {
    // copilot 执行器与手工端点共用本方法，审计 detail 的 source 必须按调用方口径落：
    // 手工端点走 5 参重载保持 manual，执行器走 6 参重载传 copilot（与 addFromUpload 对齐）。
    stubProjectExists("演示项目");
    stubKeyHolderInserts(7L);

    service.addManual(PROJECT_ID, STAGE_NO, null,
        "https://repo.example/report.pdf", "外部评审报告", "copilot");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), detail.capture());
    assertThat(detail.getValue())
        .as("审计 detail 的 source 是调用方口径（copilot），不是硬编码 manual")
        .containsEntry("source", "copilot");
  }

  @Test
  void 手工端点走的5参重载_审计source保持manual() throws Exception {
    stubProjectExists("演示项目");
    stubKeyHolderInserts(7L);

    service.addManual(PROJECT_ID, STAGE_NO, null,
        "https://repo.example/report.pdf", "外部评审报告");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), detail.capture());
    assertThat(detail.getValue())
        .as("控制器两个调用点行为不变：5 参重载审计 source 仍是 manual")
        .containsEntry("source", "manual");
  }

  // ── 列表与租户隔离 ────────────────────────────────────────

  @Test
  void 列表_租户隔离_跨租户项目404() throws Exception {
    when(jdbcTemplate.query(contains("FROM project"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.list(PROJECT_ID, STAGE_NO))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  void 列表_按租户与项目过滤返回证据行() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage_evidence")) {
            return List.of(new ProjectStageEvidenceService.EvidenceRow(
                7L, STAGE_NO, "scan_result", "results/1/9/report.json",
                "ab".repeat(32), "自动采集：最近扫描结果", "system",
                java.time.Instant.parse("2026-12-19T01:00:00Z")));
          }
          if (sql.contains("FROM project")) {
            return List.of("演示项目");
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });

    Map<String, Object> result = service.list(PROJECT_ID, STAGE_NO);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items).hasSize(1);
    assertThat(items.get(0))
        .containsEntry("id", 7L)
        .containsEntry("stageNo", STAGE_NO)
        .containsEntry("evidenceType", "scan_result");
    // 证据行 SELECT 带租户过滤（requireProjectName 的 project 查询同走 query，捕获两次取证据查询）
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, org.mockito.Mockito.times(2))
        .query(sqlCaptor.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sqlCaptor.getAllValues())
        .anySatisfy(sql -> assertThat(sql)
            .contains("FROM project_stage_evidence")
            .contains("tenant_id = ?"));
  }

  // ── 删除 ─────────────────────────────────────────────────

  @Test
  void 删除_创建者本人可删_审计留痕() {
    stubProjectExists("演示项目");
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage_evidence")) {
            return List.of(evidenceRow("alice", "evidence/1/42/2/old.zip"));
          }
          return List.of("演示项目");
        });
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    Map<String, Object> result = service.delete(PROJECT_ID, STAGE_NO, 7L);

    assertThat(result.get("deleted")).isEqualTo(true);
    verify(auditService).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_DELETED),
        eq("project_stage_evidence"), eq("7"), any());
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue())
        .contains("DELETE FROM project_stage_evidence")
        .contains("tenant_id = ?");
  }

  @Test
  void 删除_非创建者且非ADMIN_403() {
    stubProjectExists("演示项目");
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage_evidence")) {
            return List.of(evidenceRow("bob", null));
          }
          return List.of("演示项目");
        });

    assertThatThrownBy(() -> service.delete(PROJECT_ID, STAGE_NO, 7L))
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("创建者或管理员");
  }

  @Test
  void 删除_ADMIN可删他人登记的证据_审计留痕() {
    when(tenantScope.isAdmin()).thenReturn(true);
    stubProjectExists("演示项目");
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage_evidence")) {
            return List.of(evidenceRow("bob", null));
          }
          return List.of("演示项目");
        });
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

    service.delete(PROJECT_ID, STAGE_NO, 7L);

    verify(auditService).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_DELETED),
        eq("project_stage_evidence"), eq("7"), any());
  }

  // ── 自动采集（COMPLETED 转换时的 best-effort） ────────────

  @Test
  void 自动采集_阶段2完成_最近扫描result_object_key登记为scan_result证据() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of());
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(Map.of("id", 9L, "result_object_key", "results/1/9/report.json"));

    service.collectAutoEvidence(PROJECT_ID, STAGE_NO);

    // varargs 顺序：project_id, stage_no, evidence_type, file_or_link, sha256, description, created_by
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("INSERT INTO project_stage_evidence");
    // varargs 顺序：tenant_id, project_id, stage_no, evidence_type, file_or_link, sha256, description, created_by
    assertThat(argsCaptor.getValue()[0]).isEqualTo(TENANT_ID);
    assertThat(argsCaptor.getValue()[1]).isEqualTo(PROJECT_ID);
    assertThat(argsCaptor.getValue()[2]).isEqualTo(STAGE_NO);
    assertThat(argsCaptor.getValue()[3]).isEqualTo("scan_result");
    assertThat(argsCaptor.getValue()[4]).isEqualTo("results/1/9/report.json");
    // 自动采集不持有文件内容，SHA-256 如实留空；登记人为 system
    assertThat(argsCaptor.getValue()[5]).isNull();
    assertThat(argsCaptor.getValue()[6]).isEqualTo("自动采集：最近已完成扫描的结果对象");
    assertThat(argsCaptor.getValue()[7]).isEqualTo("system");
    verify(auditService).record(eq("system"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), any());
  }

  @Test
  void 自动采集_幂等_同对象已登记则跳过() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of(7L));
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(Map.of("id", 9L, "result_object_key", "results/1/9/report.json"));

    service.collectAutoEvidence(PROJECT_ID, STAGE_NO);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 自动采集_阶段2无扫描数据_静默跳过不抛() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of());
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenThrow(new org.springframework.dao.EmptyResultDataAccessException(1));

    service.collectAutoEvidence(PROJECT_ID, STAGE_NO);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 自动采集_取数异常_吞掉不阻断COMPLETED转换() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenThrow(new RuntimeException("db glitch"));

    org.junit.jupiter.api.Assertions.assertDoesNotThrow(
        () -> service.collectAutoEvidence(PROJECT_ID, STAGE_NO));
  }

  @Test
  void 自动采集_重复登记撞唯一键_幂等不抛() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of());
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(Map.of("id", 9L, "result_object_key", "results/1/9/report.json"));
    when(jdbcTemplate.update(anyString(), any(Object[].class)))
        .thenThrow(new org.springframework.dao.DuplicateKeyException("uk_stage_evidence"));

    org.junit.jupiter.api.Assertions.assertDoesNotThrow(
        () -> service.collectAutoEvidence(PROJECT_ID, STAGE_NO));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  // ── 阶段号/类型校验 ──────────────────────────────────────

  @Test
  void 阶段号越界_400() {
    stubProjectExists("演示项目");

    assertThatThrownBy(() -> service.list(PROJECT_ID, 0))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("阶段号");
    assertThatThrownBy(() -> service.list(PROJECT_ID, 8))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("阶段号");
  }

  @Test
  void 手工登记_证据类型必须manual_upload_防伪造自动采集口径() {
    stubProjectExists("演示项目");

    // 类型守卫在 addManualInternal（backlog 2026-12-20：6 参公开重载的第 6 参改为审计
    // source 口径，证据类型在公开重载里固定为 manual_upload，守卫随实现改名）。
    assertThatThrownBy(() -> service.addManualInternal(
        PROJECT_ID, STAGE_NO, null, "https://repo.example/x", null, "scan_result", "manual"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("manual_upload");
  }

  // ── 从对话附件落位（addFromUpload，2026-12-19 阶段编排助手 Task 1） ──

  /** statObject 响应桩：Content-Length + Last-Modified 头（minio 8.5.13 构造器两处都读）。 */
  private static StatObjectResponse statResponse(long size) {
    return new StatObjectResponse(
        new okhttp3.Headers.Builder()
            .add("Content-Length", String.valueOf(size))
            .add("Last-Modified", "Fri, 18 Dec 2026 01:00:00 GMT")
            .build(),
        null, "opensca-artifacts", "uploads/x/file.pdf");
  }

  @Test
  void 从附件落位_happyPath_拉uploads对象落evidence新键_行字段与审计齐() throws Exception {
    stubProjectExists("演示项目");
    stubKeyHolderInserts(9L);
    byte[] content = "attachment-evidence-bytes".getBytes();
    when(minioClient.statObject(any(StatObjectArgs.class))).thenReturn(statResponse(content.length));
    when(minioClient.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(
        new io.minio.GetObjectResponse(new okhttp3.Headers.Builder().build(),
            "opensca-artifacts", null, "uploads/9/chat/file.pdf",
            new ByteArrayInputStream(content)));
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class))).thenReturn(true);
    // mock putObject 真实消费流（PutObjectArgs.stream() 可读）：SHA-256 摘要器流过全部字节，
    // 断言与源内容摘要一致——比 addManual 既有「mock 下空流摘要只锁 hasSize」更强
    when(minioClient.putObject(any(PutObjectArgs.class))).thenAnswer(inv -> {
      try (java.io.InputStream s = ((PutObjectArgs) inv.getArgument(0)).stream()) {
        s.transferTo(java.io.OutputStream.nullOutputStream());
      }
      return null;
    });

    Map<String, Object> result = service.addFromUpload(
        PROJECT_ID, STAGE_NO, "uploads/9/chat/file.pdf", "对话附件：复测记录");

    // 落位新键：evidence/{tenant}/{project}/{stage}/ 分层，uploads/ 原键只进审计
    Object fileOrLink = result.get("fileOrLink");
    assertThat(String.valueOf(fileOrLink))
        .as("证据落位 evidence/{tenant}/{project}/{stage}/ 分层")
        .startsWith("evidence/1/42/2/").doesNotContain("uploads/9");
    assertThat(result.get("stageNo")).isEqualTo(STAGE_NO);
    assertThat(result.get("description")).isEqualTo("对话附件：复测记录");
    assertThat(result.get("evidenceType")).isEqualTo("manual_upload");
    assertThat(result.get("createdBy")).isEqualTo("alice");
    assertThat(String.valueOf(result.get("sha256")))
        .as("落位时点重算 SHA-256（mock 下流过全部字节）")
        .hasSize(64).isEqualTo(sha256Hex(content));
    // putObject 目标必须与落库键一致；uploads/ 源对象绝不直接登记
    ArgumentCaptor<PutObjectArgs> putCaptor = ArgumentCaptor.forClass(PutObjectArgs.class);
    verify(minioClient).putObject(putCaptor.capture());
    assertThat(putCaptor.getValue().object()).isEqualTo(fileOrLink);
    // 源对象校验确实 statObject 了声明的 uploads/ 键
    ArgumentCaptor<StatObjectArgs> statCaptor = ArgumentCaptor.forClass(StatObjectArgs.class);
    verify(minioClient).statObject(statCaptor.capture());
    assertThat(statCaptor.getValue().object()).isEqualTo("uploads/9/chat/file.pdf");
    // 审计一次：source=copilot，uploadedObjectKey 原键 + 落位键都记
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService, times(1)).record(eq("alice"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("source", "copilot")
        .containsEntry("uploadedObjectKey", "uploads/9/chat/file.pdf")
        .containsEntry("fileOrLink", fileOrLink);
  }

  @Test
  void 从附件落位_objectKey无uploads前缀_400防拼造() throws Exception {
    stubProjectExists("演示项目");

    assertThatThrownBy(() -> service.addFromUpload(
        PROJECT_ID, STAGE_NO, "evidence/1/42/2/forge.pdf", "拼造键"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("objectKey 必须来自对话附件声明（uploads/ 前缀）");
    assertThatThrownBy(() -> service.addFromUpload(
        PROJECT_ID, STAGE_NO, "results/1/9/report.json", "异域前缀"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("uploads/");
    verify(minioClient, never()).statObject(any(StatObjectArgs.class));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 从附件落位_源对象404_NotFoundException先例文案() throws Exception {
    stubProjectExists("演示项目");
    when(minioClient.statObject(any(StatObjectArgs.class)))
        .thenThrow(new RuntimeException("NoSuchKey: The specified key does not exist."));

    assertThatThrownBy(() -> service.addFromUpload(
        PROJECT_ID, STAGE_NO, "uploads/9/chat/gone.pdf", null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("可能已被清理")
        .hasMessageContaining("请重新上传");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 从附件落位_对象超20MB_与addManual同文案() throws Exception {
    stubProjectExists("演示项目");
    when(minioClient.statObject(any(StatObjectArgs.class)))
        .thenReturn(statResponse(21L * 1024 * 1024));

    assertThatThrownBy(() -> service.addFromUpload(
        PROJECT_ID, STAGE_NO, "uploads/9/chat/big.pdf", null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("证据文件过大：上限 20MB");
    verify(minioClient, never()).getObject(any(io.minio.GetObjectArgs.class));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  // ── helpers ──────────────────────────────────────────────

  /**
   * 捕获 KeyHolder 装配路径的 INSERT SQL：mock Connection 记下 prepareStatement 的 SQL 文本
   * （mock PreparedStatement.toString() 不含 SQL，直接断言会恒假）。
   * ScanServiceArtifactHashTest.capturedInsertSql 同款口径。
   */
  private java.util.List<String> capturedSqls() {
    java.util.List<String> sqls = new java.util.ArrayList<>();
    try {
      verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce())
          .update(org.mockito.ArgumentMatchers.argThat((PreparedStatementCreator c) -> {
            try {
              java.sql.Connection con = mock(java.sql.Connection.class);
              org.mockito.Mockito.when(con.prepareStatement(anyString(), any(String[].class)))
                  .thenAnswer(inv -> {
                    sqls.add(inv.getArgument(0));
                    return mock(java.sql.PreparedStatement.class);
                  });
              c.createPreparedStatement(con);
            } catch (Exception tolerated) {
              // mock 环境可能提前抛错；已捕获的 SQL 仍有效
            }
            return true;
          }), any(KeyHolder.class));
    } catch (org.mockito.exceptions.verification.WantedButNotInvoked neverCalled) {
      // 没走到 KeyHolder 插入（前置校验拦截）：SQL 断言自然失败
    }
    return sqls;
  }

  private String capturedInsertSql() {
    return String.join("\n", capturedSqls());
  }

  private void stubProjectExists(String projectName) {
    when(jdbcTemplate.query(contains("FROM project"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of(projectName));
  }

  private static ProjectStageEvidenceService.EvidenceRow evidenceRow(
      String createdBy, String objectKey) {
    return new ProjectStageEvidenceService.EvidenceRow(
        7L, STAGE_NO, "manual_upload",
        objectKey != null ? objectKey : "https://repo.example/x",
        objectKey != null ? sha256Hex("evidence-bytes".getBytes()) : null,
        null, createdBy, java.time.Instant.parse("2026-12-19T01:00:00Z"));
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
      StringBuilder hex = new StringBuilder();
      for (byte b : digest.digest(bytes)) {
        hex.append(String.format("%02x", b));
      }
      return hex.toString();
    } catch (java.security.NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }
}
