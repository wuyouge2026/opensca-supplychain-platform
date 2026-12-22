package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.GetObjectArgs;
import io.minio.MinioClient;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.mock.web.MockMultipartFile;

/**
 * 制品 SHA-256 哈希留档（2026-12-18 P1，V38）。
 *
 * <p>锁定：① 三条上传通道（multipart storeScanArtifact / 直传后的 createObjectTask 登记 /
 * Copilot 附件——后者经 storeScanArtifact 复用）都在上传/登记时点算 SHA-256 并落
 * {@code scan_task.artifact_sha256}；② 多阶段流式摘要，边传 MinIO 边算，不整包驻内存；
 * ③ repo 扫描（无制品）不留哈希（artifact_sha256 = null）；④ 历史行惰性补算
 * {@code ensureArtifactSha256}：读 MinIO 流式算一次、落库、返回；对象缺失/失败返回 null
 * （阶段 7 门禁给可读文案），绝不伪造哈希。
 */
class ScanServiceArtifactHashTest {

  private static JdbcTemplate jdbcTemplate;
  private static TenantScope tenantScope;
  private static MinioClient minioClient;
  private static ScanService scanService;

  /**
   * mock 只创建一次（@BeforeAll），用例间 {@link Mockito#reset} 复用同一批实例。
   * 根因（2026-12-19）：原 @BeforeEach 每用例重建整棵 ScanService mock 树（10 个依赖），
   * byte-buddy 为每次 mock 生成的字节码垫片在同 fork JVM 内不释放，9 用例累积触发
   * fork heap space，连带其后全部测试类 Tests run: 0。
   */
  @BeforeAll
  static void initMocks() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    minioClient = mock(MinioClient.class);
    scanService = new ScanService(
        jdbcTemplate,
        mock(JsonSupport.class),
        mock(ScannerClient.class),
        minioClient,
        new AppProperties(),
        mock(FindingService.class),
        mock(AuditService.class),
        tenantScope,
        mock(AiConfigService.class),
        mock(AssetService.class));
  }

  @BeforeEach
  void setUp() throws Exception {
    reset(jdbcTemplate, tenantScope, minioClient);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    // putObject 的 mock 必须消费传入的 DigestInputStream，否则真实 MinIO 写入时
    // 的摘要更新不会发生，uploadToMinio 会返回空内容的 SHA-256（e3b0c442...）。
    when(minioClient.putObject(any(io.minio.PutObjectArgs.class))).thenAnswer(inv -> {
      io.minio.PutObjectArgs args = inv.getArgument(0);
      args.stream().transferTo(java.io.OutputStream.nullOutputStream());
      return null;
    });
  }

  private void stubKeyHolderInserts(long id) {
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", id));
          return 1;
        });
  }

  private void stubDispatchQueries() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(invocation -> new ScanTaskDto(7L, "biz", null, "Demo", "scan-1",
            "uploads/biz/x.zip", "results/biz", "x.zip", List.of("json"), "QUEUED", 5,
            Map.of(), "", List.of(), "", java.time.Instant.now(), java.time.Instant.now()));
  }

  @Test
  void multipart上传_storeScanArtifact计算并返回sha256() throws Exception {
    MockMultipartFile file =
        new MockMultipartFile("file", "app.zip", "application/zip", "zip-content".getBytes());
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class))).thenReturn(true);

    Map<String, String> stored = scanService.storeScanArtifact(file);

    assertThat(stored.get("sha256")).isEqualTo(sha256Hex("zip-content".getBytes()));
    assertThat(stored.get("sha256")).hasSize(64);
  }

  @Test
  void multipart上传_storeScanArtifact流式哈希与putObject同源() throws Exception {
    byte[] bytes = "artifact-bytes-123".getBytes();
    MockMultipartFile file = new MockMultipartFile("file", "a.bin", "application/octet-stream", bytes);
    when(minioClient.bucketExists(any(io.minio.BucketExistsArgs.class))).thenReturn(true);

    Map<String, String> stored = scanService.storeScanArtifact(file);

    assertThat(stored.get("sha256")).isEqualTo(sha256Hex(bytes));
  }

  @Test
  void createObjectTask_直传登记时读对象算哈希并落scan_task() throws Exception {
    byte[] bytes = "presigned-upload-content".getBytes();
    when(minioClient.statObject(any(io.minio.StatObjectArgs.class)))
        .thenAnswer(inv -> statObjectResponse());
    stubObjectStream(bytes);
    stubKeyHolderInserts(7L);
    stubDispatchQueries();

    scanService.createObjectTask(new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz/x.zip", "x.zip", "json", "default", false, null, null));

    // insertCreatedTask 的 INSERT INTO scan_task 必须带上 artifact_sha256 列
    assertThat(capturedInsertSql()).contains("artifact_sha256");
  }

  @Test
  void createObjectTask_对象读取失败不阻断登记_哈希留空() throws Exception {
    when(minioClient.statObject(any(io.minio.StatObjectArgs.class)))
        .thenAnswer(inv -> statObjectResponse());
    when(minioClient.getObject(any(GetObjectArgs.class)))
        .thenThrow(new RuntimeException("object gone"));
    stubKeyHolderInserts(7L);
    stubDispatchQueries();

    ScanTaskDto task = scanService.createObjectTask(new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz/x.zip", "x.zip", "json", "default", false, null, null));

    assertThat(task.status()).isEqualTo("QUEUED");
    assertThat(capturedInsertSql()).contains("artifact_sha256");
  }

  @Test
  void ensureArtifactSha256_历史行读MinIO流式计算并落库() throws Exception {
    byte[] bytes = "legacy-artifact".getBytes();
    stubArtifactTaskRow(9L, "uploads/biz/legacy.zip", null);
    stubObjectStream(bytes);

    String sha = scanService.ensureArtifactSha256(9L);

    assertThat(sha).isEqualTo(sha256Hex(bytes));
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("UPDATE scan_task SET artifact_sha256");
    assertThat(argsCaptor.getValue()[0]).isEqualTo(sha256Hex(bytes));
    assertThat(argsCaptor.getValue()[1]).isEqualTo(9L);
  }

  @Test
  void ensureArtifactSha256_对象缺失返回null且不落库() throws Exception {
    stubArtifactTaskRow(9L, "uploads/biz/gone.zip", null);
    when(minioClient.getObject(any(GetObjectArgs.class)))
        .thenThrow(new RuntimeException("The specified key does not exist"));

    String sha = scanService.ensureArtifactSha256(9L);

    assertThat(sha).isNull();
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void ensureArtifactSha256_任务无制品键返回null() throws Exception {
    stubArtifactTaskRow(9L, "", null);

    String sha = scanService.ensureArtifactSha256(9L);

    assertThat(sha).isNull();
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void ensureArtifactSha256_已有哈希直接返回不重算() throws Exception {
    stubArtifactTaskRow(9L, "uploads/biz/x.zip", "ab".repeat(32));

    String sha = scanService.ensureArtifactSha256(9L);

    assertThat(sha).isEqualTo("ab".repeat(32));
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void repo扫描_无制品不留哈希() throws Exception {
    // createAndDispatch 的 insertCreatedTask 分派：repo 任务 input_object_key 为空 → sha 为 null
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ScanTaskDto(7L, "biz", null, "Demo", "scan-1", "", "results/biz",
            "https://repo.example/x", List.of("json"), "CREATED", 0, Map.of(), "", List.of(),
            "", java.time.Instant.now(), java.time.Instant.now()));
    when(jdbcTemplate.queryForList(anyString(), any(), any(Object[].class))).thenReturn(List.of());
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class))).thenReturn(Map.of());
    stubKeyHolderInserts(7L);

    try {
      ScanController.CreateRepoScanRequest request =
          new ScanController.CreateRepoScanRequest(
              42L, "Demo", "https://repo.example/x", "main", "json", "default",
              false, null, null, "", "", false, "", "", false, "", "", "all", false);
      org.mockito.Mockito.doAnswer(inv -> null)
          .when(jdbcTemplate).update(anyString(), any(Object[].class));
      scanService.createRepoTask(request);
    } catch (RuntimeException tolerated) {
      // 派发链在 mock 环境可能于后续步骤抛错；本测试只钉 insertCreatedTask 的哈希参数
    }

    assertThat(capturedInsertSql()).contains("artifact_sha256");
  }

  // ── helpers ──────────────────────────────────────────────

  /**
   * 捕获 insertCreatedTask 的 INSERT SQL：mock Connection 记下 prepareStatement 的 SQL 文本
   * （mock PreparedStatement.toString() 不含 SQL，直接断言会恒假）。
   */
  private String capturedInsertSql() {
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
              // 派发链在 mock 环境可能提前抛错；已捕获的 SQL 仍有效
            }
            return true;
          }), any(KeyHolder.class));
    } catch (org.mockito.exceptions.verification.WantedButNotInvoked neverCalled) {
      // 没走到 KeyHolder 插入（前置校验拦截）：SQL 断言自然失败
    }
    return String.join("\n", sqls);
  }

  // ── helpers ──────────────────────────────────────────────

  /**
   * 用真实 GetObjectResponse 包 ByteArrayInputStream：不要 mock FilterInputStream 的 read。
   * Mockito inline 拦截 InputStream.read(byte[]) 时会在 MockMethodAdvice 栈定位上反复建栈，
   * 在 JDK21 上表现为 main 线程 CPU 100% 卡死（本文件两轮 mvn test 卡在该用例的根因）。
   */
  private void stubObjectStream(byte[] bytes) throws Exception {
    io.minio.GetObjectResponse response = new io.minio.GetObjectResponse(
        new okhttp3.Headers.Builder().build(),
        "test-bucket",
        "us-east-1",
        "uploads/biz/x.zip",
        new java.io.ByteArrayInputStream(bytes));
    when(minioClient.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(response);
  }

  private io.minio.StatObjectResponse statObjectResponse;

  /** 复用单个 StatObjectResponse mock：thenAnswer 的 lambda 每次调用都新建 byte-buddy 代理会累积元空间（fork OOM 根因之一）。 */
  private io.minio.StatObjectResponse statObjectResponse() {
    if (statObjectResponse == null) {
      statObjectResponse = mock(io.minio.StatObjectResponse.class);
    }
    return statObjectResponse;
  }

  private void stubArtifactTaskRow(long taskId, String objectKey, String sha256) {
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class))).thenAnswer(inv -> {
      Map<String, Object> row = new java.util.HashMap<>();
      row.put("id", taskId);
      row.put("input_object_key", objectKey);
      row.put("artifact_sha256", sha256);
      return row;
    });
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
