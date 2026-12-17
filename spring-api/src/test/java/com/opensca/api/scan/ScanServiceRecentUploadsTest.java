package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.MinioClient;
import io.minio.StatObjectArgs;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 「选择已上传制品」（方案 A）：recent-uploads 读取端点 + 对象存在性前置校验。
 *
 * <p>数据源决策（2026-12-17，spec docs/superpowers/specs/2026-12-17-recent-uploads-reuse.md）：
 * 列表读 <b>scan_task 表</b> 而不是枚举 MinIO —— 表里已有 project/sourceObjectName/inputObjectKey/
 * status/createdAt，一次 SQL 就能按租户、按项目过滤并排序；枚举 MinIO 需要逐桶列对象再反查
 * scan_task 才有业务语义，且拿不到「上次扫描状态」。
 *
 * <p>纯 JUnit + Mockito（本仓库测试约定，无 Spring 上下文）：SQL 语义用 ArgumentCaptor 钉住
 * （与 {@link ScanServicePaginationTest} 同口径），mapper 的列契约用 mock ResultSet 钉住。
 */
class ScanServiceRecentUploadsTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private MinioClient minioClient;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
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

  private void stubQueryReturn(List<RecentUploadDto> rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(rows);
  }

  private String capturedSql() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    return sql.getValue();
  }

  private Object[] capturedParams() {
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(anyString(), any(RowMapper.class), params.capture());
    return params.getValue();
  }

  @Test
  void 无项目过滤时SQL带租户条件与uploads前缀() {
    stubQueryReturn(List.of());

    scanService.recentUploads(null, null);

    String sql = capturedSql();
    assertThat(sql).contains("input_object_key LIKE 'uploads/%'");
    assertThat(sql).contains("s.tenant_id = ?");
    assertThat(sql).contains("ORDER BY last_scan_task_id DESC");
    assertThat(sql).contains("LIMIT");
    // 固定上限 20：无需分页参数
    assertThat(capturedParams()).containsExactly(1L, 20);
  }

  @Test
  void 带项目过滤时SQL追加projectId条件() {
    stubQueryReturn(List.of());

    scanService.recentUploads(42L, null);

    assertThat(capturedSql()).contains("s.project_id = ?");
    assertThat(capturedParams()).containsExactly(1L, 42L, 20);
  }

  @Test
  void 带名称过滤时SQL追加LIKE条件() {
    stubQueryReturn(List.of());

    scanService.recentUploads(null, "app");

    assertThat(capturedSql()).contains("LOWER(s.source_object_name) LIKE ?");
    assertThat(capturedParams()).containsExactly(1L, "%app%", 20);
  }

  @Test
  void 返回mapper产出的行_契约形状() {
    RecentUploadDto row = new RecentUploadDto(
        "uploads/scan_a/app.zip", "app.zip", 50L, "供应链平台", 7L, "COMPLETED",
        Instant.parse("2026-12-17T03:00:00Z"));
    stubQueryReturn(List.of());
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(invocation -> {
          RowMapper<RecentUploadDto> mapper = invocation.getArgument(1);
          return List.of(mapper.mapRow(resultSetOf(row), 0));
        });

    List<RecentUploadDto> items = scanService.recentUploads(null, null);

    assertThat(items).hasSize(1);
    RecentUploadDto item = items.get(0);
    assertThat(item.objectKey()).isEqualTo("uploads/scan_a/app.zip");
    assertThat(item.fileName()).isEqualTo("app.zip");
    assertThat(item.projectId()).isEqualTo(50L);
    assertThat(item.projectName()).isEqualTo("供应链平台");
    assertThat(item.lastScanTaskId()).isEqualTo(7L);
    assertThat(item.lastScanStatus()).isEqualTo("COMPLETED");
    assertThat(item.uploadedAt()).isEqualTo(Instant.parse("2026-12-17T03:00:00Z"));
  }

  /** mapper 列契约：列名与 SELECT 别名逐字一致，拼错在这里立刻炸出来。 */
  private ResultSet resultSetOf(RecentUploadDto row) throws java.sql.SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getString("input_object_key")).thenReturn(row.objectKey());
    when(rs.getString("source_object_name")).thenReturn(row.fileName());
    when(rs.getObject("project_id")).thenReturn(row.projectId());
    when(rs.getLong("project_id")).thenReturn(row.projectId());
    when(rs.getString("project_name")).thenReturn(row.projectName());
    when(rs.getLong("last_scan_task_id")).thenReturn(row.lastScanTaskId());
    when(rs.getString("last_scan_status")).thenReturn(row.lastScanStatus());
    when(rs.wasNull()).thenReturn(false);
    when(rs.getTimestamp("uploaded_at")).thenReturn(java.sql.Timestamp.from(row.uploadedAt()));
    return rs;
  }

  @Test
  void 未登录时拒绝访问() {
    when(tenantScope.requireTenantId()).thenThrow(new ForbiddenException("未识别到登录用户"));

    assertThatThrownBy(() -> scanService.recentUploads(null, null))
        .isInstanceOf(ForbiddenException.class);
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 创建扫描_对象不存在时给可读错误且不落库() throws Exception {
    // createObjectTask 的对象存在性前置校验：statObject 抛异常 → IllegalArgumentException
    // （全局异常处理 → 400 可读文案），不落一条注定 FAILED 的任务。
    when(minioClient.statObject(any(StatObjectArgs.class)))
        .thenThrow(new RuntimeException(
            "404, error message: The specified key does not exist. (Object: uploads/x/y.zip)"));

    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/x/y.zip", "y.zip", "json", "default", false, null, null);

    assertThatThrownBy(() -> scanService.createObjectTask(request))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("uploads/x/y.zip");
    // 校验失败必须挡在任务落库之前：不发生任何 INSERT/UPDATE
    verify(jdbcTemplate, org.mockito.Mockito.never())
        .update(any(PreparedStatementCreator.class), any(KeyHolder.class));
  }

  @Test
  void 创建扫描_对象存在时校验放行且bucket为配置值() throws Exception {
    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz/x.zip", "x.zip", "json", "default", false, null, null);

    // MinIO 8.5.13 的 StatObjectResponse 没有 builder（既有测试同样 mock 实例）
    io.minio.StatObjectResponse stat = mock(io.minio.StatObjectResponse.class);
    when(stat.bucket()).thenReturn("opensca-artifacts");
    when(stat.object()).thenReturn("uploads/biz/x.zip");
    when(minioClient.statObject(any(StatObjectArgs.class))).thenReturn(stat);
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 7L));
          return 1;
        });
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ScanTaskDto(7L, "biz", null, "Demo", "scan-1", "uploads/biz/x.zip",
            "results/biz", "x.zip", List.of("json"), "QUEUED", 5, Map.of(), "",
            List.of(), "", Instant.now(), Instant.now()));

    ScanTaskDto task = scanService.createObjectTask(request);

    assertThat(task.status()).isEqualTo("QUEUED");
    ArgumentCaptor<StatObjectArgs> statArgs = ArgumentCaptor.forClass(StatObjectArgs.class);
    verify(minioClient).statObject(statArgs.capture());
    assertThat(statArgs.getValue().bucket()).isEqualTo("opensca-artifacts");
    assertThat(statArgs.getValue().object()).isEqualTo("uploads/biz/x.zip");
  }
}
