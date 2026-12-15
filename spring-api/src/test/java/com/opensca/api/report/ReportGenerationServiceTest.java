package com.opensca.api.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistEngineClient;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.GetObjectArgs;
import io.minio.GetObjectResponse;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import okhttp3.Headers;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.web.server.ResponseStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 标准报告生成编排测试（纯 JUnit5 + Mockito + AssertJ，不起 Spring 上下文）。
 *
 * <p>守的事：
 * <ol>
 *   <li>项目查询带租户约束；不属于当前租户 → NotFoundException；</li>
 *   <li>选最近一次已完成扫描，取该扫描的 report.json 对象键并从 MinIO 读取；</li>
 *   <li>scanner 返回的 base64 文件逐个落 MinIO + INSERT report（返回新 id）；</li>
 *   <li>formats 原样透传；部分失败保留成功项并报告 failures；全失败给可读 502；</li>
 *   <li>无已完成扫描 / report.json 缺失或不可读 → 可读 400（IllegalArgumentException）。</li>
 * </ol>
 */
class ReportGenerationServiceTest {

  private static final long TENANT_ID = 7L;
  private static final long PROJECT_ID = 30L;
  private static final long SCAN_TASK_ID = 107L;
  private static final String BUSINESS_TASK_ID = "scan-biz-107";
  private static final String REPORT_JSON =
      "{\"project_name\":\"demo-project\",\"scan_time\":\"2026-12-15T10:00:00\"}";

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final ChecklistEngineClient engineClient = mock(ChecklistEngineClient.class);
  private final MinioClient minioClient = mock(MinioClient.class);
  private final AppProperties properties = new AppProperties();
  private final AtomicLong nextReportId = new AtomicLong(600);

  private final ReportGenerationService service = new ReportGenerationService(
      jdbcTemplate, tenantScope, auditService, engineClient,
      new JsonSupport(new ObjectMapper()), minioClient, properties);

  private void stubProjectAndScan() {
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(jdbcTemplate.query(contains("FROM project"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of("演示项目"));
    when(jdbcTemplate.query(contains("FROM scan_task"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(
            List.of(new ReportGenerationService.ScanRef(SCAN_TASK_ID, BUSINESS_TASK_ID)));
  }

  private void stubReportJsonLookupAndRead() throws Exception {
    when(jdbcTemplate.query(contains("FROM report"), any(RowMapper.class),
        eq(SCAN_TASK_ID))).thenReturn(List.of("results/scan_1/report.json"));
    when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(
        new GetObjectResponse(new Headers.Builder().build(), "test-bucket",
            "results/scan_1/report.json", "",
            new ByteArrayInputStream(REPORT_JSON.getBytes(StandardCharsets.UTF_8))));
  }

  private void stubInsert() {
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(inv -> {
          KeyHolder kh = inv.getArgument(1);
          kh.getKeyList().add(Map.of("GENERATED_KEY", nextReportId.incrementAndGet()));
          return 1;
        });
  }

  private static Map<String, Object> file(String format, String filename, String content) {
    Map<String, Object> item = new LinkedHashMap<>();
    item.put("format", format);
    item.put("filename", filename);
    item.put("contentBase64",
        Base64.getEncoder().encodeToString(content.getBytes(StandardCharsets.UTF_8)));
    return item;
  }

  private static Map<String, Object> failure(String format, String reason) {
    Map<String, Object> item = new LinkedHashMap<>();
    item.put("format", format);
    item.put("reason", reason);
    return item;
  }

  private static Map<String, Object> scannerResponse(
      List<Map<String, Object>> files, List<Map<String, Object>> failures) {
    Map<String, Object> response = new LinkedHashMap<>();
    response.put("files", files);
    response.put("failures", failures);
    return response;
  }

  private void stubRenderer(Map<String, Object> response) {
    when(engineClient.renderStandardReport(any(), any())).thenReturn(response);
  }

  @Test
  void 正常路径_上传登记并返回新id() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    stubInsert();
    stubRenderer(scannerResponse(
        List.of(file("html", "report.html", "<html>demo</html>"),
            file("json", "report.json", "{\"demo\":true}")),
        List.of()));

    Map<String, Object> result = service.generate(PROJECT_ID, List.of("html", "json"));

    assertThat(result)
        .containsEntry("projectId", PROJECT_ID)
        .containsEntry("scanTaskId", SCAN_TASK_ID);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> reports = (List<Map<String, Object>>) result.get("reports");
    assertThat(reports).hasSize(2);
    assertThat(reports.get(0))
        .containsEntry("id", 601L)
        .containsEntry("name", "report.html")
        .containsEntry("format", "html");
    assertThat(reports.get(1))
        .containsEntry("id", 602L)
        .containsEntry("name", "report.json")
        .containsEntry("format", "json");
    assertThat((List<?>) result.get("failures")).isEmpty();

    // 项目与扫描查询都必须带租户约束（tenant scoping）
    ArgumentCaptor<String> querySql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(2)).query(querySql.capture(), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID));
    assertThat(querySql.getAllValues())
        .anySatisfy(sql -> assertThat(sql).contains("FROM project").contains("tenant_id = ?"));
    assertThat(querySql.getAllValues())
        .anySatisfy(sql -> assertThat(sql)
            .contains("FROM scan_task").contains("tenant_id = ?")
            .contains("UPPER(status) = 'COMPLETED'"));

    // formats 原样透传；report.json 内容原样传给扫描服务
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> reportPayload =
        ArgumentCaptor.forClass(Map.class);
    verify(engineClient).renderStandardReport(reportPayload.capture(),
        eq(List.of("html", "json")));
    assertThat(reportPayload.getValue())
        .containsEntry("project_name", "demo-project");

    ArgumentCaptor<PutObjectArgs> putArgs = ArgumentCaptor.forClass(PutObjectArgs.class);
    verify(minioClient, times(2)).putObject(putArgs.capture());
    assertThat(putArgs.getAllValues())
        .allSatisfy(args -> assertThat(args.object()).startsWith("reports/standard/7/30/"));

    verify(jdbcTemplate, times(2))
        .update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verify(auditService).record(isNull(), eq(AuditService.ACTION_STANDARD_REPORT_EXPORT),
        eq("project"), eq(String.valueOf(PROJECT_ID)), any());
  }

  @Test
  void 项目不属于当前租户_返回NotFound且不读扫描() throws Exception {
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(jdbcTemplate.query(contains("FROM project"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("html")))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining(String.valueOf(PROJECT_ID));
    verify(engineClient, never()).renderStandardReport(any(), any());
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void 没有已完成扫描_返回可读400错误() throws Exception {
    stubProjectAndScan();
    when(jdbcTemplate.query(contains("FROM scan_task"), any(RowMapper.class),
        eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("html")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("还没有已完成的扫描");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
    verify(engineClient, never()).renderStandardReport(any(), any());
  }

  @Test
  void reportJson缺失_返回可读400错误() throws Exception {
    stubProjectAndScan();
    when(jdbcTemplate.query(contains("FROM report"), any(RowMapper.class),
        eq(SCAN_TASK_ID))).thenReturn(List.of());

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("html")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("report.json");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
    verify(engineClient, never()).renderStandardReport(any(), any());
  }

  @Test
  void reportJson不可读_返回可读400错误() throws Exception {
    stubProjectAndScan();
    when(jdbcTemplate.query(contains("FROM report"), any(RowMapper.class),
        eq(SCAN_TASK_ID))).thenReturn(List.of("results/scan_1/report.json"));
    when(minioClient.getObject(any(GetObjectArgs.class)))
        .thenThrow(new IOException("minio down"));

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("html")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("report.json")
        .hasMessageContaining("minio down");
    verify(engineClient, never()).renderStandardReport(any(), any());
  }

  @Test
  void 部分失败_成功的登记失败项进failures() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    stubInsert();
    stubRenderer(scannerResponse(
        List.of(file("html", "report.html", "<html>demo</html>")),
        List.of(failure("pdf", "当前环境未安装 Playwright，无法生成 PDF"))));

    Map<String, Object> result = service.generate(PROJECT_ID, List.of("html", "pdf"));

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> reports = (List<Map<String, Object>>) result.get("reports");
    assertThat(reports).hasSize(1);
    assertThat(reports.get(0)).containsEntry("id", 601L).containsEntry("format", "html");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> failures = (List<Map<String, Object>>) result.get("failures");
    assertThat(failures).containsExactly(
        failure("pdf", "当前环境未安装 Playwright，无法生成 PDF"));
    verify(minioClient, times(1)).putObject(any(PutObjectArgs.class));
    verify(jdbcTemplate, times(1))
        .update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verify(auditService).record(isNull(), eq(AuditService.ACTION_STANDARD_REPORT_EXPORT),
        eq("project"), eq(String.valueOf(PROJECT_ID)), any());
  }

  @Test
  void 全部失败_返回可读502且不登记() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    stubRenderer(scannerResponse(List.of(),
        List.of(failure("pdf", "当前环境未安装 Playwright，无法生成 PDF"))));

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("pdf")))
        .isInstanceOf(ResponseStatusException.class)
        .satisfies(ex -> {
          ResponseStatusException rse = (ResponseStatusException) ex;
          assertThat(rse.getStatusCode().value()).isEqualTo(502);
          assertThat(rse.getReason())
              .contains("所有报告格式均生成失败")
              .contains("Playwright");
        });
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
    verify(jdbcTemplate, never())
        .update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verify(auditService, never()).record(any(), any(), any(), any(), any());
  }

  @Test
  void 扫描服务不可用_返回可读502() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    when(engineClient.renderStandardReport(any(), any()))
        .thenThrow(new IllegalStateException("connect timed out"));

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("html")))
        .isInstanceOf(ResponseStatusException.class)
        .satisfies(ex -> {
          ResponseStatusException rse = (ResponseStatusException) ex;
          assertThat(rse.getStatusCode().value()).isEqualTo(502);
          assertThat(rse.getReason())
              .contains("扫描服务不可用")
              .contains("connect timed out");
        });
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
  }

  @Test
  void 扫描服务4xx_原样转可读400() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    when(engineClient.renderStandardReport(any(), any()))
        .thenThrow(new IllegalArgumentException("不支持的格式: docx；可用格式: html、json、pdf"));

    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of("docx")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("docx");
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
  }

  @Test
  void formats为空_直接400且不访问存储() {
    assertThatThrownBy(() -> service.generate(PROJECT_ID, List.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("formats");
    verifyNoInteractions(jdbcTemplate);
    verify(engineClient, never()).renderStandardReport(any(), any());
  }

  @Test
  void formats按请求原样透传_包括pdf() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    stubInsert();
    stubRenderer(scannerResponse(
        List.of(file("json", "report.json", "{}")),
        List.of(failure("pdf", "Playwright 未安装"))));

    service.generate(PROJECT_ID, List.of("pdf", "json"));

    verify(engineClient).renderStandardReport(any(), eq(List.of("pdf", "json")));
  }

  @Test
  void 扫描服务漏返回格式_记入failures而非假装成功() throws Exception {
    stubProjectAndScan();
    stubReportJsonLookupAndRead();
    stubInsert();
    stubRenderer(scannerResponse(
        List.of(file("html", "report.html", "<html>demo</html>")),
        List.of()));

    Map<String, Object> result = service.generate(PROJECT_ID, List.of("html", "json"));

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> reports = (List<Map<String, Object>>) result.get("reports");
    assertThat(reports).hasSize(1);
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> failures = (List<Map<String, Object>>) result.get("failures");
    assertThat(failures).hasSize(1);
    assertThat(failures.get(0)).containsEntry("format", "json");
    assertThat(String.valueOf(failures.get(0).get("reason"))).contains("未返回");
  }
}
