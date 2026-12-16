package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.MinioClient;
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
 * 派发配置落库与复测复用原任务配置（V16 dispatch_json）。
 *
 * <p>回归目标：
 * <ul>
 *   <li>每个派发任务都写 dispatch_json（reportTemplate / enableAi / detectors / DAST /
 *       repo / IAST / fuzzing / scanScope / enabledEngines），复测据此重扫；</li>
 *   <li>dispatch_json 不落任何密钥（llm key 每次派发从全局 AI 配置解析）；</li>
 *   <li>仓库扫描的复测可以只靠 dispatch_json.repoUrl 复用。</li>
 * </ul>
 */
class ScanServiceDispatchConfigTest {

  private JdbcTemplate jdbcTemplate;
  private ScannerClient scannerClient;
  private JsonSupport json;
  private AuditService auditService;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    scannerClient = mock(ScannerClient.class);
    auditService = mock(AuditService.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    AiConfigService aiConfigService = mock(AiConfigService.class);
    when(aiConfigService.effectiveConfig())
        .thenReturn(Map.of(
            "llm_enabled", true,
            "llm_api_key", "sk-secret-key",
            "llm_endpoint", "http://llm.local/v1",
            "ai_enabled", false));
    json = new JsonSupport(new ObjectMapper());
    scanService =
        new ScanService(
            jdbcTemplate,
            json,
            scannerClient,
            mock(MinioClient.class),
            new AppProperties(),
            mock(FindingService.class),
            auditService,
            tenantScope,
            aiConfigService,
            mock(AssetService.class));
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 7L));
          return 1;
        });
    when(scannerClient.createTask(any()))
        .thenReturn(new ScannerClient.ScannerTaskResponse(
            "biz", "scan-1", "queued", "任务已接收", 1));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(taskDto());
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenReturn(Map.of("id", 50L, "customer_id", 1L));
    when(jdbcTemplate.queryForObject(eq("SELECT name FROM project WHERE id = ?"), eq(String.class), eq(50L)))
        .thenReturn("Demo");
  }

  private ScanTaskDto taskDto() {
    return new ScanTaskDto(
        7L, "biz", 50L, "Demo", "scan-1", "uploads/biz/x.zip", "results/biz",
        "x.zip", List.of("json"), "QUEUED", 5, Map.of(), "", List.of(), "",
        Instant.now(), Instant.now());
  }

  private ScanController.ScanFlags flags() {
    return new ScanController.ScanFlags(
        true, true, true, true, true, true, false, false, false, false, false, false, true);
  }

  @Test
  void createObjectTask_persistsDispatchConfigWithoutSecrets() {
    ScanController.CreateObjectScanRequest request =
        new ScanController.CreateObjectScanRequest(
            null,
            "Demo",
            "uploads/biz/x.zip",
            "x.zip",
            "json",
            "standard",
            true,
            List.of("trivy"),
            flags(),
            "http://dast.local",
            "/dast",
            true,
            "/iast",
            "/iast-report",
            true,
            "/fuzz",
            "/corpus",
            "direct_only");

    scanService.createObjectTask(request);

    ArgumentCaptor<Object> configCaptor = ArgumentCaptor.forClass(Object.class);
    verify(jdbcTemplate)
        .update(
            eq("UPDATE scan_task SET dispatch_json = CAST(? AS JSON) WHERE id = ?"),
            configCaptor.capture(),
            eq(7L));
    String configJson = (String) configCaptor.getValue();
    assertThat(configJson)
        .contains("\"reportTemplate\":\"standard\"")
        .contains("\"enableAi\":true")
        .contains("\"secretScan\":true")
        .contains("\"misconfig\":true")
        .contains("\"dastUrl\":\"http://dast.local\"")
        .contains("\"iastPath\":\"/iast\"")
        .contains("\"fuzzingPath\":\"/fuzz\"")
        .contains("\"scanScope\":\"direct_only\"")
        .contains("\"enabledEngines\":[\"trivy\"]")
        .doesNotContain("sk-secret-key");

    ArgumentCaptor<ScannerClient.ScannerTaskRequest> requestCaptor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(requestCaptor.capture());
    ScannerClient.ScannerTaskRequest sent = requestCaptor.getValue();
    assertThat(sent.dast_url()).isEqualTo("http://dast.local");
    assertThat(sent.repo_url()).isEmpty();
    assertThat(sent.enable_iast()).isTrue();
    assertThat(sent.iast_report_path()).isEqualTo("/iast-report");
    assertThat(sent.enable_fuzzing()).isTrue();
    assertThat(sent.fuzzing_corpus_path()).isEqualTo("/corpus");
    assertThat(sent.scan_scope()).isEqualTo("direct_only");
    assertThat(sent.enabled_engines()).containsExactly("trivy");
    // 数据外发防护（2026-12-16）：全局 AI 配置的路径匿名化开关必须透传到 scanner
    assertThat(sent.anonymize_paths()).isTrue();
    // 密钥只在派发时从全局 AI 配置解析，不进入 dispatch_json
    assertThat(sent.llm_api_key()).isEqualTo("sk-secret-key");
  }

  @Test
  void createRetestTask_reusesPersistedEngineConfigAndRepoSource() {
    Map<String, Object> persisted = Map.ofEntries(
        Map.entry("reportTemplate", "standard"),
        Map.entry("enableAi", true),
        Map.entry("detectors", Map.ofEntries(
            Map.entry("cnVuln", true),
            Map.entry("malicious", false),
            Map.entry("sourceRisk", true),
            Map.entry("versionPolicy", true),
            Map.entry("licenseCheck", true),
            Map.entry("secretScan", true),
            Map.entry("provenanceCheck", false),
            Map.entry("codeClone", false),
            Map.entry("containerCheck", false),
            Map.entry("lifecycleCheck", false),
            Map.entry("activityCheck", false),
            Map.entry("cicdCheck", false),
            Map.entry("misconfig", true))),
        Map.entry("enabledEngines", List.of("trivy", "semgrep")),
        Map.entry("dastUrl", "http://dast.local"),
        Map.entry("dastPath", "/dast"),
        Map.entry("repoUrl", "https://gitlab.example.com/g/p.git"),
        Map.entry("repoBranch", "main"),
        Map.entry("enableIast", true),
        Map.entry("iastPath", "/iast"),
        Map.entry("iastReportPath", "/iast-report"),
        Map.entry("enableFuzzing", true),
        Map.entry("fuzzingPath", "/fuzz"),
        Map.entry("fuzzingCorpusPath", "/corpus"),
        Map.entry("scanScope", "direct_only"));
    ScanService.RetestSource source =
        new ScanService.RetestSource(
            50L,
            "Demo",
            "",
            "https://gitlab.example.com/g/p.git",
            List.of("json", "html"),
            json.write(persisted),
            "COMPLETED");
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(source)
        .thenReturn(taskDto());

    ScanService.RetestDispatch dispatch = scanService.createRetestTask(38L);

    assertThat(dispatch.configRecorded()).isTrue();
    assertThat(dispatch.task().id()).isEqualTo(7L);
    ArgumentCaptor<ScannerClient.ScannerTaskRequest> captor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(captor.capture());
    ScannerClient.ScannerTaskRequest sent = captor.getValue();
    assertThat(sent.input_object_key()).isEmpty();
    assertThat(sent.repo_url()).isEqualTo("https://gitlab.example.com/g/p.git");
    assertThat(sent.repo_branch()).isEqualTo("main");
    assertThat(sent.report_template()).isEqualTo("standard");
    assertThat(sent.enable_ai()).isTrue();
    assertThat(sent.enable_cn_vuln()).isTrue();
    assertThat(sent.enable_malicious()).isFalse();
    assertThat(sent.enable_secret_scan()).isTrue();
    assertThat(sent.enable_misconfig_check()).isTrue();
    assertThat(sent.dast_url()).isEqualTo("http://dast.local");
    assertThat(sent.enable_iast()).isTrue();
    assertThat(sent.iast_report_path()).isEqualTo("/iast-report");
    assertThat(sent.enable_fuzzing()).isTrue();
    assertThat(sent.fuzzing_corpus_path()).isEqualTo("/corpus");
    assertThat(sent.scan_scope()).isEqualTo("direct_only");
    assertThat(sent.enabled_engines()).containsExactly("trivy", "semgrep");
    assertThat(sent.formats()).containsExactly("json", "html");
    // 数据外发防护（2026-12-16）：复测未存匿名化开关时也必须默认 true（安全默认值）
    assertThat(sent.anonymize_paths()).isTrue();
  }

  /** 显式关闭路径匿名化（管理员接受外发风险）时，派发必须原样透传 false。 */
  @Test
  void createObjectTask_passesExplicitAnonymizeFalseThrough() {
    AiConfigService aiConfigService = mock(AiConfigService.class);
    when(aiConfigService.effectiveConfig())
        .thenReturn(Map.of(
            "llm_enabled", true,
            "llm_api_key", "sk-secret-key",
            "llm_endpoint", "http://llm.local/v1",
            "ai_enabled", false,
            "llm_anonymize_paths", false));
    ScanService serviceWithExplicitFalse =
        new ScanService(
            jdbcTemplate,
            json,
            scannerClient,
            mock(MinioClient.class),
            new AppProperties(),
            mock(FindingService.class),
            auditService,
            mock(TenantScope.class),
            aiConfigService,
            mock(AssetService.class));

    serviceWithExplicitFalse.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null,
            "Demo",
            "uploads/biz/x.zip",
            "x.zip",
            "json",
            "standard",
            true,
            List.of("trivy"),
            flags(),
            "http://dast.local",
            "/dast",
            true,
            "/iast",
            "/iast-report",
            true,
            "/fuzz",
            "/corpus",
            "direct_only"));

    ArgumentCaptor<ScannerClient.ScannerTaskRequest> captor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(captor.capture());
    assertThat(captor.getValue().anonymize_paths()).isFalse();
  }

  @Test
  @SuppressWarnings("unchecked")
  void createObjectTask_recordsScanCreatedAudit() {
    ScanController.CreateObjectScanRequest request =
        new ScanController.CreateObjectScanRequest(
            50L,
            "Demo",
            "uploads/biz/x.zip",
            "x.zip",
            "json",
            "default",
            false,
            null,
            new ScanController.ScanFlags(
                true, true, true, true, true, false, false, false, false, false, false, false, true));

    scanService.createObjectTask(request);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        any(),
        eq(AuditService.ACTION_SCAN_CREATED),
        eq("scan_task"),
        eq("7"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", 7L)
        .containsEntry("projectId", 50L)
        .containsEntry("source", "artifact")
        .containsEntry("formats", List.of("json"));
  }

  @Test
  @SuppressWarnings("unchecked")
  void createRepoTask_recordsScanCreatedAudit() {
    ScanController.CreateRepoScanRequest request =
        new ScanController.CreateRepoScanRequest(
            50L,
            "Demo",
            "https://gitlab.example.com/g/p.git",
            "main",
            "json,html",
            "default",
            false,
            null,
            new ScanController.ScanFlags(
                true, true, true, true, true, false, false, false, false, false, false, false, true),
            "",
            "",
            false,
            "",
            "",
            false,
            "",
            "",
            "all",
            false);

    scanService.createRepoTask(request);

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        any(),
        eq(AuditService.ACTION_SCAN_CREATED),
        eq("scan_task"),
        eq("7"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", 7L)
        .containsEntry("projectId", 50L)
        .containsEntry("source", "repo")
        .containsEntry("formats", List.of("json", "html"));
  }
}
