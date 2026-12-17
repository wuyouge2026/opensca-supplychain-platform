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
import org.springframework.mock.web.MockMultipartFile;

/**
 * 自定义规则目录断链修复（2026-12-17）：{@code custom_rules_path} 必须真正到达扫描器。
 *
 * <p>断链复盘：前端 Scan.jsx 一直提交 customRulesDir，buildScanRequest 也在 JSON 体里
 * 发了 {@code custom_rules_path}，但 ScannerTaskRequest 没有这个字段、multipart 入口也没有
 * 这个参数——值在 Spring 侧被静默丢弃，扫描器侧 {@code fastapi_app.py} 消费
 * {@code req.custom_rules_path} 永远拿到空串。本测试锁死修复后的链路：
 *
 * <ol>
 *   <li>JSON 入口（CreateObjectScanRequest）→ ScanService → ScannerTaskRequest；</li>
 *   <li>multipart 入口（ScanController#create）→ CreateScanRequest → ScanService → ScannerTaskRequest；</li>
 *   <li>空白值透传为空串（不是 null）：scanner 侧按字符串字段消费，null 语义未定义；</li>
 *   <li>派发配置落库 customRulesPath，复测沿用同一目录（复测结论只在引擎/规则口径一致时成立）。</li>
 * </ol>
 */
class ScanServiceCustomRulesPathTest {

  private JdbcTemplate jdbcTemplate;
  private ScannerClient scannerClient;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    scannerClient = mock(ScannerClient.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    AiConfigService aiConfigService = mock(AiConfigService.class);
    when(aiConfigService.effectiveConfig()).thenReturn(Map.of());

    scanService = new ScanService(
        jdbcTemplate,
        // 真实 JsonSupport：dispatch_json 的写入（write）与复测还原（readMap）走真序列化——
        // mock 的 write/readMap 返回 null 会把断言变成"null != null"的假失败
        new JsonSupport(new ObjectMapper()),
        scannerClient,
        mock(io.minio.MinioClient.class),
        new AppProperties(),
        mock(FindingService.class),
        mock(AuditService.class),
        tenantScope,
        aiConfigService,
        mock(AssetService.class));

    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 7L));
          return 1;
        });
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ScanTaskDto(
            7L, "biz-1", null, "Demo", "scan-1", "uploads/biz-1/x.zip", "results/biz-1",
            "x.zip", List.of("json"), "QUEUED", 5, Map.of(), "", List.of(), "",
            Instant.now(), Instant.now()));
    when(scannerClient.createTask(any()))
        .thenReturn(new ScannerClient.ScannerTaskResponse(
            "biz-1", "scan-1", "queued", "任务已接收", 1));
  }

  private String capturedCustomRulesPath() {
    ArgumentCaptor<ScannerClient.ScannerTaskRequest> captor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(captor.capture());
    return captor.getValue().custom_rules_path();
  }

  @Test
  void json入口_自定义规则目录透传到scanner请求() {
    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null, "/app/data/custom-rules/team"));

    assertThat(capturedCustomRulesPath()).isEqualTo("/app/data/custom-rules/team");
  }

  @Test
  void json入口_空白值透传为空串不是null() {
    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null, "   "));

    assertThat(capturedCustomRulesPath()).isEmpty();
  }

  @Test
  void json入口_未传时默认空串() {
    // 9 参兼容构造器（既有调用方）：customRulesPath 缺省 = 不指定规则目录
    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null));

    assertThat(capturedCustomRulesPath()).isEmpty();
  }

  @Test
  void multipart入口_自定义规则目录经CreateScanRequest透传到scanner请求() {
    MockMultipartFile file =
        new MockMultipartFile("file", "x.zip", "application/zip", "zip-content".getBytes());

    scanService.createTask(
        new ScanController.CreateScanRequest(
            null, "Demo", "json", "default", false, null, null,
            "/app/data/custom-rules/team",
            // 兼容构造器尾部固定值：dast/repo/iast/fuzzing/scanScope 全空
            "", "", false, "", "", false, "", "", "all", file));

    assertThat(capturedCustomRulesPath()).isEqualTo("/app/data/custom-rules/team");
  }

  @Test
  void multipart入口_空白值透传为空串不是null() {
    MockMultipartFile file =
        new MockMultipartFile("file", "x.zip", "application/zip", "zip-content".getBytes());

    scanService.createTask(
        new ScanController.CreateScanRequest(
            null, "Demo", "json", "default", false, null, null,
            "  ",
            "", "", false, "", "", false, "", "", "all", file));

    assertThat(capturedCustomRulesPath()).isEmpty();
  }

  @Test
  void 复测任务_沿用原任务的自定义规则目录() {
    Map<String, Object> persisted = Map.ofEntries(
        Map.entry("reportTemplate", "default"),
        Map.entry("enableAi", false),
        Map.entry("customRulesPath", "/app/data/custom-rules/team"),
        Map.entry("detectors", Map.ofEntries(
            Map.entry("cnVuln", true),
            Map.entry("malicious", true),
            Map.entry("sourceRisk", true),
            Map.entry("versionPolicy", true),
            Map.entry("licenseCheck", true),
            Map.entry("secretScan", false),
            Map.entry("provenanceCheck", false),
            Map.entry("codeClone", false),
            Map.entry("containerCheck", false),
            Map.entry("lifecycleCheck", false),
            Map.entry("activityCheck", false),
            Map.entry("cicdCheck", false),
            Map.entry("misconfig", false))));
    ScanService.RetestSource source =
        new ScanService.RetestSource(
            50L,
            "Demo",
            "uploads/biz/x.zip",
            "x.zip",
            List.of("json"),
            new JsonSupport(new ObjectMapper()).write(persisted),
            "COMPLETED");
    // 复测带 projectId=50：createAndDispatch 的归属校验会查一次项目/客户归属
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenReturn(Map.of("id", 50L, "customer_id", 1L));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(source)
        .thenReturn(new ScanTaskDto(
            7L, "biz-retest", 50L, "Demo", "scan-2", "uploads/biz/x.zip", "results/biz-retest",
            "x.zip", List.of("json"), "QUEUED", 5, Map.of(), "", List.of(), "",
            Instant.now(), Instant.now()));

    scanService.createRetestTask(38L);

    assertThat(capturedCustomRulesPath()).isEqualTo("/app/data/custom-rules/team");
  }

  @Test
  void 落库的dispatch_json记录customRulesPath供复测沿用() {
    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null, "/app/data/custom-rules/team"));

    ArgumentCaptor<Object> configCaptor = ArgumentCaptor.forClass(Object.class);
    verify(jdbcTemplate).update(
        eq("UPDATE scan_task SET dispatch_json = CAST(? AS JSON) WHERE id = ?"),
        configCaptor.capture(),
        eq(7L));
    assertThat((String) configCaptor.getValue())
        .contains("\"customRulesPath\":\"/app/data/custom-rules/team\"");
  }

  @Test
  void 落库的dispatch_json_空目录不写键_避免无意义累积() {
    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null, ""));

    ArgumentCaptor<Object> configCaptor = ArgumentCaptor.forClass(Object.class);
    verify(jdbcTemplate).update(
        eq("UPDATE scan_task SET dispatch_json = CAST(? AS JSON) WHERE id = ?"),
        configCaptor.capture(),
        eq(7L));
    assertThat((String) configCaptor.getValue()).doesNotContain("customRulesPath");
  }
}
