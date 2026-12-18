package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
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

/**
 * G-02 休眠引擎供给（2026-12-18）：{@code depreach_path} / {@code jelly_path}
 * 必须从配置走到扫描器。
 *
 * <p>断链复盘（任务 136）：docker-compose 注入 SCANNER_DEPREACH_PATH /
 * SCANNER_JELLY_PATH 且镜像内已装好两个引擎，但 AppProperties.Scanner 没有对应
 * 绑定、ScannerTaskRequest 没有对应字段——值停在容器环境里，扫描侧
 * DepReachStage/JellyStage 的 should_run() 永远判 False，引擎永远「未启用」。
 * 本测试锁死修复后的链路：
 *
 * <ol>
 *   <li>application.yml 绑定（SCANNER_DEPREACH_PATH / SCANNER_JELLY_PATH）→
 *       AppProperties.Scanner → ScanService → ScannerTaskRequest；</li>
 *   <li>空白值透传为空串（不是 null）：scanner 侧按字符串字段消费，null 语义未定义
 *       且 pydantic 会把 None 拒之门外；</li>
 *   <li>路径白名单兜底已在 scanner 侧成立（/opt/jelly/bin 在工具根、
 *       site-packages 在模块根，见 scan_guard._DEFAULT_TOOL_ROOTS / _DEFAULT_MODULE_ROOTS）。</li>
 * </ol>
 */
class ScanServiceDormantEnginesTest {

  private JdbcTemplate jdbcTemplate;
  private ScannerClient scannerClient;
  private AppProperties appProperties;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    scannerClient = mock(ScannerClient.class);
    appProperties = new AppProperties();
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    AiConfigService aiConfigService = mock(AiConfigService.class);
    when(aiConfigService.effectiveConfig()).thenReturn(Map.of());

    scanService = new ScanService(
        jdbcTemplate,
        new JsonSupport(new ObjectMapper()),
        scannerClient,
        mock(io.minio.MinioClient.class),
        appProperties,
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

  private ScannerClient.ScannerTaskRequest capturedRequest() {
    ArgumentCaptor<ScannerClient.ScannerTaskRequest> captor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(captor.capture());
    return captor.getValue();
  }

  @Test
  void 配置的depreach与jelly路径透传到scanner请求() {
    appProperties.getScanner().setDepreachPath("/usr/local/lib/python3.13/site-packages");
    appProperties.getScanner().setJellyPath("/opt/jelly/bin/jelly");

    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null));

    ScannerClient.ScannerTaskRequest request = capturedRequest();
    assertThat(request.depreach_path()).isEqualTo("/usr/local/lib/python3.13/site-packages");
    assertThat(request.jelly_path()).isEqualTo("/opt/jelly/bin/jelly");
  }

  @Test
  void 未配置时透传空串不是null() {
    // AppProperties 缺省即空串：镜像内引擎未预置时引擎关闭，语义与旧行为一致

    scanService.createObjectTask(
        new ScanController.CreateObjectScanRequest(
            null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
            null, null));

    ScannerClient.ScannerTaskRequest request = capturedRequest();
    assertThat(request.depreach_path()).isEmpty();
    assertThat(request.jelly_path()).isEmpty();
  }
}
