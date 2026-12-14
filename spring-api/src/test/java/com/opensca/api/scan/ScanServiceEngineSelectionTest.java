package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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
 * 引擎勾选在 Service 侧的透传与拒绝（2026-12-14）。
 *
 * <p>纯 JUnit 5 + Mockito + AssertJ，不起 Spring 上下文（见任务约束）。覆盖三件事：
 *
 * <ul>
 *   <li>勾选列表被原样放进 {@link ScannerClient.ScannerTaskRequest#enabled_engines()}
 *   <li>未传（null）时仍是 null——不是空数组，也不是"全量列表"
 *   <li>非法值抛 {@link IllegalArgumentException}（全局异常处理转 400），且在调用
 *       scanner 之前就失败（不产生"已建任务 + 坏参数"的中间态）
 * </ul>
 */
class ScanServiceEngineSelectionTest {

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
        mock(JsonSupport.class),
        scannerClient,
        mock(io.minio.MinioClient.class),
        new AppProperties(),
        mock(FindingService.class),
        mock(AuditService.class),
        tenantScope,
        aiConfigService,
        mock(AssetService.class));

    // 建任务：JdbcTemplate 用 KeyHolder 回传自增 id（真实实现会填充，mock 需自己塞）
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder holder = invocation.getArgument(1);
          holder.getKeyList().add(Map.of("id", 7L));
          return 1;
        });
    // 派发成功后 createAndDispatch 会回读一次任务
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ScanTaskDto(
            7L, "biz-1", null, "Demo", "scan-1", "uploads/biz-1/x.zip", "results/biz-1",
            "x.zip", List.of("json"), "QUEUED", 5, Map.of(), "", List.of(), "",
            Instant.now(), Instant.now()));
    when(scannerClient.createTask(any()))
        .thenReturn(new ScannerClient.ScannerTaskResponse(
            "biz-1", "scan-1", "queued", "任务已接收", 1));
  }

  private ScanController.CreateObjectScanRequest objectRequest(List<String> enabledEngines) {
    return new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
        enabledEngines, null);
  }

  private List<String> capturedEngines() {
    ArgumentCaptor<ScannerClient.ScannerTaskRequest> captor =
        ArgumentCaptor.forClass(ScannerClient.ScannerTaskRequest.class);
    verify(scannerClient).createTask(captor.capture());
    return captor.getValue().enabled_engines();
  }

  @Test
  void enabledEnginesPassedThroughToScannerRequest() {
    scanService.createObjectTask(objectRequest(List.of("trivy", "semgrep")));

    assertThat(capturedEngines()).containsExactly("trivy", "semgrep");
  }

  @Test
  void absentEnabledEnginesStayNull() {
    scanService.createObjectTask(objectRequest(null));

    // null = 不传字段 = scanner 侧全部引擎按现有逻辑跑（零行为变化）
    assertThat(capturedEngines()).isNull();
  }

  @Test
  void blankAndDuplicateEntriesAreNormalised() {
    scanService.createObjectTask(objectRequest(List.of(" trivy ", "trivy", "semgrep")));

    assertThat(capturedEngines()).containsExactly("trivy", "semgrep");
  }

  @Test
  void unknownEngineRejectedBeforeCallingScanner() {
    assertThatThrownBy(() -> scanService.createObjectTask(objectRequest(List.of("nope"))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("未知的扫描引擎")
        .hasMessageContaining("nope")
        .hasMessageContaining("trivy");

    // 400 必须在创建/派发之前发生：不留下"已建任务 + 坏参数"的中间态
    verify(scannerClient, never()).createTask(any());
    verify(jdbcTemplate, never())
        .update(any(PreparedStatementCreator.class), any(KeyHolder.class));
  }

  @Test
  void emptySelectionRejectedBeforeCallingScanner() {
    assertThatThrownBy(() -> scanService.createObjectTask(objectRequest(List.of())))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能为空");

    verify(scannerClient, never()).createTask(any());
  }
}
