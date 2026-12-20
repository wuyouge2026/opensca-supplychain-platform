package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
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
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 扫描回调的 finding 入库失败处理（2026-12 审计 P1-2）。
 *
 * <p>背景：{@code applyCallback} 先把任务写成 COMPLETED，再解析结果 JSON 入库 finding/资产/SBOM，
 * 整段包在吞异常的 try/catch 里——入库失败时任务仍显示完成、error_message 为空，界面无任何线索。
 * 修复口径：catch 里把可读提示回写到 scan_task.error_message（按 business_task_id 定位，
 * 与状态行 UPDATE 同款 WHERE），提示带 reingest 重放入口；不改状态（结果 JSON 本身已落对象存储，
 * 重放可救）、不重抛（回调来自 scanner，保持既有降级语义）。
 *
 * <p>mock 形态沿用 {@code ScanServiceRetestCallbackTest}：jdbcTemplate 全 mock、
 * queryForObject 桩任务行；MinIO 结果流用 {@code ScanServiceArtifactHashTest} 同款
 * GetObjectResponse mock（GetObjectResponse 无 builder）。
 */
class ScanServiceTest {

  private static final long TASK_ID = 42L;
  private static final String BUSINESS_TASK_ID = "scan_abc123";
  private static final long PROJECT_ID = 50L;

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private MinioClient minioClient;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    findingService = mock(FindingService.class);
    minioClient = mock(MinioClient.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    scanService =
        new ScanService(
            jdbcTemplate,
            new JsonSupport(new ObjectMapper()),
            mock(ScannerClient.class),
            minioClient,
            new AppProperties(),
            findingService,
            mock(AuditService.class),
            tenantScope,
            mock(AiConfigService.class),
            mock(AssetService.class));
    ScanTaskDto task =
        new ScanTaskDto(
            TASK_ID, BUSINESS_TASK_ID, PROJECT_ID, "Demo", "scan-1", "uploads/biz/x.zip",
            "results/biz", "x.zip", List.of("json"), "RUNNING", 50, Map.of(), "",
            List.of(), "", Instant.now(), Instant.now());
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(task);
  }

  /** COMPLETED 回调：report.json 是明细键（回调链会读它做 finding/资产入库）。 */
  private static ScannerCallbackController.ScannerCallbackRequest completedCallback() {
    return new ScannerCallbackController.ScannerCallbackRequest(
        BUSINESS_TASK_ID, "scan-1", "COMPLETED", 100, null, Map.of(),
        "results/biz/result.json", List.of("results/biz/report.json"), null);
  }

  /** 把 MinIO 结果 JSON 流指到本地字节（GetObjectResponse 无 builder：mock 实例，既有测试同口径）。 */
  private void stubDetailJson(byte[] bytes) throws Exception {
    io.minio.GetObjectResponse response = mock(io.minio.GetObjectResponse.class);
    when(response.read(any(byte[].class), any(Integer.class), any(Integer.class)))
        .thenAnswer(inv -> {
          byte[] buf = inv.getArgument(0);
          int off = inv.getArgument(1);
          int len = inv.getArgument(2);
          int n = Math.min(len, bytes.length);
          if (n <= 0) {
            return -1;
          }
          System.arraycopy(bytes, 0, buf, off, n);
          return n;
        });
    when(minioClient.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(response);
  }

  /** 捕获全部 jdbcTemplate.update 调用（SQL 文本 + 绑定参数）。 */
  private record CapturedUpdates(List<String> sqls, List<Object[]> allArgs) {

    /** 定位「结果解析入库失败」回写语句的下标；不存在返回 -1。 */
    int indexOfWriteback() {
      for (int i = 0; i < allArgs.size(); i++) {
        for (Object arg : allArgs.get(i)) {
          if (arg instanceof String message && message.startsWith("结果解析入库失败")) {
            return i;
          }
        }
      }
      return -1;
    }
  }

  private CapturedUpdates capturedUpdates() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce()).update(sql.capture(), args.capture());
    return new CapturedUpdates(sql.getAllValues(), args.getAllValues());
  }

  @Test
  void completed回调_入库失败_回写error_message并引导reingest不改状态() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    doThrow(new RuntimeException("数据库连接中断")).when(findingService)
        .ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());

    scanService.applyCallback(completedCallback());

    CapturedUpdates updates = capturedUpdates();
    // 第一条仍是回调状态行：任务状态保持 COMPLETED（结果 JSON 已落对象存储，不改语义）
    assertThat(updates.sqls().get(0)).contains("UPDATE scan_task").contains("status = ?");
    assertThat(updates.allArgs().get(0)).contains("COMPLETED");

    // 回写语句存在：参数首项是可读提示（含原始异常信息 + reingest 重放入口）
    int writebackIndex = updates.indexOfWriteback();
    assertThat(writebackIndex)
        .as("入库失败时必须有一条 jdbcTemplate.update 把「结果解析入库失败：…」写进 error_message")
        .isGreaterThanOrEqualTo(0);
    assertThat(updates.sqls().get(writebackIndex))
        .contains("UPDATE scan_task")
        .contains("error_message")
        .contains("WHERE business_task_id = ?");
    Object[] writebackArgs = updates.allArgs().get(writebackIndex);
    assertThat((String) writebackArgs[0])
        .startsWith("结果解析入库失败：")
        .contains("数据库连接中断")
        .endsWith("；可用 POST /api/scans/" + TASK_ID + "/reingest 重放入库");
    // 按 business_task_id 定位（与状态行 UPDATE 同款 WHERE）：末参是回调的业务任务号
    assertThat(writebackArgs[writebackArgs.length - 1]).isEqualTo(BUSINESS_TASK_ID);

    // 不重抛：回调正常返回（走到这里即通过），scanner 侧不受影响
    verify(findingService).ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());
  }

  @Test
  void completed回调_入库失败_异常message超300字符被截断() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    // 400 字符异常 message：300 截断点之后的内容（TAIL_BEYOND_300）不得出现在回写里
    String longMessage = "X".repeat(300) + "TAIL_BEYOND_300";
    doThrow(new RuntimeException(longMessage)).when(findingService)
        .ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());

    scanService.applyCallback(completedCallback());

    CapturedUpdates updates = capturedUpdates();
    int writebackIndex = updates.indexOfWriteback();
    assertThat(writebackIndex).as("截断用例同样要求回写存在").isGreaterThanOrEqualTo(0);
    String message = (String) updates.allArgs().get(writebackIndex)[0];
    String prefix = "结果解析入库失败：";
    String suffix = "；可用 POST /api/scans/" + TASK_ID + "/reingest 重放入库";
    assertThat(message).startsWith(prefix).endsWith(suffix);
    String body = message.substring(prefix.length(), message.length() - suffix.length());
    assertThat(body).as("原始异常 message 必须截断到 300 字符").hasSize(300);
    assertThat(message).as("截断点之后的内容不得残留").doesNotContain("TAIL_BEYOND_300");
  }

  @Test
  void completed回调_入库成功_不写入库失败提示() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    when(findingService.ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap())).thenReturn(3);

    scanService.applyCallback(completedCallback());

    // 成功路径不受影响：没有任何回写语句带「结果解析入库失败」提示
    CapturedUpdates updates = capturedUpdates();
    assertThat(updates.indexOfWriteback())
        .as("入库成功时不得误写失败提示到 error_message")
        .isNegative();
    verify(findingService).ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());
  }
}
