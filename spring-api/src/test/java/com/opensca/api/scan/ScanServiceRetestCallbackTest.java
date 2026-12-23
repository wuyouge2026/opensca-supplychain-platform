package com.opensca.api.scan;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * 回调收口钩子：扫描完成后在事务提交之后自动收口复测。
 *
 * <p>为什么要验「提交后」而不是就地调用：复测比对与扫描结果入库共用事务时，比对 SQL
 * 一旦出错会把整批 findings 一起回滚（历史事故）。所以回调里只能注册 afterCommit。
 */
class ScanServiceRetestCallbackTest {

  private static final long TASK_ID = 7L;
  private static final String BUSINESS_TASK_ID = "biz-1";

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    findingService = mock(FindingService.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    scanService =
        new ScanService(
            jdbcTemplate,
            new JsonSupport(new ObjectMapper()),
            mock(ScannerClient.class),
            mock(MinioClient.class),
            new AppProperties(),
            findingService,
            mock(AuditService.class),
            tenantScope,
            mock(AiConfigService.class),
            mock(AssetService.class));
    ScanTaskDto task =
        new ScanTaskDto(
            TASK_ID, BUSINESS_TASK_ID, 50L, "Demo", "scan-1", "uploads/biz/x.zip",
            "results/biz", "x.zip", List.of("json"), "RUNNING", 50, Map.of(), "",
            List.of(), "", Instant.now(), Instant.now());
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(task);
  }

  private ScannerCallbackController.ScannerCallbackRequest callback(String status, String error) {
    return new ScannerCallbackController.ScannerCallbackRequest(
        BUSINESS_TASK_ID, "scan-1", status, 100, null, Map.of(), null, List.of(), error);
  }

  private void fireAfterCommit() {
    for (TransactionSynchronization synchronization : TransactionSynchronizationManager.getSynchronizations()) {
      synchronization.afterCommit();
    }
  }

  @Test
  void completedScan_resolvesRetestsOnlyAfterCommit() {
    TransactionSynchronizationManager.initSynchronization();
    try {
      scanService.applyCallback(callback("COMPLETED", null));

      verify(findingService, never()).resolveRetestsForScan(TASK_ID);

      fireAfterCommit();

      verify(findingService).resolveRetestsForScan(TASK_ID);
    } finally {
      TransactionSynchronizationManager.clearSynchronization();
    }
  }

  @Test
  void failedScan_failsRetestsAfterCommitWithReason() {
    TransactionSynchronizationManager.initSynchronization();
    try {
      scanService.applyCallback(callback("FAILED", "容器 OOM"));

      verify(findingService, never()).failRetestsForScan(eq(TASK_ID), anyString());

      fireAfterCommit();

      verify(findingService).failRetestsForScan(TASK_ID, "容器 OOM");
    } finally {
      TransactionSynchronizationManager.clearSynchronization();
    }
  }
}
