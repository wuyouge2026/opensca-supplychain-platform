package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ApiExceptionHandler;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.MinioClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * 仓库扫描的治理口径（docs/decisions 决定 7）：口径 1 = 必须归属到具体项目；口径 2 = 每项目并发上限。
 *
 * <p>为什么值得测：这两条是"放量前的闸门"。仓位错了会把 A 团队的风险算到 B 团队；
 * 没有并发闸门时 CI 多人推送会瞬时打满扫描器（而且仓库扫描比上传扫描更贵：要 clone + 全量检测）。
 */
class ScanServiceRepoScanGuardTest {

  private static final long PROJECT_ID = 50L;

  private JdbcTemplate jdbcTemplate;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    scanService =
        new ScanService(
            jdbcTemplate,
            mock(JsonSupport.class),
            mock(ScannerClient.class),
            mock(MinioClient.class),
            new AppProperties(),
            mock(FindingService.class),
            mock(AuditService.class),
            mock(TenantScope.class),
            mock(AiConfigService.class),
            mock(AssetService.class));
  }

  private ScanController.CreateRepoScanRequest repoRequest(Long projectId) {
    return new ScanController.CreateRepoScanRequest(
        projectId,
        "E2E 仓库扫描",
        "http://gitlab.intranet/group/proj.git",
        "main",
        "json",
        "default",
        false,
        null,
        new ScanController.ScanFlags(true, true, true, true, true, false, false, false, false, false, false, false, false),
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
  }

  @Test
  void rejectsWhenProjectIdMissing() {
    assertThatThrownBy(() -> scanService.createRepoTask(repoRequest(null)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("projectId");

    // 闸门在入口就把请求挡掉：不应发生任何落库/派发
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void missingProjectIdMapsTo400() {
    IllegalArgumentException error =
        catchThrowableOfType(
            () -> scanService.createRepoTask(repoRequest(null)), IllegalArgumentException.class);

    assertThat(new ApiExceptionHandler().badRequest(error).getStatusCode())
        .isEqualTo(HttpStatus.BAD_REQUEST);
  }

  @Test
  void rejectsWhenProjectQuotaExceeded() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenReturn(2L);

    assertThatThrownBy(() -> scanService.createRepoTask(repoRequest(PROJECT_ID)))
        .isInstanceOf(ResponseStatusException.class)
        .extracting(ex -> ((ResponseStatusException) ex).getStatusCode())
        .isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
  }

  @Test
  void rejectsWhenRepoUrlMissing() {
    assertThatThrownBy(
            () ->
                scanService.createRepoTask(
                    new ScanController.CreateRepoScanRequest(
                        PROJECT_ID, "p", "  ", "main", "json", "default", false, null, null,
                        "", "", false, "", "", false, "", "", "all", false)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("repoUrl");
  }

  @Test
  void quotaCheckCountsOnlyRepoScans() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenReturn(1L);

    // 只断言"查询语句限定为仓库扫描"，避免把上传扫描也算进配额（那会误伤手工扫描）
    try {
      scanService.createRepoTask(repoRequest(PROJECT_ID));
    } catch (Exception ignored) {
      // 后续派发依赖较多 mock，本用例只关心配额查询的形状
    }
    org.mockito.ArgumentCaptor<String> sql = org.mockito.ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForObject(sql.capture(), eq(Long.class), any());
    assertThat(sql.getValue()).contains("status IN ('QUEUED', 'RUNNING')");
    assertThat(sql.getValue()).contains("$.repoUrl");
  }
}
