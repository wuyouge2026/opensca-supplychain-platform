package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.system.AiConfigService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.asset.AssetService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import java.lang.reflect.Method;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * A-06：上传扫描平台级并发配额（口径 2b）。
 *
 * <p>背景（扫描 #90）：单个 600MB 上传包可把 worker CPU 打满 25 分钟。仓库扫描已有
 * 项目级配额（口径 2），上传扫描原先无任何上限——对单用户成立、对多用户不成立。
 * 本测试直接驱动 {@code requireUploadScanQuota()}：平台内 QUEUED/RUNNING 上传扫描
 * 达上限 → 429；未达 → 放行。
 */
class ScanServiceUploadQuotaTest {

  private JdbcTemplate jdbcTemplate;
  private ScanService scanService;
  private Method quotaMethod;

  @BeforeEach
  void setUp() throws Exception {
    jdbcTemplate = mock(JdbcTemplate.class);
    scanService = new ScanService(
        jdbcTemplate,
        mock(JsonSupport.class),
        mock(ScannerClient.class),
        mock(MinioClient.class),
        mock(AppProperties.class),
        mock(FindingService.class),
        mock(AuditService.class),
        mock(TenantScope.class),
        mock(AiConfigService.class),
        mock(AssetService.class));
    quotaMethod = ScanService.class.getDeclaredMethod("requireUploadScanQuota");
    quotaMethod.setAccessible(true);
  }

  @Test
  void 平台内上传扫描达上限_拒绝并429() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class))).thenReturn(3L);

    assertThatThrownBy(() -> quotaMethod.invoke(scanService))
        .hasCauseInstanceOf(ResponseStatusException.class);
  }

  @Test
  void 未达上限_放行() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class))).thenReturn(2L);

    assertThatCode(() -> quotaMethod.invoke(scanService)).doesNotThrowAnyException();
  }

}
