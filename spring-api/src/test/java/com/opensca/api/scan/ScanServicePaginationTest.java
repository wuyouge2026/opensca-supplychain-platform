package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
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
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 任务列表分页。
 *
 * <p>回归背景：`GET /api/scans` 整表返回，74 条任务就有 212 KB（每条含 summary JSON），
 * 任务量上千后首屏明显变慢。改为可选 limit/offset 切片，保持数组返回形状不变。
 */
class ScanServicePaginationTest {

  private JdbcTemplate jdbcTemplate;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
    scanService = new ScanService(
        jdbcTemplate,
        mock(JsonSupport.class),
        mock(ScannerClient.class),
        mock(io.minio.MinioClient.class),
        mock(AppProperties.class),
        mock(FindingService.class),
        mock(AuditService.class),
        tenantScope,
        mock(AiConfigService.class),
        mock(AssetService.class));
  }

  @Test
  void 带limit时追加LIMIT与OFFSET() {
    scanService.listTasks(50, 100);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("LIMIT ? OFFSET ?");
    assertThat(params.getValue()).containsExactly(1L, 50, 100);
  }

  @Test
  void limit上限被夹到500() {
    scanService.listTasks(100000, 0);

    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(anyString(), any(RowMapper.class), params.capture());
    assertThat(params.getValue()).containsExactly(1L, 500, 0);
  }

  @Test
  void 不带limit时保持整表行为() {
    scanService.listTasks();

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).doesNotContain("LIMIT");
  }

  @Test
  void 负数offset按0处理() {
    scanService.listTasks(10, -5);

    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(anyString(), any(RowMapper.class), params.capture());
    assertThat(params.getValue()).containsExactly(1L, 10, 0);
  }

  @Test
  void limit为0视为不分页() {
    scanService.listTasks(0, 10);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).doesNotContain("LIMIT");
  }
}
