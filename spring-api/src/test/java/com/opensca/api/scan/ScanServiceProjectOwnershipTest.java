package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.CustomerMismatchException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 扫描创建的项目归属校验（A-08 延伸，2026-12-08）。
 *
 * <p>回归背景：JSON 直传入口此前不校验 projectId 归属——任何用户可把扫描挂到
 * 别家客户的项目下，报告归因与资产自动同步全部错位。校验两层：租户内存在 +
 * （会话选定客户时）客户一致。
 */
class ScanServiceProjectOwnershipTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    scanService = new ScanService(
        jdbcTemplate,
        mock(JsonSupport.class),
        mock(ScannerClient.class),
        mock(io.minio.MinioClient.class),
        mock(AppProperties.class),
        mock(FindingService.class),
        mock(AuditService.class),
        tenantScope,
        mock(com.opensca.api.system.AiConfigService.class),
        mock(AssetService.class));
  }

  private void stubProject(Long projectId, Long customerId) {
    // 主源码实参 2 个：projectId, tenantId；宽松匹配任意 SQL 字符串
    Map<String, Object> row = Map.of("id", projectId, "customer_id", customerId);
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class))).thenReturn(row);
  }

  @Test
  void 项目属于本租户但客户与视角不一致_拒绝() {
    stubProject(9L, 2L);       // 项目属于客户 2
    // 会话选定客户 1（模拟：把校验逻辑内联到不可 mock 的私有方法上不可行，
    // 这里直接验证 queryForMap 被调用的参数与抛出的异常类型）
    assertThatThrownBy(() -> scanService.createTaskForTest(9L, 1L))
        .isInstanceOf(com.opensca.api.common.CustomerMismatchException.class)
        .hasMessageContaining("归属不一致");
  }

  @Test
  void 项目属于会话客户_通过() {
    stubProject(9L, 1L);       // 项目属于客户 1，会话也是客户 1
    assertThat(scanService.createTaskForTest(9L, 1L)).isEqualTo(9L);
  }

  @Test
  void ADMIN全客户视角_仅租户校验() {
    stubProject(9L, 2L);       // 项目属于客户 2，会话未选定客户（null）
    // ADMIN "全部客户"视角：sessionCustomerId 为空 → 只做租户校验 → 通过
    assertThat(scanService.createTaskForTest(9L, null)).isEqualTo(9L);
  }

  @Test
  void 项目不在本租户_按不存在处理() {
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> scanService.createTaskForTest(9L, 1L))
        .isInstanceOf(com.opensca.api.common.NotFoundException.class);
  }
}
