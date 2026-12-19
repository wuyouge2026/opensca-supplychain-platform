package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 按任务查风险时的鉴权锚点。
 *
 * <p>回归背景：列表查询原先一律叠加
 * {@code f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)}。
 * 临时扫描（没有项目）的发现 project_id 为 NULL，该子句恒假——入库日志明明写着
 * "新增 14 条"，接口却返回 0 条（任务 107 实测）。按任务查询应以任务归属鉴权，
 * 不能再用项目子句过滤，否则这类扫描的风险永远看不到。
 *
 * <p>P3（2026-12-19）：租户谓词统一切到落库列 {@code f.tenant_id = ?}（NULL fail-closed），
 * 两条分支（按任务/按项目）都带该谓词。
 */
class FindingListScopeTest {

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    findingService = new FindingService(
        jdbcTemplate, mock(JsonSupport.class), mock(AuditService.class), tenantScope,
        new CustomerScope(jdbcTemplate, tenantScope));
  }

  @Test
  void 按任务查询_不再叠加项目过滤() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), anyLong(), anyLong()))
        .thenReturn(List.of(107L));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService.listFindings(null, null, null, 107L, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).doesNotContain("IN (SELECT id FROM project");
    assertThat(sql.getValue()).contains("f.tenant_id = ?");
    assertThat(sql.getValue()).contains("f.scan_task_id = ?");
  }

  @Test
  void 按任务查询_任务不属于本租户时拒绝() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), anyLong(), anyLong()))
        .thenReturn(List.of());

    assertThatThrownBy(() -> findingService.listFindings(null, null, null, 999L, null))
        .isInstanceOf(NotFoundException.class);

    verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class), any(Object[].class));
  }

  @Test
  void 不按任务查询时_仍走项目归属过滤() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService.listFindings(null, null, null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).contains("f.tenant_id = ?").doesNotContain("IN (SELECT id FROM project");
  }
}
