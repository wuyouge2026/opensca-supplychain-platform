package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 扫描组件落库到资产清单的行为约束。
 *
 * <p>为什么单独测：资产中心的数据全靠这里。规则是「同项目 + 同名 + 同版本 = 同一资产」，
 * 重复扫描不能产生重复行，也不能把人工维护过的字段覆盖成空。
 */
class AssetServiceSyncTest {

  private JdbcTemplate jdbcTemplate;
  private AssetService assetService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    assetService = new AssetService(jdbcTemplate, mock(AuditService.class), mock(TenantScope.class),
        new CustomerScope(jdbcTemplate, mock(TenantScope.class)));
  }

  @Test
  void sync_项目为空_跳过不写库() {
    int synced = assetService.syncComponentsFromScan(null, List.of(Map.of("name", "lodash", "version", "1.0.0")));

    assertThat(synced).isZero();
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void sync_组件为空_跳过不写库() {
    int synced = assetService.syncComponentsFromScan(7L, List.of());

    assertThat(synced).isZero();
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void sync_组件无名称_跳过() {
    int synced = assetService.syncComponentsFromScan(7L, List.of(Map.of("version", "1.0.0")));

    assertThat(synced).isZero();
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void sync_不存在时插入_并带上语言与许可证() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), eq(7L), eq("lodash"), eq("4.17.20")))
        .thenReturn(List.of());

    int synced = assetService.syncComponentsFromScan(7L, List.of(Map.of(
        "name", "lodash",
        "version", "4.17.20",
        "language", "npm",
        "purl", "pkg:npm/lodash@4.17.20",
        "license_spdx_id", "MIT")));

    assertThat(synced).isEqualTo(1);
    verify(jdbcTemplate).update(anyString(), eq(7L), eq("lodash"), eq("4.17.20"), eq("npm"),
        eq("pkg:npm/lodash@4.17.20"), eq("MIT"));
  }

  @Test
  void sync_许可证缺失时回落license_name() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), eq(7L), eq("flask"), eq("0.12.2")))
        .thenReturn(List.of());

    assetService.syncComponentsFromScan(7L, List.of(Map.of(
        "name", "flask", "version", "0.12.2", "language", "python-pkg", "license_name", "BSD-3-Clause")));

    verify(jdbcTemplate).update(anyString(), eq(7L), eq("flask"), eq("0.12.2"), eq("python-pkg"), eq(""),
        eq("BSD-3-Clause"));
  }

  @Test
  void sync_已存在时只补齐空字段_不新增行() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), eq(7L), eq("lodash"), eq("4.17.20")))
        .thenReturn(List.of(42L));

    int synced = assetService.syncComponentsFromScan(7L, List.of(Map.of(
        "name", "lodash", "version", "4.17.20", "language", "npm", "license_spdx_id", "MIT")));

    assertThat(synced).isEqualTo(1);
    verify(jdbcTemplate, times(1)).update(anyString(), any(Object[].class));
    // 更新走的是 IF(空则填) 语义，最后一个是资产 id
    verify(jdbcTemplate).update(anyString(), eq("npm"), eq(""), eq("MIT"), eq(42L));
  }

  @Test
  void sync_多个组件_逐个处理且全部同名不同版本视为不同资产() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any())).thenReturn(List.of());

    int synced = assetService.syncComponentsFromScan(7L, List.of(
        Map.of("name", "lodash", "version", "4.17.20"),
        Map.of("name", "lodash", "version", "4.17.21"),
        Map.of("name", "PyYAML", "version", "5.1")));

    assertThat(synced).isEqualTo(3);
    verify(jdbcTemplate, times(3)).update(anyString(), any(Object[].class));
  }
}
