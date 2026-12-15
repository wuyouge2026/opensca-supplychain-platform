package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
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
    // tenant_id 从 project 派生（子查询），参数顺序：project_id, project_id, name, version, ecosystem, purl, license
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(insertSql.capture(), eq(7L), eq(7L), eq("lodash"), eq("4.17.20"), eq("npm"),
        eq("pkg:npm/lodash@4.17.20"), eq("MIT"));
    assertThat(insertSql.getValue())
        .contains("INSERT INTO asset (project_id, tenant_id, name, version, ecosystem, purl, license)")
        .contains("(SELECT tenant_id FROM project WHERE id = ?)");
  }

  @Test
  void sync_许可证缺失时回落license_name() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), eq(7L), eq("flask"), eq("0.12.2")))
        .thenReturn(List.of());

    assetService.syncComponentsFromScan(7L, List.of(Map.of(
        "name", "flask", "version", "0.12.2", "language", "python-pkg", "license_name", "BSD-3-Clause")));

    verify(jdbcTemplate).update(anyString(), eq(7L), eq(7L), eq("flask"), eq("0.12.2"), eq("python-pkg"), eq(""),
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

  /**
   * 资产列表的两个相关子查询必须各自带租户谓词，且**参数顺序与 ? 出现顺序一致**。
   *
   * <p>为什么单独钉这一条：参数错位在 MySQL 里不会报错——只会安静地拿
   * tenantId 去比 id、拿 id 去比 tenant_id，结果是"查不到"或"查到别的租户"。
   * 没有数据库的单元测试里，唯一能验证的方式就是数占位符 + 断言参数。
   */
  @Test
  void listAssets_子查询带租户谓词且参数顺序正确() {
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(9L);
    CustomerScope customerScope = new CustomerScope(jdbcTemplate, tenantScope);
    AssetService service = new AssetService(jdbcTemplate, mock(AuditService.class), tenantScope,
        customerScope);

    service.listAssets(null);

    var invocation = mockingDetails(jdbcTemplate).getInvocations().stream()
        .filter(i -> "query".equals(i.getMethod().getName()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("listAssets 未执行查询"));

    Object[] arguments = invocation.getArguments();
    String sql = (String) arguments[0];
    // Mockito 把 varargs 展开进 arguments：前两个是 sql/mapper，其余才是 SQL 参数
    Object[] params = Arrays.copyOfRange(arguments, 2, arguments.length);

    assertThat(sql)
        .as("主键：finding.asset_id = asset.id；legacy 回退必须同时锁 project + component_name，"
            + "不能再出现只按 component_name 跨项目聚合的裸谓词")
        .contains("f.asset_id = a.id")
        .contains("f.asset_id IS NULL")
        .contains("f.project_id = a.project_id")
        .contains("f.component_name = a.name");
    assertThat(countOccurrences(sql, "f.asset_id = a.id")).isEqualTo(2);
    assertThat(countOccurrences(sql, "f.asset_id IS NULL")).isEqualTo(2);
    assertThat(sql).contains("f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)");
    // 两个子查询各一次，加上 projectFilter 片段里的一次 = 3 个占位符
    assertThat(sql.chars().filter(ch -> ch == '?').count()).isEqualTo(3);
    assertThat(params).hasSize(3);
    assertThat(params).containsExactly(9L, 9L, 9L);
  }

  @Test
  void getAsset_子查询带租户谓词且参数顺序正确() {
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(9L);
    AssetService service = new AssetService(jdbcTemplate, mock(AuditService.class), tenantScope,
        new CustomerScope(jdbcTemplate, tenantScope));

    service.getAsset(7L);

    var invocation = mockingDetails(jdbcTemplate).getInvocations().stream()
        .filter(i -> "queryForObject".equals(i.getMethod().getName()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("getAsset 未执行查询"));

    Object[] arguments = invocation.getArguments();
    String sql = (String) arguments[0];
    Object[] params = Arrays.copyOfRange(arguments, 2, arguments.length);

    assertThat(sql)
        .contains("f.asset_id = a.id")
        .contains("f.asset_id IS NULL")
        .contains("f.project_id = a.project_id")
        .contains("f.component_name = a.name");
    assertThat(countOccurrences(sql, "f.asset_id = a.id")).isEqualTo(2);
    assertThat(sql).contains("f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)");
    // 两个子查询 + a.id = ? + a.project_id IN (...tenant_id = ?) = 4
    assertThat(sql.chars().filter(ch -> ch == '?').count()).isEqualTo(4);
    assertThat(params).hasSize(4);
    assertThat(params).containsExactly(9L, 9L, 7L, 9L);
  }

  private static int countOccurrences(String text, String needle) {
    int count = 0;
    int from = 0;
    while (true) {
      int at = text.indexOf(needle, from);
      if (at < 0) {
        return count;
      }
      count++;
      from = at + needle.length();
    }
  }
}
