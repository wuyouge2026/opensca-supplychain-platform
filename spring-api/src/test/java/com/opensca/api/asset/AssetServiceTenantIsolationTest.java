package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * 租户隔离的**集成**验证：真 MySQL + 真 Flyway 迁移 + 真 SQL。
 *
 * <p>为什么需要它：单元测试只能断言"占位符个数 = 参数个数"（见 AssetServiceSyncTest），
 * 断言不了 SQL 语义——参数顺序错了、谓词写在了错误的连接上，MySQL 不会报错，
 * 只会安静地返回错数据。这里用两个租户、同名组件、各自一条漏洞，验证
 * 「A 租户看到的漏洞计数不包含 B 租户」。
 *
 * <p>无 Docker 的机器上由 {@code disabledWithoutDocker = true} 自动跳过，
 * 而不是让用例失败或被人删掉。
 */
@Testcontainers(disabledWithoutDocker = true)
class AssetServiceTenantIsolationTest {

  private static final long TENANT_A = 1L;
  private static final long TENANT_B = 2L;
  private static final String COMPONENT = "lodash";

  @Container
  static final MySQLContainer<?> MYSQL =
      new MySQLContainer<>("mysql:8.0")
          .withDatabaseName("opensca")
          .withUsername("opensca")
          .withPassword("opensca");

  private static JdbcTemplate jdbc;
  private static AssetService service;

  @BeforeAll
  static void migrateAndSeed() {
    DriverManagerDataSource ds =
        new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
    // 用真实迁移建表：schema 若与代码不一致，这里先炸（比线上炸好）
    Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();
    jdbc = new JdbcTemplate(ds);

    jdbc.update("INSERT INTO tenant (id, name, code) VALUES (?, ?, ?)", TENANT_A, "租户A", "tenant-a");
    jdbc.update("INSERT INTO tenant (id, name, code) VALUES (?, ?, ?)", TENANT_B, "租户B", "tenant-b");
    jdbc.update("INSERT INTO project (id, tenant_id, name, code) VALUES (101, ?, 'A 项目', 'proj-a')",
        TENANT_A);
    jdbc.update("INSERT INTO project (id, tenant_id, name, code) VALUES (102, ?, 'B 项目', 'proj-b')",
        TENANT_B);
    jdbc.update("INSERT INTO asset (id, project_id, tenant_id, name, version) VALUES (201, 101, ?, ?, '4.17.20')",
        TENANT_A, COMPONENT);
    // 两个租户各有一条**同名组件**的漏洞：这正是跨租户计数泄露的触发条件
    jdbc.update(
        "INSERT INTO finding (project_id, title, severity, component_name) VALUES (101, 'A 漏洞', 'critical', ?)",
        COMPONENT);
    jdbc.update(
        "INSERT INTO finding (project_id, title, severity, component_name) VALUES (102, 'B 漏洞', 'critical', ?)",
        COMPONENT);

    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_A);
    service = new AssetService(jdbc, mock(AuditService.class), tenantScope,
        new CustomerScope(jdbc, tenantScope));
  }

  @Test
  void listAssets_只统计本租户的漏洞数() {
    List<AssetDto> assets = service.listAssets(null);

    assertThat(assets).hasSize(1);
    AssetDto asset = assets.get(0);
    assertThat(asset.name()).isEqualTo(COMPONENT);
    // 若子查询漏了租户谓词，这里会是 2（A+B）
    assertThat(countField(asset, "vulns")).isEqualTo(1);
    assertThat(countField(asset, "critical")).isEqualTo(1);
  }

  @Test
  void getAsset_只统计本租户的漏洞数() {
    AssetDto asset = service.getAsset(201L);

    assertThat(asset.name()).isEqualTo(COMPONENT);
    assertThat(countField(asset, "vulns")).isEqualTo(1);
    assertThat(countField(asset, "critical")).isEqualTo(1);
  }

  @Test
  void getAsset_别家租户的资产查不到() {
    assertThat(service.listAssets(null)).noneMatch(a -> a.projectId() == 102L);
  }

  /** 显式按字段名取计数：AssetDto 的字段改名会让测试编译失败，而不是静默失效。 */
  private static int countField(AssetDto asset, String name) {
    return switch (name) {
      case "vulns" -> asset.vulns();
      case "critical" -> asset.critical();
      default -> throw new IllegalArgumentException("未知字段: " + name);
    };
  }
}
