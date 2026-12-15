package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * V31（资产评估字段 + tenant_id 回填）的脚本口径。
 *
 * <p>与 {@code AssetUniqueMigrationTest} / {@code FindingAssetLinkMigrationTest} 同口径：
 * 纯 JUnit，不引 Spring 上下文，断言 SQL 文本而不是连库查询。这里守的是迁移必须长成什么样：
 * 评估字段的默认值与合法集合、tenant_id 从 owning project 回填、孤儿行不能让 NOT NULL 失败、
 * 聚合索引就位、回滚按相反顺序拆掉新增物。
 */
class AssetAssessmentMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V31__asset_assessment.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V31__asset_assessment.rollback.sql");

  @Test
  void 迁移_新增评估字段与可空tenantId() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("ADD COLUMN asset_type VARCHAR(32) NOT NULL DEFAULT 'COMPONENT'")
        .contains("ADD COLUMN criticality VARCHAR(16) NOT NULL DEFAULT 'MEDIUM'")
        .contains("ADD COLUMN owner VARCHAR(120) NULL")
        .contains("ADD COLUMN tenant_id BIGINT NULL");
  }

  @Test
  void 迁移_tenantId从所属项目回填_再收紧为NOT_NULL() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .as("tenant_id 只能从 owning project 派生，不能从请求体或默认租户猜")
        .contains("UPDATE asset a JOIN project p ON p.id = a.project_id"
            + " SET a.tenant_id = p.tenant_id WHERE a.tenant_id IS NULL")
        .contains("ALTER TABLE asset MODIFY COLUMN tenant_id BIGINT NOT NULL");
  }

  @Test
  void 迁移_孤儿资产不阻塞NOT_NULL且明确记录为不可见哨兵() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .as("project 缺失/无租户的孤儿资产保留数据，回填为不对应任何真实租户的 0（fail-closed）")
        .contains("UPDATE asset SET tenant_id = 0 WHERE tenant_id IS NULL");

    String raw = readSql(MIGRATION);
    assertThat(raw)
        .as("哨兵值需要注释解释，否则后来者会把 0 当成真实租户")
        .contains("哨兵");
  }

  @Test
  void 迁移_建立聚合与租户索引() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("ADD INDEX idx_asset_project_name (project_id, name)")
        .contains("ADD INDEX idx_asset_tenant (tenant_id)");
  }

  @Test
  void 迁移_不删除现有数据且头部指向回滚脚本() throws IOException {
    String raw = readSql(MIGRATION);
    String sql = withoutComments(raw).toUpperCase(java.util.Locale.ROOT);

    assertThat(sql)
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM")
        .doesNotContain("TRUNCATE");
    assertThat(raw)
        .contains(
            "-- 回滚脚本：见 src/main/resources/db/rollback/V31__asset_assessment.rollback.sql");
  }

  @Test
  void 回滚_按相反顺序删索引与列_且不删数据() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    int dropTenantIndex = sql.indexOf("DROP INDEX idx_asset_tenant");
    int dropProjectIndex = sql.indexOf("DROP INDEX idx_asset_project_name");
    int dropTenant = sql.indexOf("DROP COLUMN tenant_id");
    int dropOwner = sql.indexOf("DROP COLUMN owner");
    int dropCriticality = sql.indexOf("DROP COLUMN criticality");
    int dropAssetType = sql.indexOf("DROP COLUMN asset_type");

    assertThat(dropTenantIndex).as("先删 tenant 索引").isGreaterThanOrEqualTo(0);
    assertThat(dropProjectIndex).as("再删 project+name 索引").isGreaterThan(dropTenantIndex);
    assertThat(dropTenant).as("tenant_id 最后加，最先删").isGreaterThanOrEqualTo(0);
    assertThat(dropOwner).isGreaterThan(dropTenant);
    assertThat(dropCriticality).isGreaterThan(dropOwner);
    assertThat(dropAssetType).isGreaterThan(dropCriticality);

    String upper = withoutComments(readSql(ROLLBACK)).toUpperCase(java.util.Locale.ROOT);
    assertThat(upper)
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM")
        .doesNotContain("TRUNCATE");
  }

  private static String normalize(String sql) {
    return sql.replaceAll("\\s+", " ").trim();
  }

  private static String withoutComments(String sql) {
    return sql.replaceAll("(?m)^[ \\t]*--.*$", "");
  }

  private static String readSql(Path path) throws IOException {
    return Files.readString(path, StandardCharsets.UTF_8);
  }
}
