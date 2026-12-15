package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * V27（资产在「项目 + 组件名 + 版本」唯一）的脚本口径。
 *
 * <p>与 {@code FindingAssetLinkMigrationTest} / {@code UserRoleBackfillMigrationTest} 同口径：
 * 纯 JUnit，不引 Spring 上下文。这里守的是脚本必须长成什么样——P0 的回填与入库关联都是
 * 「按 (project_id, name, version) 找资产」，若库里有重复行就会拿到不确定结果，该约束
 * 把这条口径钉在数据库层。
 */
class AssetUniqueMigrationTest {

  private static String migration() throws IOException {
    return Files.readString(
        Path.of("src/main/resources/db/migration/V27__asset_unique.sql"),
        StandardCharsets.UTF_8);
  }

  private static String rollback() throws IOException {
    return Files.readString(
        Path.of("src/main/resources/db/rollback/V27__asset_unique.rollback.sql"),
        StandardCharsets.UTF_8);
  }

  @Test
  void V27在资产表上加三列唯一约束() throws IOException {
    String sql = migration();
    assertThat(sql)
        .as("唯一约束必须覆盖 project_id + name + version 三列（与 P0 的回填/入库匹配口径一致）")
        .contains("UNIQUE KEY uk_asset_project_name_version")
        .contains("(project_id, name, version)");
    assertThat(sql.toUpperCase())
        .as("只加约束，不能顺手改/删数据")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM")
        .doesNotContain("TRUNCATE");
  }

  @Test
  void 迁移注释提醒重复数据会让迁移失败() throws IOException {
    assertThat(migration())
        .as("重复资产需先清理，否则迁移失败——这一点必须写在脚本里，运维手工执行时能看到")
        .contains("重复");
  }

  @Test
  void 回滚只删约束不删数据() throws IOException {
    assertThat(rollback())
        .as("回滚只删索引，不影响数据")
        .contains("DROP INDEX uk_asset_project_name_version")
        .doesNotContain("DROP TABLE");
  }
}
