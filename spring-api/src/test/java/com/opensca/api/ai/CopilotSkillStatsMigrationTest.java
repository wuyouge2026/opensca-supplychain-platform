package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V34（Copilot 技能使用统计表）的脚本口径。
 *
 * <p>与 {@code AssetAssessmentMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，
 * 断言 SQL 文本而不是连库查询。守的是：表结构（name 主键 + 计数 + last_used_at）、
 * 无外键、回滚先提示备份再删表。
 */
class CopilotSkillStatsMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V34__copilot_skill_stats.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V34__copilot_skill_stats.rollback.sql");

  @Test
  void 迁移_创建copilot_skill_stats表_主键为技能名() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("CREATE TABLE copilot_skill_stats")
        .contains("name VARCHAR(120) NOT NULL")
        .contains("total BIGINT NOT NULL DEFAULT 0")
        .contains("success BIGINT NOT NULL DEFAULT 0")
        .contains("failed BIGINT NOT NULL DEFAULT 0")
        .contains("last_used_at TIMESTAMP NULL")
        .contains("PRIMARY KEY (name)");
  }

  @Test
  void 迁移_默认写入语义是UPSERT计数() throws IOException {
    // 说明文档里必须写清写入语义：每次使用 upsert 计数，不做行级历史（统计面足够，YAGNI）
    String sql = normalize(withoutComments(readSql(MIGRATION)));
    assertThat(sql).doesNotContain("FOREIGN KEY").doesNotContain("REFERENCES");
    assertThat(readSql(MIGRATION)).contains("ON DUPLICATE KEY UPDATE");
  }

  @Test
  void 迁移_不删数据且头部指向回滚脚本() throws IOException {
    String raw = readSql(MIGRATION);
    String sql = withoutComments(raw).toUpperCase(Locale.ROOT);

    assertThat(sql)
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM")
        .doesNotContain("TRUNCATE");
    assertThat(raw)
        .contains("-- 回滚脚本：见 src/main/resources/db/rollback/V34__copilot_skill_stats.rollback.sql");
  }

  @Test
  void 回滚_提示备份并删表() throws IOException {
    String raw = readSql(ROLLBACK);
    assertThat(normalize(withoutComments(raw)))
        .contains("DROP TABLE IF EXISTS copilot_skill_stats");
    assertThat(raw)
        .as("统计表可重建（丢的只是历史计数），但仍提示先备份")
        .contains("备份");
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
