package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * V35（Copilot 消息处理过程时间线）的脚本口径。
 *
 * <p>与 {@code AssetAssessmentMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，
 * 断言 SQL 文本而不是连库。这里守的是：两列都可空（旧消息 / 历史关闭都不受阻）、
 * 不删除现有数据、头部指向回滚脚本、回滚按相反结构对称拆掉。
 */
class CopilotProcessTimelineMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V35__copilot_process_timeline.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V35__copilot_process_timeline.rollback.sql");

  @Test
  void 迁移_为消息表新增可空的过程时间线与耗时列() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("ALTER TABLE copilot_message")
        .contains("ADD COLUMN process_json MEDIUMTEXT NULL")
        .contains("ADD COLUMN duration_ms INT NULL");
  }

  @Test
  void 迁移_不删除现有数据且头部指向回滚脚本() throws IOException {
    String raw = readSql(MIGRATION);
    String upper = withoutComments(raw).toUpperCase(java.util.Locale.ROOT);

    assertThat(upper)
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM")
        .doesNotContain("TRUNCATE");
    assertThat(raw)
        .contains(
            "回滚脚本：见 src/main/resources/db/rollback/V35__copilot_process_timeline.rollback.sql");
  }

  @Test
  void 回滚_对称删除两列且不删表() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    assertThat(sql)
        .contains("ALTER TABLE copilot_message")
        .contains("DROP COLUMN process_json")
        .contains("DROP COLUMN duration_ms");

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
