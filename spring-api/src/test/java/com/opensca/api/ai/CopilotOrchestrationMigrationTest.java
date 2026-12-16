package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * V36（Copilot 会话编排模式列）的脚本口径。
 *
 * <p>与 {@code CopilotProcessTimelineMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，
 * 断言 SQL 文本而不是连库。守的是：新列 NOT NULL 且带 {@code 'single'} 默认值
 * （存量会话零迁移成本地被当作单代理模式）、VARCHAR(16) 足以容纳
 * {@code single}/{@code deep} 且拒绝更长的脏值、不删除现有数据、头部指向回滚脚本、
 * 回滚对称拆列。
 */
class CopilotOrchestrationMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V36__copilot_orchestration.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V36__copilot_orchestration.rollback.sql");

  @Test
  void 迁移_为会话表新增带single默认值的编排列() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("ALTER TABLE copilot_conversation")
        .contains("ADD COLUMN orchestration VARCHAR(16) NOT NULL DEFAULT 'single'");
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
            "回滚脚本：见 src/main/resources/db/rollback/V36__copilot_orchestration.rollback.sql");
  }

  @Test
  void 回滚_对称删除编排列且不删表() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    assertThat(sql)
        .contains("ALTER TABLE copilot_conversation")
        .contains("DROP COLUMN orchestration");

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
