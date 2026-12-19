package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V38（scan_task.artifact_sha256 制品哈希留档，P1 阶段门禁）的脚本口径。
 *
 * <p>与 {@link ProjectStageMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，断言 SQL 文本
 * 而不是连库查询。守的是：单列 ALTER（VARCHAR(64) NULL）、不建索引不触发全表重建、
 * 历史行保持 NULL（lazy 补算口径，不做迁移期回填）、回滚只删本列。
 */
class ProjectStageMigrationV38Test {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V38__scan_task_artifact_sha256.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V38__scan_task_artifact_sha256.rollback.sql");

  @Test
  void 迁移_给scan_task加artifact_sha256可空列() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("ALTER TABLE scan_task")
        .contains("ADD COLUMN artifact_sha256 VARCHAR(64) NULL");
  }

  @Test
  void 迁移_不做迁移期回填_历史行保持NULL() throws IOException {
    String raw = readSql(MIGRATION);

    assertThat(withoutComments(raw).toUpperCase(Locale.ROOT))
        .as("哈希在上传时计算；历史行由阶段 7 门禁惰性补算（ensureArtifactSha256），"
            + "迁移期批量读 MinIO 是本切片明确不做的")
        .doesNotContain("UPDATE scan_task SET artifact_sha256")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM");
    assertThat(raw)
        .as("lazy 补算口径必须在迁移头部写明")
        .contains("NULL")
        .contains("重新上传");
  }

  @Test
  void 迁移_头部指向回滚脚本() throws IOException {
    String raw = readSql(MIGRATION);

    assertThat(raw)
        .contains("-- 回滚脚本：见 src/main/resources/db/rollback/V38__scan_task_artifact_sha256.rollback.sql");
  }

  @Test
  void 回滚_只删本列并提示备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    assertThat(sql)
        .contains("ALTER TABLE scan_task")
        .contains("DROP COLUMN artifact_sha256")
        .as("回滚只动 scan_task 一张表的一个列")
        .doesNotContain("DROP TABLE");
    String raw = readSql(ROLLBACK);
    assertThat(raw)
        .as("删列丢已留档的制品哈希，回滚脚本必须提示先备份")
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
