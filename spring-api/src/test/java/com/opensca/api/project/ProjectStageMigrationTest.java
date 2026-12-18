package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V37（project_stage 七阶段编排层，P0）的脚本口径。
 *
 * <p>与 {@code RemediationPlanMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，
 * 断言 SQL 文本而不是连库查询。守的是：列/类型/默认值、uk_stage 唯一键与两个租户/项目
 * 索引、不建外键的历史证据选择（V29/V31/V32 风格——阶段实例是编排过程的留痕，项目删除后
 * 过程记录仍可审计）、回滚只 DROP 本表。
 */
class ProjectStageMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V37__project_stage.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V37__project_stage.rollback.sql");

  @Test
  void 迁移_创建project_stage表与字段默认值() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("CREATE TABLE project_stage")
        .contains("id BIGINT NOT NULL AUTO_INCREMENT")
        .contains("tenant_id BIGINT NOT NULL")
        .contains("project_id BIGINT NOT NULL")
        .contains("stage_no INT NOT NULL")
        .contains("stage_key VARCHAR(32) NOT NULL")
        .contains("stage_name VARCHAR(100) NOT NULL")
        .contains("status VARCHAR(16) NOT NULL DEFAULT 'PENDING'")
        .contains("owner VARCHAR(120) NULL")
        .contains("note VARCHAR(500) NULL")
        .contains("started_at TIMESTAMP NULL")
        .contains("completed_at TIMESTAMP NULL")
        .contains("created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP");
  }

  @Test
  void 迁移_唯一键与租户项目索引() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("UNIQUE KEY uk_stage (project_id, stage_no)")
        .contains("KEY idx_stage_tenant (tenant_id)")
        .contains("KEY idx_stage_project (project_id)");
  }

  @Test
  void 迁移_不建project外键_保留编排过程留痕() throws IOException {
    String sql = withoutComments(readSql(MIGRATION)).toUpperCase(Locale.ROOT);

    assertThat(sql)
        .as("V29/V31/V32 风格：不建业务外键，项目删除后阶段过程留痕仍可审计")
        .doesNotContain("FOREIGN KEY")
        .doesNotContain("REFERENCES");
    assertThat(readSql(MIGRATION))
        .as("无外键的选择必须在迁移头部写明原因")
        .contains("不建")
        .contains("外键");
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
        .contains("-- 回滚脚本：见 src/main/resources/db/rollback/V37__project_stage.rollback.sql");
  }

  @Test
  void 回滚_只删本表并提示备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    assertThat(sql)
        .contains("DROP TABLE IF EXISTS project_stage")
        .as("本迁移只建了一张表，回滚不涉及授权行或其它表")
        .doesNotContain("DELETE FROM");

    String raw = readSql(ROLLBACK);
    assertThat(raw)
        .as("删表丢阶段实例与状态留痕，回滚脚本必须提示先备份")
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
