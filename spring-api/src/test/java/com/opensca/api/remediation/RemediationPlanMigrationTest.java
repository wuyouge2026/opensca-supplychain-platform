package com.opensca.api.remediation;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V32（整改计划实体 + remediation:manage 权限点）的脚本口径。
 *
 * <p>与 {@code AssetAssessmentMigrationTest} 同口径：纯 JUnit，不引 Spring 上下文，
 * 断言 SQL 文本而不是连库查询。守的是：字段/类型/默认值、三个索引、无外键的历史证据选择、
 * 权限点只授给 ADMIN/USER、回滚按依赖顺序拆除。
 */
class RemediationPlanMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V32__remediation_plan.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V32__remediation_plan.rollback.sql");

  @Test
  void 迁移_创建remediation_plan表与字段默认值() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("CREATE TABLE remediation_plan")
        .contains("id BIGINT NOT NULL AUTO_INCREMENT")
        .contains("tenant_id BIGINT NOT NULL")
        .contains("project_id BIGINT NOT NULL")
        .contains("finding_id BIGINT NULL")
        .contains("asset_id BIGINT NULL")
        .contains("title VARCHAR(500) NOT NULL")
        .contains("strategy VARCHAR(16) NOT NULL")
        .contains("owner VARCHAR(120) NULL")
        .contains("due_date DATE NULL")
        .contains("status VARCHAR(16) NOT NULL DEFAULT 'OPEN'")
        .contains("measures TEXT NULL")
        .contains("verification_note TEXT NULL")
        .contains("created_by VARCHAR(120)")
        .contains("verified_by VARCHAR(120) NULL")
        .contains("verified_at TIMESTAMP NULL")
        .contains("created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP")
        .contains("updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP");
  }

  @Test
  void 迁移_建立项目状态与finding三组索引() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("KEY idx_remediation_plan_project (tenant_id, project_id)")
        .contains("KEY idx_remediation_plan_status (tenant_id, status)")
        .contains("KEY idx_remediation_plan_finding (finding_id)");
  }

  @Test
  void 迁移_不建finding或project外键_保留已删除对象的处置历史() throws IOException {
    String sql = withoutComments(readSql(MIGRATION)).toUpperCase(Locale.ROOT);

    assertThat(sql)
        .as("V29/V31 风格：不建业务外键，扫描/发现删除后整改与审计证据仍可追溯")
        .doesNotContain("FOREIGN KEY")
        .doesNotContain("REFERENCES");
    assertThat(readSql(MIGRATION))
        .as("无外键的选择必须在迁移头部写明原因")
        .contains("不建")
        .contains("外键");
  }

  @Test
  void 迁移_新增remediation_manage权限点并授予ADMIN与USER() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .contains("INSERT IGNORE INTO permission (code, name, module, description)")
        .contains("'remediation:manage'")
        .contains("SELECT 'ADMIN', 'remediation:manage', 'migration' FROM permission"
            + " WHERE code = 'remediation:manage'")
        .contains("SELECT 'USER', 'remediation:manage', 'migration' FROM permission"
            + " WHERE code = 'remediation:manage'");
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
        .contains("-- 回滚脚本：见 src/main/resources/db/rollback/V32__remediation_plan.rollback.sql");
  }

  @Test
  void 回滚_先撤授权与权限点再删表_并提示备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK)));

    int deleteGrants = sql.indexOf("DELETE FROM role_permission WHERE permission = 'remediation:manage'");
    int deletePermission = sql.indexOf("DELETE FROM permission WHERE code = 'remediation:manage'");
    int dropTable = sql.indexOf("DROP TABLE IF EXISTS remediation_plan");

    assertThat(deleteGrants).as("先删 role_permission 授权行（外键指向 permission）")
        .isGreaterThanOrEqualTo(0);
    assertThat(deletePermission).isGreaterThan(deleteGrants);
    assertThat(dropTable).isGreaterThanOrEqualTo(0);

    String raw = readSql(ROLLBACK);
    assertThat(raw)
        .as("删除整表会丢整改记录，回滚脚本必须提示先备份")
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
