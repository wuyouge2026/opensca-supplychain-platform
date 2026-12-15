package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * V33（checklist:manage 权限点）的脚本口径。
 *
 * <p>与 {@code V30ReportExportPermissionMigrationTest} / {@code RemediationPlanMigrationTest}
 * 同口径：纯 JUnit，断言 SQL 文本。守的是权限码进字典、只授 ADMIN/USER、
 * 说明 PermissionGuard fail-closed 的理由，以及回滚先删授权再删权限点。
 */
class ChecklistManagePermissionMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V33__checklist_manage_permission.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V33__checklist_manage_permission.rollback.sql");

  @Test
  void 迁移_插入checklist_manage权限点并说明fail_closed原因() throws IOException {
    String raw = readSql(MIGRATION);
    String sql = withoutComments(raw);

    assertThat(sql)
        .contains("INSERT IGNORE INTO permission (code, name, module, description)")
        .contains("'checklist:manage'")
        .contains("'管理评估维护'");
    assertThat(raw)
        .as("权限码必须在 permission 表存在：PermissionGuard fail-closed 会把未知码除 ADMIN 外全部拒绝")
        .contains("PermissionGuard")
        .contains("fail-closed");
    assertThat("checklist:manage").matches("[a-z]+:[a-z]+");
  }

  @Test
  void 迁移_ADMIN与USER都拿到授权且按code精确取行() throws IOException {
    String sql = withoutComments(readSql(MIGRATION));

    int grantAt = sql.indexOf("INSERT IGNORE INTO role_permission");
    assertThat(grantAt).isGreaterThanOrEqualTo(0);
    String grant = sql.substring(grantAt);
    assertThat(grant)
        .contains("SELECT 'ADMIN', 'checklist:manage', 'migration' FROM permission")
        .contains("SELECT 'USER', 'checklist:manage', 'migration' FROM permission")
        .contains("WHERE code = 'checklist:manage'");
  }

  @Test
  void 迁移_只做权限种子_不改业务表结构且头部指向回滚脚本() throws IOException {
    String raw = readSql(MIGRATION);
    String sql = withoutComments(raw).toUpperCase();

    assertThat(sql)
        .doesNotContain("CREATE TABLE")
        .doesNotContain("ALTER TABLE")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM");
    assertThat(raw)
        .contains("-- 回滚脚本：见 src/main/resources/db/rollback/V33__checklist_manage_permission.rollback.sql");
  }

  @Test
  void 回滚_先删授权行再删权限点且保留业务数据() throws IOException {
    String sql = withoutComments(readSql(ROLLBACK));

    int grants = sql.indexOf("DELETE FROM role_permission WHERE permission = 'checklist:manage'");
    int permission = sql.indexOf("DELETE FROM permission WHERE code = 'checklist:manage'");
    assertThat(grants).isGreaterThanOrEqualTo(0);
    assertThat(permission).isGreaterThan(grants);
    assertThat(sql.toUpperCase())
        .as("回滚只撤权限点，不删管理评估/证据数据")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DELETE FROM checklist_assessment")
        .doesNotContain("DELETE FROM checklist_evidence");
  }

  private static String withoutComments(String sql) {
    return sql.replaceAll("(?m)^[ \\t]*--.*$", "");
  }

  private static String readSql(Path path) throws IOException {
    return Files.readString(path, StandardCharsets.UTF_8);
  }
}
