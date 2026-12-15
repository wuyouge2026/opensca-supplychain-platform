package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.ai.action.CopilotActionRegistry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * V30 报告导出权限迁移脚本的口径。
 *
 * <p>沿用 {@code PermissionSeedTest} 的口径：断言 SQL 文本而不是连库查询（本仓库没有
 * Spring 测试上下文基建）。V30 只做一件事——把 {@code report:export} 权限点写进
 * {@code permission} 并按 V23 的 SELECT 口径授给 ADMIN 与 USER；Copilot 动作
 * {@code report.generate} 的提案/确认判权（{@code PermissionGuard.allows}）要用它。
 *
 * <p>额外守住一条跨文件契约：<b>动作注册表里的每个权限码都必须能在 V23 或 V30 的
 * 迁移文本里找到</b>——注册表里的码如果写错一个字符，就是「要求一个不存在的权限」，
 * 除 ADMIN 外全员 403，必须在这里红。
 */
class V30ReportExportPermissionMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V30__report_export_permission.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V30__report_export_permission.rollback.sql");
  private static final Path V23 =
      Path.of("src/main/resources/db/migration/V23__role_permission.sql");

  @Test
  void 迁移_插入report_export权限点() {
    String sql = withoutComments(readSql(MIGRATION));

    assertThat(sql)
        .as("report:export 必须以 INSERT INTO permission 落进权限字典（授权页可列举/启停）")
        .contains("INSERT IGNORE INTO permission");
    int insertAt = sql.indexOf("INSERT IGNORE INTO permission");
    int valuesEnd = sql.indexOf(';', insertAt);
    String values = sql.substring(insertAt, valuesEnd + 1);
    assertThat(values)
        .contains("'report:export'")
        .as("权限点要有中文名，授权页按 name 展示")
        .contains("'报告导出'");
    assertThat("report:export")
        .as("全局约束：权限串一律小写 module:action")
        .matches("[a-z]+:[a-z]+");
  }

  @Test
  void 迁移_头注释写明PermissionGuard校验原因() {
    String comments = String.join("\n", commentLines(readSql(MIGRATION)));

    assertThat(comments)
        .as("头注释必须说明为什么 Copilot 动作权限码要进 permission 表"
                + "（PermissionGuard fail-closed：不在表里的码除 ADMIN 外全员 403）")
        .contains("PermissionGuard")
        .contains("fail-closed");
  }

  @Test
  void 迁移_ADMIN与USER都拿到授权() {
    String sql = withoutComments(readSql(MIGRATION));

    int grantAt = sql.indexOf("INSERT IGNORE INTO role_permission");
    assertThat(grantAt).as("迁移脚本必须包含授权语句").isGreaterThanOrEqualTo(0);
    String grant = sql.substring(grantAt);

    assertThat(grant)
        .as("V23 口径：ADMIN 与 USER 两个内置角色都拥有报告导出（页面端点本就对两者开放）")
        .contains("SELECT 'ADMIN', 'report:export', 'migration' FROM permission")
        .contains("SELECT 'USER', 'report:export', 'migration' FROM permission");
    assertThat(grant)
        .as("SELECT 授权必须按 code 精确过滤：只授 report:export，不把 V23 的其它权限顺带重授")
        .contains("WHERE code = 'report:export'");
  }

  @Test
  void 回滚_先删授权行再删权限点() {
    String rollback = withoutComments(readSql(ROLLBACK));

    int child = rollback.indexOf("DELETE FROM role_permission WHERE permission = 'report:export'");
    int parent = rollback.indexOf("DELETE FROM permission WHERE code = 'report:export'");
    assertThat(child).as("回滚必须先删 role_permission 的授权行").isGreaterThanOrEqualTo(0);
    assertThat(parent).as("回滚必须删掉 report:export 权限点本身").isGreaterThanOrEqualTo(0);
    assertThat(parent)
        .as("外键 fk_rp_permission 指向 permission(code)：先删子表行，再删父表行")
        .isGreaterThan(child);
  }

  @Test
  void 动作注册表的权限码都能在迁移里找到() {
    String v23 = withoutComments(readSql(V23));
    String v30 = withoutComments(readSql(MIGRATION));

    for (CopilotActionRegistry.ActionDef action : CopilotActionRegistry.all()) {
      String code = action.permission();
      assertThat(v23.contains(code) || v30.contains(code))
          .as(
              "动作 %s 的权限码 %s 必须存在于 V23/V30 种子里：写错一个字符"
                  + "就是「要求一个不存在的权限」，除 ADMIN 外全员 403",
              action.id(),
              code)
          .isTrue();
    }
  }

  /** 去掉 `--` 行注释：注释里提到的 SQL 字样不是真实语句。 */
  private static String withoutComments(String sql) {
    return sql.replaceAll("(?m)^[ \\t]*--.*$", "");
  }

  private static List<String> commentLines(String sql) {
    return sql.lines()
        .filter(line -> line.strip().startsWith("--"))
        .toList();
  }

  private static String readSql(Path path) {
    try {
      return Files.readString(path, StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new AssertionError(
          "读不到 "
              + path.toAbsolutePath()
              + "（测试工作目录 "
              + Path.of("").toAbsolutePath()
              + "）",
          e);
    }
  }
}
