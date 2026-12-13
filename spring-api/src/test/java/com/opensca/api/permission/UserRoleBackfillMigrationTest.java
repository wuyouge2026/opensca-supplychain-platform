package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V25 多角色回填脚本的结构口径。
 *
 * <p>与 {@code PermissionSeedTest} 同口径：本仓库测试全是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest} / {@code @JdbcTest}，为核对一条 INSERT 引入 Spring 上下文既慢又偏离约定。
 * 真实入库结果由发布前的容器核对；这里守的是脚本本身长什么样——谁把联表条件从 {@code code} 改成
 * 硬编码 id、谁把 {@code IGNORE} 删掉（重跑即主键冲突）、谁在回滚里先删后备份，这里必须红。
 *
 * <p>为什么还要断言"不动 {@code sys_user.role}"：整批迁移的硬性约束是不做破坏性 DDL，
 * 身份源切换靠读侧改动完成；脚本里一旦出现 DROP/ALTER 列，回退成本就从"删几行"变成"恢复列+数据"。
 */
class UserRoleBackfillMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V25__user_role_backfill.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V25__user_role_backfill.rollback.sql");

  private static final String BACKUP_TABLE = "sys_user_role_backup_v25";

  @Test
  void 迁移_按角色code联表回填且幂等() {
    String sql = withoutComments(readSql(MIGRATION));
    String insert = statementsStartingWith(sql, "INSERT IGNORE INTO sys_user_role")
        .stream()
        .findFirst()
        .orElseThrow(() -> new AssertionError("迁移脚本缺少 INSERT IGNORE INTO sys_user_role"));

    assertThat(normalize(insert))
        .as("回填必须从 sys_user 出发、按 role.code 联到 sys_role —— 硬编码角色 id 会在别的环境授错角色")
        .containsPattern("FROM\\s+sys_user\\s+u\\s+JOIN\\s+sys_role\\s+r\\s+ON\\s+r\\.code\\s*=\\s*u\\.role");
    assertThat(normalize(insert))
        .as("插入的必须是 (u.id, r.id)，不是常量或当前用户")
        .containsPattern("SELECT\\s+u\\.id\\s*,\\s*r\\.id");
    assertThat(normalize(insert))
        .as("IGNORE 让脚本可以在已有部分数据的库上重跑（R22）")
        .startsWith("INSERT IGNORE");
  }

  @Test
  void 迁移不做破坏性DDL_sys_user_role列保留() {
    String sql = withoutComments(readSql(MIGRATION)).toUpperCase(Locale.ROOT);

    assertThat(sql)
        .as("本批不删表：sys_user_role 表本身是回填目标，删掉等于删身份源")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DROP COLUMN")
        .doesNotContain("ALTER TABLE");
    assertThat(sql)
        .as("只回填关联行，不重写 sys_user.role（该列降级为展示字段，但仍需保留原值）")
        .doesNotContain("UPDATE SYS_USER ")
        .doesNotContain("UPDATE SYS_USER\n");
  }

  @Test
  void 回滚_先备份将要删除的行再删除() {
    String sql = withoutComments(readSql(ROLLBACK));

    int createBackup = normalize(sql).indexOf("CREATE TABLE IF NOT EXISTS " + BACKUP_TABLE);
    int copyBackup = normalize(sql).indexOf("INSERT IGNORE INTO " + BACKUP_TABLE);
    int delete = normalize(sql).indexOf("DELETE FROM sys_user_role");

    assertThat(createBackup)
        .as("回滚必须先建备份表：脚本分不清本次回填的行与运营手工补的第二角色")
        .isGreaterThanOrEqualTo(0);
    assertThat(copyBackup)
        .as("回滚必须把将要删除的整行复制进备份表（含 created_at，便于事后原样恢复）")
        .isGreaterThanOrEqualTo(0);
    assertThat(delete).as("回滚必须删除回填的关联行").isGreaterThanOrEqualTo(0);
    assertThat(copyBackup)
        .as("顺序不能反：先删再备份等于没备份，手工加的关联行永久丢失")
        .isLessThan(delete);
    assertThat(normalize(sql))
        .as("删除范围必须由备份表圈定，而不是 DELETE 整表（那会连手工多角色一起删）")
        .containsPattern("DELETE FROM sys_user_role\\s+WHERE EXISTS\\s*\\(\\s*SELECT 1 FROM " + BACKUP_TABLE);
  }

  private static java.util.List<String> statementsStartingWith(String sql, String prefix) {
    String normalized = normalize(sql);
    java.util.List<String> found = new java.util.ArrayList<>();
    int from = 0;
    while (true) {
      int start = normalized.indexOf(prefix, from);
      if (start < 0) {
        return found;
      }
      int end = normalized.indexOf(';', start);
      found.add(normalized.substring(start, end < 0 ? normalized.length() : end + 1));
      from = end < 0 ? normalized.length() : end + 1;
    }
  }

  /** 折叠空白：SQL 的换行与缩进不该决定断言成败。 */
  private static String normalize(String sql) {
    return sql.replaceAll("\\s+", " ").trim();
  }

  /** 去掉 `--` 行注释：注释里提到的 SQL 字样不是真实语句。 */
  private static String withoutComments(String sql) {
    return sql.replaceAll("(?m)^[ \\t]*--.*$", "");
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
