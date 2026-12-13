package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * V23 权限迁移脚本的种子口径。
 *
 * <p>为什么断言 SQL 文本而不是连库查询：本仓库的测试全部是纯 JUnit + Mockito，没有
 * {@code @SpringBootTest} / {@code @JdbcTest} 这类 Spring 测试上下文；为了核对 14 行种子
 * 引入整套容器既慢又偏离仓库约定。真实入库结果由发布前的容器核对，这里守的是脚本本身的
 * 结构与取值：谁改了权限串、漏了某个角色、或把回滚顺序写反，这里必须红。
 *
 * <p>因此本测试断言的是"脚本会长成什么样"，不是"库现在是什么样"。两者都要，但职责不同。
 */
class PermissionSeedTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V23__role_permission.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V23__role_permission.rollback.sql");

  /** Task 5 的注解会逐字复用这 7 个串，多一个少一个、大小写变一下都算回归。 */
  private static final List<String> EXPECTED_CODES =
      List.of(
          "finding:review",
          "finding:retest",
          "remediation:draft",
          "scan:create",
          "scan:cancel",
          "project:edit",
          "asset:edit");

  @Test
  void 迁移_权限种子恰好是约定的七个串() {
    String sql = withoutComments(readSql(MIGRATION));

    List<String> codes = permissionCodes(sql);

    assertThat(codes)
        .as("种子必须恰好是约定的 7 个权限串，顺序不限、不许多也不许少")
        .hasSize(7)
        .doesNotHaveDuplicates()
        .containsExactlyInAnyOrderElementsOf(EXPECTED_CODES);
    assertThat(codes)
        .as("全局约束：权限串一律小写 module:action")
        .allMatch(code -> code.matches("[a-z]+:[a-z]+"));
  }

  @Test
  void 迁移_ADMIN与USER都拿到全量授权() {
    String sql = withoutComments(readSql(MIGRATION));

    assertThat(grantRoles(sql))
        .as("授权必须同时覆盖 ADMIN 与 USER 两个内置角色")
        .containsExactlyInAnyOrder("ADMIN", "USER");
  }

  @Test
  void 回滚_先删子表再删父表() {
    String rollback = withoutComments(readSql(ROLLBACK));

    int child = rollback.indexOf("DROP TABLE IF EXISTS role_permission");
    int parent = rollback.indexOf("DROP TABLE IF EXISTS permission");

    assertThat(child).as("回滚必须删除子表 role_permission").isGreaterThanOrEqualTo(0);
    assertThat(parent).as("回滚必须删除父表 permission").isGreaterThanOrEqualTo(0);
    assertThat(parent)
        .as("外键要求先删子表 role_permission，再删父表 permission")
        .isGreaterThan(child);
  }

  @Test
  void 迁移_表结构含启用位与授权联合主键() {
    String sql = withoutComments(readSql(MIGRATION));

    assertThat(section(sql, "CREATE TABLE permission"))
        .as("permission 表要有 enabled 启用位（停用权限不等于删授权行）")
        .contains("enabled");
    assertThat(section(sql, "CREATE TABLE role_permission"))
        .as("role_permission 的联合主键挡住同一角色重复授权")
        .contains("PRIMARY KEY (role_code, permission)");
    assertThat(sql)
        .as("授权外键指向真实权限行，这也是回滚必须先删子表的理由")
        .contains("FOREIGN KEY (permission) REFERENCES permission(code)");
  }

  /** 取一条语句：从 marker 所在位置到其后第一个分号（含）。 */
  private static String section(String sql, String marker) {
    int start = sql.indexOf(marker);
    assertThat(start).as("迁移脚本缺少语句：%s", marker).isGreaterThanOrEqualTo(0);
    int end = sql.indexOf(';', start);
    assertThat(end).as("语句未以分号结束：%s", marker).isGreaterThan(start);
    return sql.substring(start, end + 1);
  }

  /** INSERT INTO permission 的 VALUES 行里第一个字符串就是 code。 */
  private static List<String> permissionCodes(String sql) {
    return quotedValues(
        section(sql, "INSERT INTO permission"), "\\('([a-z]+:[a-z]+)'");
  }

  /**
   * 授权语句里 {@code SELECT '<ROLE>', code, '<source>' FROM permission} 的角色名。
   *
   * <p>正则刻意把整条 SELECT 卡到"从 permission 全量取"为止（没有 WHERE 尾巴）：
   * 若有人把 USER 改成只授一部分（如 {@code FROM permission WHERE code <> ...}），
   * 这条 SELECT 不再匹配，角色列表随之缺项，测试红。这是"全量授权"这一产出要求的落点。
   */
  private static List<String> grantRoles(String sql) {
    return quotedValues(
        section(sql, "INSERT INTO role_permission"),
        "SELECT\\s+'([A-Z]+)'\\s*,\\s*code\\s*,\\s*'[^']*'\\s+FROM\\s+permission\\s*(?:UNION\\s+ALL|;)");
  }

  private static List<String> quotedValues(String block, String regex) {
    Matcher matcher = Pattern.compile(regex).matcher(block);
    List<String> values = new ArrayList<>();
    while (matcher.find()) {
      values.add(matcher.group(1));
    }
    return values;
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
