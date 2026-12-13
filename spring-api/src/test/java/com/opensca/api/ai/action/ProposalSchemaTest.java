package com.opensca.api.ai.action;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * V24 提案表的静态契约。
 *
 * <p>为什么断言 SQL 文本而不是连库查询：本仓库的测试全部是纯 JUnit 5 + AssertJ，没有
 * {@code @SpringBootTest} / {@code @JdbcTest} 这类 Spring 测试上下文；为了一张表的 DDL
 * 引入整套容器既慢又偏离仓库约定。真实入库结果由 Task 9 在容器里核对，这里守的是脚本本身：
 * 谁漏了列、把索引建到别的列、或回滚脚本丢了一句，这里必须红。
 *
 * <p>因此本测试断言的是"脚本会长成什么样"，不是"库现在是什么样"。两者都要，但职责不同。
 */
class ProposalSchemaTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V24__copilot_action_proposal.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V24__copilot_action_proposal.rollback.sql");

  /**
   * 每一列的完整定义（名字 + 类型 + 可空性 + 默认值）逐字来自设计；顺序不限，但改一个字符
   * 都必须在这里红——确认接口按这组契约读写参数快照。
   */
  private static final List<String> COLUMNS =
      List.of(
          "id VARCHAR(36) NOT NULL PRIMARY KEY",
          "tenant_id BIGINT NOT NULL",
          "user_id BIGINT NOT NULL",
          "conversation_id BIGINT NULL",
          "action_id VARCHAR(64) NOT NULL",
          "args_json JSON NOT NULL",
          "preview_json JSON NOT NULL",
          "target_count INT NOT NULL",
          "status VARCHAR(16) NOT NULL DEFAULT 'PENDING'",
          "expires_at TIMESTAMP NOT NULL",
          "executed_at TIMESTAMP NULL",
          "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP");

  @Test
  void 迁移_创建提案表且引擎字符集与全库一致() {
    String table = createTable(withoutComments(readSql(MIGRATION)));

    assertThat(table)
        .as("表名固定为 copilot_action_proposal，后续任务全部按它读写")
        .contains("CREATE TABLE copilot_action_proposal");
    assertThat(table)
        .as("与全库一致：InnoDB + utf8mb4，否则中文预览与动作名会乱码")
        .contains("ENGINE=InnoDB")
        .contains("DEFAULT CHARSET=utf8mb4");
  }

  @Test
  void 迁移_包含设计与确认流程依赖的十二列() {
    String table = createTable(withoutComments(readSql(MIGRATION)));

    assertThat(COLUMNS)
        .as("冻结参数、预览、目标数量、状态与过期时间缺一不可")
        .allSatisfy(column -> assertThat(table).as("缺少列定义：%s", column).contains(column));
  }

  @Test
  void 迁移_两个索引都建在查询列上() {
    String table = createTable(withoutComments(readSql(MIGRATION)));

    assertThat(table)
        .as("按「我的待确认」查提案必须走 (user_id, status) 联合索引")
        .contains("KEY idx_user_status (user_id, status)");
    assertThat(table)
        .as("过期清理按 expires_at 扫描，缺索引会全表扫")
        .contains("KEY idx_expires (expires_at)");
  }

  @Test
  void 回滚_删除提案表且要求先关闭特性开关() {
    String rollbackText = readSql(ROLLBACK);
    String comments = String.join("\n", commentLines(rollbackText));

    assertThat(withoutComments(rollbackText))
        .as("回滚脚本必须真的删表")
        .contains("DROP TABLE IF EXISTS copilot_action_proposal");
    assertThat(comments)
        .as("回滚注释必须点名特性开关：先关 OPENSCA_COPILOT_ACTIONS_ENABLED 再删表")
        .contains("OPENSCA_COPILOT_ACTIONS_ENABLED");
    assertThat(comments)
        .as("注释要写明理由：开关没关时确认接口会因缺表 500")
        .contains("500");
  }

  /** 取一条 CREATE TABLE 语句：从表名所在位置到其后第一个分号（含），并归一化空白。 */
  private static String createTable(String sql) {
    int start = sql.indexOf("CREATE TABLE copilot_action_proposal");
    assertThat(start).as("迁移脚本缺少建表语句：copilot_action_proposal").isGreaterThanOrEqualTo(0);
    int end = sql.indexOf(';', start);
    assertThat(end).as("建表语句未以分号结束").isGreaterThan(start);
    return sql.substring(start, end + 1).replaceAll("\\s+", " ");
  }

  /** 只保留 `--` 行注释的内容，用于断言"警告写在注释里"。 */
  private static List<String> commentLines(String sql) {
    return sql.lines().filter(line -> line.stripLeading().startsWith("--")).toList();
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
