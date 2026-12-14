package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V26（{@code finding.asset_id} + 回填）的脚本口径。
 *
 * <p>与 {@code UserRoleBackfillMigrationTest} / {@code PermissionSeedTest} 同口径：本仓库测试全是
 * 纯 JUnit，没有 {@code @SpringBootTest} / {@code @JdbcTest}，为核对几条 SQL 引入 Spring 上下文
 * 既慢又偏离约定。真实回填结果在实施报告里给了实测数字（探针库：1675 → 853 命中 / 822 留空）；
 * 这里守的是"脚本必须长成什么样"：
 *
 * <ul>
 *   <li>列可空、带索引、外键是 {@code ON DELETE SET NULL}（删资产不删风险、也不悬空）；</li>
 *   <li>两条回填规则都在，且都带 {@code asset_id IS NULL}（重跑幂等）；</li>
 *   <li>收窄规则必须有 {@code COUNT(...) = 1}：同名多条时宁可留空，也不能挑一条——猜错就是假数据；</li>
 *   <li>精确规则必须要求 finding 自带 version：{@code ''=''} 会让"同名多版本"的资产被当成精确命中；</li>
 *   <li>不改 {@code asset} 表结构、不删任何现有数据；回滚顺序是 删外键 → 删索引 → 删列。</li>
 * </ul>
 */
class FindingAssetLinkMigrationTest {

  private static final Path MIGRATION =
      Path.of("src/main/resources/db/migration/V26__finding_asset_link.sql");
  private static final Path ROLLBACK =
      Path.of("src/main/resources/db/rollback/V26__finding_asset_link.rollback.sql");

  @Test
  void 迁移_新增可空列_索引_外键SET_NULL() {
    String sql = normalize(withoutComments(readSql(MIGRATION)));

    assertThat(sql)
        .as("asset_id 必须可空：NULL = 不是组件级发现（文件/配置/密钥），不是「还没回填」")
        .containsPattern("ALTER TABLE finding ADD COLUMN asset_id BIGINT NULL AFTER project_id");
    assertThat(sql)
        .as("按 assetId 反查（资产详情页）要有索引，否则每次全表扫")
        .containsPattern("ALTER TABLE finding ADD KEY idx_asset \\(asset_id\\)");
    assertThat(sql)
        .as("外键必须 ON DELETE SET NULL：删资产时风险保留并退化为非组件级（CASCADE 会删掉风险证据）")
        .containsPattern(
            "ADD CONSTRAINT fk_finding_asset FOREIGN KEY \\(asset_id\\) REFERENCES asset\\(id\\)"
                + " ON DELETE SET NULL");
  }

  @Test
  void 迁移_两条回填规则都幂等且从不猜() {
    String sql = normalize(withoutComments(readSql(MIGRATION)));
    List<String> updates = statementsStartingWith(sql, "UPDATE finding f");

    assertThat(updates)
        .as("回填必须是两条 UPDATE（精确 → 收窄），一条就不能体现「精确优先」")
        .hasSize(2);

    String exact = updates.get(0);
    String narrow = updates.get(1);

    assertThat(exact)
        .as("规则 1 必须按 (project_id, name, version) 全等匹配")
        .containsPattern("ON a\\.project_id = f\\.project_id")
        .containsPattern("a\\.name = f\\.component_name")
        .containsPattern("a\\.version = f\\.component_version");
    assertThat(exact)
        .as("规则 1 必须要求 finding 自带 version：''='' 不是精确匹配")
        .containsPattern("f\\.component_version <> ''");
    assertThat(exact)
        .as("即使当前数据无重复组，也要显式数一遍：多条命中说明数据脏了，挑一条就是猜")
        .containsPattern("SELECT COUNT\\(\\*\\) FROM asset a2")
        .containsPattern("\\) = 1");

    assertThat(narrow)
        .as("规则 2 只在缺 version 时收窄，且只看 name")
        .containsPattern("a\\.name = f\\.component_name")
        .doesNotContain("a.version = f.component_version");
    assertThat(narrow)
        .as("规则 2 的收窄前提：同项目内同名资产恰好 1 条（同名多条一律留 NULL）")
        .containsPattern("f\\.component_version (IS NULL OR f\\.component_version = '')")
        .containsPattern("SELECT COUNT\\(\\*\\) FROM asset a2")
        .containsPattern("\\) = 1");

    assertThat(updates)
        .allSatisfy(
            statement ->
                assertThat(statement)
                    .as("回填幂等（R22 同口径）：只补尚未关联的行，不覆盖人工/后续入库的值")
                    .contains("WHERE f.asset_id IS NULL")
                    .contains("AND f.project_id IS NOT NULL"));
  }

  @Test
  void 迁移_不动asset表结构也不删数据() {
    String sql = withoutComments(readSql(MIGRATION)).toUpperCase(Locale.ROOT);

    assertThat(sql)
        .as("本批只给 finding 加列；asset 表结构是扫描同步的地基，不允许顺手改")
        .doesNotContain("ALTER TABLE ASSET")
        .doesNotContain("DROP TABLE")
        .doesNotContain("DROP COLUMN")
        .doesNotContain("DELETE FROM");
    assertThat(sql)
        .as("回填只写 finding.asset_id")
        .doesNotContain("UPDATE ASSET");
  }

  @Test
  void 迁移头部有回滚脚本指针() {
    String raw = readSql(MIGRATION);

    assertThat(raw)
        .as("房屋风格：迁移头部注释要指向回滚脚本，否则出事时没人找得到")
        .contains(
            "-- 回滚脚本：见 src/main/resources/db/rollback/V26__finding_asset_link.rollback.sql");
  }

  @Test
  void 回滚_先删外键再删索引最后删列_并提示备份() {
    String rollback = normalize(withoutComments(readSql(ROLLBACK)));

    int dropForeignKey = rollback.indexOf("DROP FOREIGN KEY fk_finding_asset");
    int dropIndex = rollback.indexOf("DROP KEY idx_asset");
    int dropColumn = rollback.indexOf("DROP COLUMN asset_id");

    assertThat(dropForeignKey).as("回滚必须删外键").isGreaterThanOrEqualTo(0);
    assertThat(dropIndex).as("回滚必须删索引").isGreaterThanOrEqualTo(0);
    assertThat(dropColumn).as("回滚必须删列").isGreaterThanOrEqualTo(0);
    assertThat(dropForeignKey)
        .as("顺序不能反：MySQL 拒绝删掉仍被外键引用的列（错误 1553），会卡在半途")
        .isLessThan(dropIndex);
    assertThat(dropIndex).isLessThan(dropColumn);
  }

  @Test
  void 回滚_写明数据丢失并给出备份办法() {
    String raw = readSql(ROLLBACK);

    assertThat(raw)
        .as("删列会丢掉全部风险↔资产关联，回滚脚本必须写明并要求先备份")
        .contains("数据丢失")
        .contains("CREATE TABLE finding_asset_id_backup_v26");
    assertThat(raw)
        .as("回滚前要先回退代码：留着 asset_id 读取的代码跑起来就是 Unknown column")
        .contains("回退 FindingService");
  }

  // --- helpers（与 UserRoleBackfillMigrationTest 同口径，避免 SQL 换行/缩进决定断言成败）---

  private static List<String> statementsStartingWith(String sql, String prefix) {
    String normalized = normalize(sql);
    List<String> found = new ArrayList<>();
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
