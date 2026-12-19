package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * V39/V40/V41（ProjectStage 编排层 P2，2026-12-19）的脚本口径。
 *
 * <p>与 {@link ProjectStageMigrationV38Test} 同口径：纯 JUnit，不引 Spring 上下文，断言 SQL 文本
 * 而不是连库查询。守的是：
 * <ul>
 *   <li>V39 跨阶段证据实体：唯一键 (project_id, stage_no, file_or_link) + 租户/项目索引 +
 *       七个 evidence_type 口径写进脚本头注释；回滚整表 DROP 且提示备份。</li>
 *   <li>V40 例外审批实体：三态 status + valid_until DATE + 租户/项目/到期索引；回滚同上。</li>
 *   <li>V41 finding/report/audit_log 补 tenant_id：三列 NULL 可空加列 + 按既有归属链回填
 *       （finding←scan_task；report←scan_task→assessment→customer；audit_log←操作人
 *       sys_user.tenant_id）+ 各加索引；回滚只删本批三列三索引。</li>
 * </ul>
 */
class StageP2MigrationTest {

  private static final Path MIGRATION_V39 =
      Path.of("src/main/resources/db/migration/V39__project_stage_evidence.sql");
  private static final Path ROLLBACK_V39 =
      Path.of("src/main/resources/db/rollback/V39__project_stage_evidence.rollback.sql");
  private static final Path MIGRATION_V40 =
      Path.of("src/main/resources/db/migration/V40__project_exception_approval.sql");
  private static final Path ROLLBACK_V40 =
      Path.of("src/main/resources/db/rollback/V40__project_exception_approval.rollback.sql");
  private static final Path MIGRATION_V41 =
      Path.of("src/main/resources/db/migration/V41__finding_report_audit_tenant_id.sql");
  private static final Path ROLLBACK_V41 =
      Path.of("src/main/resources/db/rollback/V41__finding_report_audit_tenant_id.rollback.sql");

  // ── V39 ──────────────────────────────────────────────────

  @Test
  void v39迁移_建project_stage_evidence表_唯一键与索引齐() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION_V39)));

    assertThat(sql)
        .contains("CREATE TABLE project_stage_evidence")
        .contains("tenant_id BIGINT NOT NULL")
        .contains("project_id BIGINT NOT NULL")
        .contains("stage_no INT NOT NULL")
        .contains("evidence_type VARCHAR(32) NOT NULL")
        .contains("file_or_link VARCHAR(500) NOT NULL")
        .contains("sha256 VARCHAR(64) NULL")
        .contains("description VARCHAR(300) NULL")
        .contains("created_by VARCHAR(80) NOT NULL")
        .contains("created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP")
        .contains("UNIQUE KEY uk_stage_evidence (project_id, stage_no, file_or_link)")
        .contains("KEY idx_stage_evidence_tenant (tenant_id)")
        .contains("KEY idx_stage_evidence_project (project_id)");
  }

  @Test
  void v39迁移_头部写明七类证据类型口径() throws IOException {
    String raw = readSql(MIGRATION_V40).isEmpty() ? "" : readSql(MIGRATION_V39);

    assertThat(raw)
        .as("七个 evidence_type 必须在迁移头注释写明（服务层与脚本同一套口径）")
        .contains("scan_result").contains("finding_review").contains("sbom_file")
        .contains("report").contains("retest_record").contains("artifact_hash")
        .contains("manual_upload")
        .as("sha256 只对平台经手的证据计算；链接型证据留 NULL，不伪造哈希")
        .contains("NULL，绝不伪造哈希");
  }

  @Test
  void v39回滚_整表DROP且提示先备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK_V39)));
    String raw = readSql(ROLLBACK_V39);

    assertThat(sql).contains("DROP TABLE project_stage_evidence");
    assertThat(raw)
        .as("证据登记（含 SHA-256 留档）随表删除，回滚必须提示先备份")
        .contains("备份");
  }

  // ── V40 ──────────────────────────────────────────────────

  @Test
  void v40迁移_建project_exception_approval表_三态与到期列齐() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION_V40)));

    assertThat(sql)
        .contains("CREATE TABLE project_exception_approval")
        .contains("tenant_id BIGINT NOT NULL")
        .contains("project_id BIGINT NOT NULL")
        .contains("finding_id BIGINT NULL")
        .contains("risk_level VARCHAR(16) NOT NULL")
        .contains("reason VARCHAR(500) NOT NULL")
        .contains("compensation VARCHAR(500) NOT NULL")
        .contains("approver VARCHAR(80) NOT NULL")
        .contains("valid_until DATE NOT NULL")
        .contains("status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'")
        .contains("created_by VARCHAR(80) NOT NULL")
        .contains("KEY idx_exception_tenant (tenant_id)")
        .contains("KEY idx_exception_project (tenant_id, project_id)")
        .contains("KEY idx_exception_valid_until (valid_until)");
  }

  @Test
  void v40迁移_头部写明三态口径() throws IOException {
    String raw = readSql(MIGRATION_V40);

    assertThat(raw)
        .as("ACTIVE/EXPIRED/REVOKED 三态口径必须在迁移头注释写明")
        .contains("ACTIVE").contains("EXPIRED").contains("REVOKED")
        .as("finding_id 可空 = 项目级例外")
        .contains("NULL = 项目级例外");
  }

  @Test
  void v40回滚_整表DROP且提示先备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK_V40)));
    String raw = readSql(ROLLBACK_V40);

    assertThat(sql).contains("DROP TABLE project_exception_approval");
    assertThat(raw)
        .as("例外审批是风险接受的留痕，回滚必须提示先备份")
        .contains("备份");
  }

  // ── V41 ──────────────────────────────────────────────────

  @Test
  void v41迁移_三表各加tenant_id可空列并回填() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION_V41)));

    assertThat(sql)
        .contains("ALTER TABLE finding ADD COLUMN tenant_id BIGINT NULL")
        .contains("UPDATE finding f")
        .contains("(SELECT s.tenant_id FROM scan_task s WHERE s.id = f.scan_task_id)")
        .contains("ALTER TABLE report ADD COLUMN tenant_id BIGINT NULL")
        .contains("UPDATE report r")
        .contains("(SELECT s.tenant_id FROM scan_task s WHERE s.id = r.scan_task_id)")
        .contains("(SELECT ca.tenant_id FROM checklist_assessment ca WHERE ca.id = r.assessment_id)")
        .contains("ALTER TABLE audit_log ADD COLUMN tenant_id BIGINT NULL")
        .contains("UPDATE audit_log a")
        .contains("(SELECT u.tenant_id FROM sys_user u WHERE u.username = a.actor)");
  }

  @Test
  void v41迁移_三表各加tenant索引() throws IOException {
    String sql = normalize(withoutComments(readSql(MIGRATION_V41)));

    assertThat(sql)
        .contains("CREATE INDEX idx_finding_tenant ON finding (tenant_id)")
        .contains("CREATE INDEX idx_report_tenant ON report (tenant_id)")
        .contains("CREATE INDEX idx_audit_log_tenant ON audit_log (tenant_id)");
  }

  @Test
  void v41迁移_头部写明不改查询的边界() throws IOException {
    String raw = readSql(MIGRATION_V41);

    assertThat(raw)
        .as("P2-c 是「落库即带标识」，查询切换刻意留给后续批次——边界必须写进迁移头")
        .contains("刻意不改任何既有查询")
        .as("回填推导不出的行保持 NULL（fail-closed），不猜不归哨兵租户")
        .contains("NULL");
  }

  @Test
  void v41回滚_只删本批三列三索引并提示备份() throws IOException {
    String sql = normalize(withoutComments(readSql(ROLLBACK_V41)));
    String raw = readSql(ROLLBACK_V41);

    assertThat(sql)
        .contains("DROP INDEX idx_finding_tenant ON finding")
        .contains("ALTER TABLE finding DROP COLUMN tenant_id")
        .contains("DROP INDEX idx_report_tenant ON report")
        .contains("ALTER TABLE report DROP COLUMN tenant_id")
        .contains("DROP INDEX idx_audit_log_tenant ON audit_log")
        .contains("ALTER TABLE audit_log DROP COLUMN tenant_id")
        .as("回滚只动三张表的 tenant_id，不得 DROP TABLE")
        .doesNotContain("DROP TABLE finding")
        .doesNotContain("DROP TABLE report")
        .doesNotContain("DROP TABLE audit_log");
    assertThat(raw)
        .as("删列丢已落库的租户标识，回滚必须提示先备份三列")
        .contains("备份");
  }

  // ── helpers ──────────────────────────────────────────────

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
