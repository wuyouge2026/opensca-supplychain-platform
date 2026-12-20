package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.GateRejectedException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.SystemSettingsService;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.UnexpectedRollbackException;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * 门禁留痕 {@code REQUIRES_NEW} 的真库事务验证（Task 4 评审 C1 闭环，2026-12-20）。
 *
 * <p>C1 缺陷场景：CopilotActionService.confirm（{@code @Transactional}）→ 执行器 →
 * {@code changeStatus}（REQUIRED 加入外层事务）→ 门禁拒绝抛 {@code GateRejectedException}
 * → 外层事务被标 rollback-only → 执行器 catch 后补调的 {@code recordGateRejection} 若没有
 * {@code REQUIRES_NEW}，留痕（note 标记 + {@code PROJECT_STAGE_GATE_REJECTED} 审计）会随
 * confirm 的整体回滚一起丢失。本类在真 MySQL 上复刻该场景，断言「外层回滚干净、留痕独立
 * 提交幸存」——mock 层（{@code ProjectStageGateTest} / {@code ProjectStageServiceTest} 的
 * 结构断言）与手工 new 都测不了它：{@code @Transactional} 只有经 Spring AOP 代理才真实生效，
 * 所以推进与留痕都必须在**代理**上调用。
 *
 * <p><b>为什么不起完整 @SpringBootTest</b>：应用上下文含 Redis（LoginThrottle）、MinIO
 * （AppConfig bean）、DataInitializer（CommandLineRunner 启动即写库）、RestClient 等外部
 * 依赖——为验证一条事务语义拉起全部基础设施不值且更脆。改用 {@code @SpringJUnitConfig} 式
 * 精简上下文（其内核 {@code AnnotationConfigApplicationContext(Class...)} 的构造器自带
 * refresh，见下；不连任何外部服务）：{@code @EnableTransactionManagement} +
 * 容器 DataSource + DataSourceTransactionManager/JdbcTemplate + 真
 * {@link ProjectStageService}（P0 三参构造：哈希补算与证据采集传 null，本场景不触达）+
 * 真 {@link AuditService}（JsonSupport 真件；SystemSettingsService mock 审计开关置开；
 * 不传 TenantScope——actor 由 {@code TenantContext} 会话解析）+ 真 {@link TenantScope}
 * （从 {@code TenantContext} 的真实 SessionUser 读租户，{@code @BeforeEach} set、
 * {@code @AfterEach} clear 防线程复用串号）。
 *
 * <p>三条用例共享同一份 seed（阶段 4 SBOM 门禁必失败的最小数据集，按
 * {@code evaluateCompletionGate(4)} 的真实 SQL），用 {@code @BeforeEach} 把阶段行/审计/
 * SBOM 重置回基准态，用例之间顺序无关。无 Docker 的机器由
 * {@code disabledWithoutDocker = true} 自动跳过（与 AssetServiceTenantIsolationTest
 * 同一口径），而不是让用例失败或被人删掉。
 */
@Testcontainers(disabledWithoutDocker = true)
class StageGateRejectionIntegrationTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 101L;
  /** C1 场景的登录态：confirm 路径的操作人（审计 actor 与租户归属都从它解析）。 */
  private static final String USERNAME = "alice";
  /** 用例 3 的探针文案：把本用例自己的留痕行与其它用例留下的行区分开。 */
  private static final String PROBE = "控制器路径直调留痕探针";

  @Container
  static final MySQLContainer<?> MYSQL =
      new MySQLContainer<>("mysql:8.0")
          .withDatabaseName("opensca")
          .withUsername("opensca")
          .withPassword("opensca");

  private static JdbcTemplate jdbc;
  /** 经 Spring AOP 代理的 ProjectStageService——本类存在的意义（代理上调才真有事务）。 */
  private static ProjectStageService proxy;
  /** 模拟 confirm 的外层 @Transactional：与代理共用同一个事务管理器。 */
  private static TransactionTemplate tx;
  private static ConfigurableApplicationContext springContext;

  @Configuration
  @EnableTransactionManagement
  static class TxConfig {

    /** 容器 JDBC 数据源（与样板同款 DriverManagerDataSource，够验证事务语义）。 */
    @Bean
    DriverManagerDataSource dataSource() {
      return new DriverManagerDataSource(
          MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
    }

    @Bean
    JdbcTemplate jdbcTemplate(DataSource dataSource) {
      return new JdbcTemplate(dataSource);
    }

    /** 代理与外层 TransactionTemplate 必须共用它，rollback-only 才沿同一条事务传播。 */
    @Bean
    PlatformTransactionManager transactionManager(DataSource dataSource) {
      return new DataSourceTransactionManager(dataSource);
    }

    /** 审计走真件：detail_json 落库并读回断言才有意义；审计开关 mock 置开（默认开）。 */
    @Bean
    AuditService auditService(JdbcTemplate jdbcTemplate) {
      SystemSettingsService settings = mock(SystemSettingsService.class);
      when(settings.auditLogEnabled()).thenReturn(true);
      return new AuditService(jdbcTemplate, new JsonSupport(new ObjectMapper()), settings);
    }

    /** 真件：从 ThreadLocal 的真实 SessionUser 解析租户（fail-closed 口径一并被测到）。 */
    @Bean
    TenantScope tenantScope() {
      return new TenantScope();
    }

    /** P0 兼容构造：哈希补算/证据采集传 null（阶段 4 与 2/3 的门禁不触达这两个依赖）。 */
    @Bean
    ProjectStageService projectStageService(JdbcTemplate jdbcTemplate, TenantScope tenantScope,
        AuditService auditService) {
      return new ProjectStageService(jdbcTemplate, tenantScope, auditService);
    }
  }

  @BeforeAll
  static void migrateSeedAndBuildContext() {
    DriverManagerDataSource ds =
        new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
    // 用真实迁移建表：schema 若与代码不一致，这里先炸（比线上炸好）
    Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();

    // 精简上下文：只有事务基建 + 被测 service，无 Redis/MinIO/DataInitializer。
    //（@SpringJUnitConfig 是组合注解、final 不可实例化；这里用它的内核 AnnotationConfig-
    //  ApplicationContext(Class...)：构造器 register 后自带 refresh，**不可再调 refresh**
    //  ——二次 refresh 抛 GenericApplicationContext does not support multiple refresh
    //  attempts。getBean 拿到的就是经 AOP 代理的 bean。）
    var ctx = new AnnotationConfigApplicationContext(TxConfig.class);
    springContext = ctx;
    jdbc = springContext.getBean(JdbcTemplate.class);
    proxy = springContext.getBean(ProjectStageService.class);
    tx = new TransactionTemplate(springContext.getBean(PlatformTransactionManager.class));

    seedGateFailData();
  }

  @AfterAll
  static void closeContext() {
    if (springContext != null) {
      springContext.close();
    }
  }

  /**
   * 「阶段 4 门禁必失败」的最小数据集（按 {@code evaluateCompletionGate(4, 101)} 的真实 SQL）：
   * sbom_record 空 → 数据门禁失败「尚未生成 SBOM」；阶段 1..3 COMPLETED → 顺序门禁放行
   * （否则用例 1 在 StateConflictException 处就短路，到不了数据门禁）；一条 COMPLETED 扫描
   * 备给阶段 2/3 型门禁。每条用例前由 {@link #resetToBaselineAndLogin()} 恢复该基准。
   */
  private static void seedGateFailData() {
    jdbc.update("INSERT INTO tenant (id, name, code) VALUES (?, '租户A', 'tenant-a')", TENANT_ID);
    jdbc.update(
        "INSERT INTO sys_user (username, password_hash, display_name, tenant_id) "
            + "VALUES (?, 'seed-not-a-real-login', '集成测试用户', ?)",
        USERNAME, TENANT_ID);
    jdbc.update(
        "INSERT INTO project (id, tenant_id, name, code) VALUES (?, ?, '编排集成项目', 'proj-stage-it')",
        PROJECT_ID, TENANT_ID);
    for (int no = 1; no <= 7; no++) {
      jdbc.update(
          "INSERT INTO project_stage (project_id, tenant_id, stage_no, stage_key, stage_name, "
              + "status, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          PROJECT_ID, TENANT_ID, no, ProjectStageService.STAGE_KEYS[no - 1],
          ProjectStageService.STAGE_NAMES[no - 1],
          no <= 3 ? "COMPLETED" : (no == 4 ? "IN_PROGRESS" : "PENDING"),
          java.sql.Timestamp.from(Instant.now()),
          no <= 3 ? java.sql.Timestamp.from(Instant.now()) : null);
    }
    jdbc.update(
        """
        INSERT INTO scan_task (business_task_id, project_id, project_name, input_object_key,
            output_prefix, formats_json, status, progress)
        VALUES ('IT-SCAN-001', ?, '编排集成项目', 'uploads/it-artifact.jar', 'results/IT-SCAN-001/',
            CAST('["spdx"]' AS JSON), 'COMPLETED', 100)
        """,
        PROJECT_ID);
    // 刻意不 seed 任何 sbom_record：阶段 4 的 SBOM 门禁（SELECT COUNT(*) FROM sbom_record
    // WHERE project_id = ?）数到 0 → 必失败，这正是 C1 场景。
  }

  /**
   * 用例间顺序无关：把被测数据恢复回基准「状态机形态」（status/owner/note/时间戳的非空形态
   * 与 seed 相同；completed_at 具体时间值与 seed 必然不同，无断言依赖它），并清掉上一条
   * 用例提交的留痕/SBOM。
   */
  @BeforeEach
  void resetToBaselineAndLogin() {
    jdbc.update(
        "UPDATE project_stage SET status = 'COMPLETED', completed_at = NOW() "
            + "WHERE project_id = ? AND stage_no IN (1, 2, 3)", PROJECT_ID);
    jdbc.update(
        "UPDATE project_stage SET status = 'IN_PROGRESS', owner = NULL, note = NULL, "
            + "started_at = NOW(), completed_at = NULL WHERE project_id = ? AND stage_no = 4",
        PROJECT_ID);
    jdbc.update(
        "UPDATE project_stage SET status = 'PENDING', note = NULL, completed_at = NULL "
            + "WHERE project_id = ? AND stage_no IN (5, 6, 7)", PROJECT_ID);
    jdbc.update("DELETE FROM audit_log WHERE target_id = ? AND action LIKE 'PROJECT_STAGE_%'",
        String.valueOf(PROJECT_ID));
    jdbc.update("DELETE FROM sbom_record WHERE project_id = ?", PROJECT_ID);

    TenantContext.set(new AuthService.SessionUser(
        7L, USERNAME, "集成测试用户", Set.of("USER"), Instant.now().plusSeconds(3600).toEpochMilli(),
        TENANT_ID));
  }

  @AfterEach
  void clearTenantContext() {
    TenantContext.clear();
  }

  /**
   * 用例 1（核心，复刻 C1 bug 场景）：外层事务（TransactionTemplate 模拟 confirm 的
   * {@code @Transactional}）内经**代理**调 changeStatus → 门禁真失败抛
   * {@code GateRejectedException}（外层被标 rollback-only）→ catch 后经**代理**调
   * recordGateRejection（REQUIRES_NEW 挂起外层、独立提交）→ 外层提交边界抛
   * {@code UnexpectedRollbackException}。断言：留痕已独立提交幸存 + 外层回滚干净。
   */
  @Test
  void 外层事务回滚时REQUIRES_NEW留痕独立提交幸存() {
    assertThatThrownBy(() ->
        tx.executeWithoutResult(status -> {
          try {
            proxy.changeStatus(PROJECT_ID, 4,
                new ProjectStageController.StatusChangeRequest("COMPLETED", null, null));
            throw new AssertionError("阶段 4 无 SBOM 记录，数据门禁必须拒绝推进");
          } catch (GateRejectedException rejected) {
            // 与控制器/Copilot 执行器同款：catch 后经代理补留痕（REQUIRES_NEW 挂起外层）
            proxy.recordGateRejection(PROJECT_ID, 4, rejected.failures());
          }
        }))
        .as("外层事务已被 changeStatus 标 rollback-only：commit 边界抛 UnexpectedRollbackException"
            + "（C1 场景的事务事实；修复前留痕跟着这条事务一起消失）")
        .isInstanceOf(UnexpectedRollbackException.class);

    String note = jdbc.queryForObject(
        "SELECT note FROM project_stage WHERE project_id = ? AND stage_no = ?",
        String.class, PROJECT_ID, 4);
    assertThat(note)
        .as("note 留痕必须在 REQUIRES_NEW 事务里独立提交（「门禁未过」+ 失败规则文案）")
        .contains("门禁未过")
        .contains("尚未生成 SBOM");

    String detail = jdbc.queryForObject(
        "SELECT detail_json FROM audit_log WHERE action = 'PROJECT_STAGE_GATE_REJECTED' "
            + "AND target_id = ? AND detail_json LIKE '%sbom_transparency_no_sbom%' LIMIT 1",
        String.class, String.valueOf(PROJECT_ID));
    assertThat(detail)
        .as("PROJECT_STAGE_GATE_REJECTED 审计已独立提交，detail 记 projectId/stageNo/失败规则")
        .contains("\"projectId\":101")
        .contains("\"stageNo\":4")
        .contains("sbom_transparency_no_sbom");

    String status = jdbc.queryForObject(
        "SELECT status FROM project_stage WHERE project_id = ? AND stage_no = ?",
        String.class, PROJECT_ID, 4);
    assertThat(status)
        .as("外层回滚干净：阶段 4 仍 IN_PROGRESS，绝不能被失败的推进改成 COMPLETED")
        .isEqualTo("IN_PROGRESS");

    Integer statusChanged = jdbc.queryForObject(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROJECT_STAGE_STATUS_CHANGED' "
            + "AND target_id = ?",
        Integer.class, String.valueOf(PROJECT_ID));
    assertThat(statusChanged)
        .as("changeStatus 的推进审计在外层事务里，随回滚一起消失")
        .isZero();
  }

  /**
   * 用例 2（成功路径对照）：seed 一条 sbom_record 让阶段 4 的门禁可过 → 经**代理**
   * changeStatus 直接调用 → 状态落 COMPLETED + note「门禁通过」+
   * PROJECT_STAGE_STATUS_CHANGED 审计（gate.passed=true）。
   */
  @Test
  void 门禁可过时经代理推进成功且审计带门禁通过() {
    jdbc.update(
        "INSERT INTO sbom_record (scan_task_id, project_id, object_key) "
            + "VALUES ((SELECT id FROM scan_task WHERE business_task_id = 'IT-SCAN-001'), ?, "
            + "'results/IT-SCAN-001/sbom.json')",
        PROJECT_ID);

    proxy.changeStatus(PROJECT_ID, 4,
        new ProjectStageController.StatusChangeRequest("COMPLETED", null, null));

    Map<String, Object> stage = jdbc.queryForMap(
        "SELECT status, note, completed_at FROM project_stage WHERE project_id = ? AND stage_no = ?",
        PROJECT_ID, 4);
    assertThat(stage.get("status")).isEqualTo("COMPLETED");
    assertThat(String.valueOf(stage.get("note"))).contains("门禁通过");
    assertThat(stage.get("completed_at")).as("进入 COMPLETED 时写 completed_at").isNotNull();

    String detail = jdbc.queryForObject(
        "SELECT detail_json FROM audit_log WHERE action = 'PROJECT_STAGE_STATUS_CHANGED' "
            + "AND target_id = ? AND detail_json LIKE '%\"toStatus\":\"COMPLETED\"%' LIMIT 1",
        String.class, String.valueOf(PROJECT_ID));
    assertThat(detail)
        .as("推进审计 detail 带门禁通过结论（passed=true）与 stageNo")
        .contains("\"passed\":true")
        .contains("\"stageNo\":4");
  }

  /**
   * 用例 3（控制器路径对照）：无外层事务直接经**代理**调 recordGateRejection——
   * REQUIRES_NEW 无事务可挂起，等价开启新事务提交，行为与控制器端点一致。
   */
  @Test
  void 无外层事务时留痕照常独立提交() {
    proxy.recordGateRejection(PROJECT_ID, 4,
        List.of(Map.of("rule", "controller_path_probe", "message", PROBE)));

    String note = jdbc.queryForObject(
        "SELECT note FROM project_stage WHERE project_id = ? AND stage_no = ?",
        String.class, PROJECT_ID, 4);
    assertThat(note)
        .as("无外层事务时留痕照常提交（控制器端点口径），探针文案进 note")
        .contains("门禁未过")
        .contains(PROBE);

    String detail = jdbc.queryForObject(
        "SELECT detail_json FROM audit_log WHERE action = 'PROJECT_STAGE_GATE_REJECTED' "
            + "AND target_id = ? AND detail_json LIKE '%controller_path_probe%' LIMIT 1",
        String.class, String.valueOf(PROJECT_ID));
    assertThat(detail)
        .contains("\"projectId\":101")
        .contains("\"stageNo\":4")
        .contains("controller_path_probe");

    String status = jdbc.queryForObject(
        "SELECT status FROM project_stage WHERE project_id = ? AND stage_no = ?",
        String.class, PROJECT_ID, 4);
    assertThat(status).as("留痕只补记不推进，阶段状态不变").isEqualTo("IN_PROGRESS");
  }
}
