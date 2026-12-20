package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import com.opensca.api.system.SystemSettingsService;
import io.minio.MinioClient;
import java.nio.charset.StandardCharsets;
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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * 回调入库段 {@code REQUIRES_NEW} 隔离的真库事务验证（评审 C1 闭环，2026-12-20）。
 *
 * <p>C1 缺陷场景：{@code applyCallback}（{@code @Transactional}）先写状态 COMPLETED，再入库
 * finding/资产。{@code FindingService.ingestFindings} / {@code AssetService.syncComponentsFromScan}
 * 自带 {@code @Transactional}(REQUIRED)——加入回调同一物理事务；入库段抛 RuntimeException 时
 * 共享事务被标 rollback-only，catch 里的 error_message 回写与状态 UPDATE 全部在外层提交边界
 * 抛 {@code UnexpectedRollbackException} 整体回滚：任务停回 RUNNING、error_message 空、
 * scanner 收 500（scanner 侧回调无重试）——比不修还糟。修复后入库段经
 * {@code TransactionTemplate}(REQUIRES_NEW) 在独立事务执行：入库段自己回滚，外层事务健康提交
 * （状态保持 COMPLETED、error_message 留痕、finding/asset 零行）。
 *
 * <p>mock 层（{@code ScanServiceTest}）测不了它：{@code @Transactional} 只有经 Spring AOP
 * 代理才真实生效，纯 new 的 ScanService + mock 依赖没有事务边界可言——必须在真 MySQL +
 * 真代理上复刻。失败注入是<b>纯数据驱动</b>（不用 Mockito 打桩）：seed 的组件名超
 * {@code asset.name} 列宽（VARCHAR(200)，AssetService 落库前不夹取）→ 入库段内
 * {@code INSERT INTO asset} 真库报 Data too long → 整段回滚（含同事务里已插入的 finding 行）。
 * 无 Docker 的机器由 {@code disabledWithoutDocker = true} 自动跳过（与
 * {@code StageGateRejectionIntegrationTest} 同一口径）。
 *
 * <p>结构参照 {@code StageGateRejectionIntegrationTest}：精简上下文（其内核
 * {@code AnnotationConfigApplicationContext(Class...)} 构造器自带 refresh，<b>不可再调
 * refresh</b>——二次 refresh 抛 multiple refresh attempts）、真迁移建表、代理与外层
 * TransactionTemplate 共用同一事务管理器。
 */
@Testcontainers(disabledWithoutDocker = true)
class ScanCallbackIngestIntegrationTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 101L;
  private static final String BUSINESS_TASK_ID = "IT-CALLBACK-001";
  /** asset.name 列宽（V1）——seed 组件名超它触发真库 Data too long（C1 失败注入点）。 */
  private static final int ASSET_NAME_MAX = 200;

  @Container
  static final MySQLContainer<?> MYSQL =
      new MySQLContainer<>("mysql:8.0")
          .withDatabaseName("opensca")
          .withUsername("opensca")
          .withPassword("opensca");

  private static JdbcTemplate jdbc;
  /** 经 Spring AOP 代理的 ScanService——@Transactional 回调入口在此才真实生效。 */
  private static ScanService proxy;
  /** 模拟 controller 入口的外层 @Transactional（与代理共用同一事务管理器）。 */
  private static TransactionTemplate outerTx;
  /** MinIO mock（@Bean 持有；用例在 @BeforeEach 里 reset + 重桩结果流）。 */
  private static MinioClient minioMock;
  private static ConfigurableApplicationContext springContext;

  @Configuration
  @EnableTransactionManagement
  static class TxConfig {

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

    /** 审计真件（record 走真库）；审计开关 mock 置开（默认开）。 */
    @Bean
    AuditService auditService(JdbcTemplate jdbcTemplate) {
      SystemSettingsService settings = mock(SystemSettingsService.class);
      when(settings.auditLogEnabled()).thenReturn(true);
      return new AuditService(jdbcTemplate, new JsonSupport(new ObjectMapper()), settings);
    }

    /** 真件：从 ThreadLocal 的真实 SessionUser 解析租户（@BeforeEach set / @AfterEach clear）。 */
    @Bean
    TenantScope tenantScope() {
      return new TenantScope();
    }

    /** CustomerScope 真件（finding 租户谓词 / 资产归属过滤用，回调入库路径只做只读判定）。 */
    @Bean
    CustomerScope customerScope(JdbcTemplate jdbcTemplate, TenantScope tenantScope) {
      return new CustomerScope(jdbcTemplate, tenantScope);
    }

    @Bean
    FindingService findingService(JdbcTemplate jdbcTemplate, AuditService auditService,
        TenantScope tenantScope, CustomerScope customerScope) {
      // 五参构造：六参形态的 ObjectProvider<ScanService> 本场景不触达（回调入库不发起自动复测派发）
      return new FindingService(jdbcTemplate, new JsonSupport(new ObjectMapper()),
          auditService, tenantScope, customerScope);
    }

    @Bean
    AssetService assetService(JdbcTemplate jdbcTemplate, AuditService auditService,
        TenantScope tenantScope, CustomerScope customerScope) {
      return new AssetService(jdbcTemplate, auditService, tenantScope, customerScope);
    }

    /** MinIO mock 单例（真 MySQL 容器只替数据库；对象内容由各用例 @BeforeEach 重桩）。 */
    @Bean
    MinioClient minioClient() {
      minioMock = mock(MinioClient.class);
      return minioMock;
    }

    /**
     * ScanService 真件（经代理）：ScannerClient/AiConfigService 用 mock——本场景不触达；
     * 结果 JSON 由 MinIO mock 的返回流供给，哈希/派发链路不触达。注入与代理同一个
     * transactionManager——入库段 REQUIRES_NEW 的事务由它管理（评审 C1 的被测对象）。
     */
    @Bean
    ScanService scanService(JdbcTemplate jdbcTemplate, AuditService auditService,
        TenantScope tenantScope, FindingService findingService, AssetService assetService,
        MinioClient minioClient, PlatformTransactionManager transactionManager) {
      AppProperties properties = new AppProperties();
      properties.getMinio().setBucket("opensca-test");
      return new ScanService(jdbcTemplate, new JsonSupport(new ObjectMapper()),
          mock(ScannerClient.class), minioClient, properties, findingService, auditService,
          tenantScope, mock(AiConfigService.class), assetService, transactionManager);
    }
  }

  @BeforeAll
  static void migrateSeedAndBuildContext() {
    DriverManagerDataSource ds =
        new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
    // 用真实迁移建表：schema 若与代码不一致，这里先炸（比线上炸好）
    Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();

    // 精简上下文：构造器 register 后自带 refresh，不可再调 refresh（样板教训）
    var ctx = new AnnotationConfigApplicationContext(TxConfig.class);
    springContext = ctx;
    jdbc = springContext.getBean(JdbcTemplate.class);
    proxy = springContext.getBean(ScanService.class);
    outerTx = new TransactionTemplate(springContext.getBean(PlatformTransactionManager.class));

    seedCallbackData();
  }

  @AfterAll
  static void closeContext() {
    if (springContext != null) {
      springContext.close();
    }
  }

  /** 回调场景最小数据集：租户/用户/项目 + 一条 RUNNING 扫描任务（回调会把它推到 COMPLETED）。 */
  private static void seedCallbackData() {
    jdbc.update("INSERT INTO tenant (id, name, code) VALUES (?, '租户A', 'tenant-a')", TENANT_ID);
    jdbc.update(
        "INSERT INTO sys_user (username, password_hash, display_name, tenant_id) "
            + "VALUES ('it-user', 'seed-not-a-real-login', '集成测试用户', ?)",
        TENANT_ID);
    jdbc.update(
        "INSERT INTO project (id, tenant_id, name, code) VALUES (?, ?, '回调集成项目', 'proj-callback-it')",
        PROJECT_ID, TENANT_ID);
    jdbc.update(
        """
        INSERT INTO scan_task (business_task_id, project_id, project_name, input_object_key,
            output_prefix, formats_json, status, progress, tenant_id)
        VALUES (?, ?, '回调集成项目', 'uploads/it/x.jar', 'results/IT-CALLBACK-001/',
            CAST('["json"]' AS JSON), 'RUNNING', 50, ?)
        """,
        BUSINESS_TASK_ID, PROJECT_ID, TENANT_ID);
  }

  /** 每条用例前：登录态 + MinIO 结果流重桩（默认空流=无明细）。 */
  @BeforeEach
  void setUpSessionAndMinio() throws Exception {
    TenantContext.set(new AuthService.SessionUser(
        7L, "it-user", "集成测试用户", Set.of("USER"),
        Instant.now().plusSeconds(3600).toEpochMilli(), TENANT_ID));
    reset(minioMock);
    io.minio.GetObjectResponse empty = mock(io.minio.GetObjectResponse.class);
    when(empty.read(any(byte[].class), any(Integer.class), any(Integer.class))).thenReturn(-1);
    when(minioMock.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(empty);
  }

  @AfterEach
  void resetCallbackBaseline() {
    // 用例间顺序无关：清掉上一条用例提交的 finding/asset 与失败留痕，任务恢复 RUNNING 基准
    jdbc.update("DELETE FROM finding WHERE scan_task_id = "
        + "(SELECT id FROM scan_task WHERE business_task_id = ?)", BUSINESS_TASK_ID);
    jdbc.update("DELETE FROM asset WHERE project_id = ?", PROJECT_ID);
    jdbc.update("UPDATE scan_task SET status = 'RUNNING', progress = 50, error_message = '' "
        + "WHERE business_task_id = ?", BUSINESS_TASK_ID);
    TenantContext.clear();
  }

  /** 把 MinIO getObject 的返回流指到给定 JSON（GetObjectResponse 无 builder：mock 实例）。 */
  private static void stubDetailJson(String detailJson) throws Exception {
    byte[] bytes = detailJson.getBytes(StandardCharsets.UTF_8);
    io.minio.GetObjectResponse response = mock(io.minio.GetObjectResponse.class);
    when(response.read(any(byte[].class), any(Integer.class), any(Integer.class)))
        .thenAnswer(inv -> {
          byte[] buf = inv.getArgument(0);
          int off = inv.getArgument(1);
          int len = inv.getArgument(2);
          int n = Math.min(len, bytes.length);
          if (n <= 0) {
            return -1;
          }
          System.arraycopy(bytes, 0, buf, off, n);
          return n;
        });
    reset(minioMock);
    when(minioMock.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(response);
  }

  /** 失败注入 seed：一条可入库 finding + 组件名超 asset.name 列宽（触发真库 Data too long）。 */
  private void stubOverlongComponentSeed() throws Exception {
    stubDetailJson("{\"findings\": [{\"rule_id\": \"VULN_IT_001\", \"description\": "
        + "\"集成测试发现：已知漏洞\", \"severity\": \"high\", \"component_name\": \"axios\", "
        + "\"component_version\": \"0.18.0\"}], \"components\": [{\"name\": \""
        + "A".repeat(ASSET_NAME_MAX + 50) + "\", \"version\": \"1.0\"}]}");
  }

  /** 成功路径 seed：一条可入库 finding + 合规组件（finding/asset 都应落行）。 */
  private void stubValidSeed() throws Exception {
    stubDetailJson("{\"findings\": [{\"rule_id\": \"VULN_IT_001\", \"description\": "
        + "\"集成测试发现：已知漏洞\", \"severity\": \"high\", \"component_name\": \"axios\", "
        + "\"component_version\": \"0.18.0\"}], \"components\": [{\"name\": \"axios\", "
        + "\"version\": \"0.18.0\"}]}");
  }

  /**
   * 核心用例（复刻 C1 缺陷场景）：外层事务内经<b>代理</b>调 applyCallback，入库段因 seed 数据
   * 真库报错整段失败。修复后断言：外层提交不抛 UnexpectedRollbackException；状态保持 COMPLETED
   * （外层 UPDATE 幸存）；error_message 留痕；finding/asset 零行（REQUIRES_NEW 段自己回滚）。
   */
  @Test
  void 入库失败时外层事务保持健康_状态与error_message提交_入库段回滚() throws Exception {
    stubOverlongComponentSeed();

    // 与 ScannerCallbackController.callback 同形态：外层事务（模拟 @Transactional applyCallback）
    outerTx.executeWithoutResult(status -> proxy.applyCallback(completedCallback()));

    // 外层提交健康：状态行 UPDATE 幸存（修复前 rollback-only 整体回滚 → 停回 RUNNING）
    Map<String, Object> task = jdbc.queryForMap(
        "SELECT status, error_message FROM scan_task WHERE business_task_id = ?", BUSINESS_TASK_ID);
    assertThat(task.get("status"))
        .as("入库段失败不拖垮外层事务：任务状态保持 COMPLETED")
        .isEqualTo("COMPLETED");
    assertThat(String.valueOf(task.get("error_message")))
        .as("error_message 必须在外层事务里成功提交，留可读线索")
        .contains("结果解析入库失败");

    Integer findingRows = jdbc.queryForObject(
        "SELECT COUNT(*) FROM finding WHERE scan_task_id = "
            + "(SELECT id FROM scan_task WHERE business_task_id = ?)",
        Integer.class, BUSINESS_TASK_ID);
    assertThat(findingRows)
        .as("入库段 REQUIRES_NEW 自己回滚：失败批次不得留下半截发现行（asset 失败前的 finding 插入一并回滚）")
        .isZero();

    Integer assetRows = jdbc.queryForObject(
        "SELECT COUNT(*) FROM asset WHERE project_id = ?", Integer.class, PROJECT_ID);
    assertThat(assetRows).as("触发失败的 asset 插入必须回滚").isZero();
  }

  /** 成功对照：入库段正常提交，finding/asset 落行 + 状态 COMPLETED（隔离改造不改成功语义）。 */
  @Test
  void 入库成功时finding与asset落行_状态COMPLETED_无失败留痕() throws Exception {
    stubValidSeed();

    outerTx.executeWithoutResult(status -> proxy.applyCallback(completedCallback()));

    Integer findingRows = jdbc.queryForObject(
        "SELECT COUNT(*) FROM finding WHERE scan_task_id = "
            + "(SELECT id FROM scan_task WHERE business_task_id = ?)",
        Integer.class, BUSINESS_TASK_ID);
    assertThat(findingRows).as("成功路径：seed 的可解析 finding 必须入库").isEqualTo(1);
    Integer assetRows = jdbc.queryForObject(
        "SELECT COUNT(*) FROM asset WHERE project_id = ?", Integer.class, PROJECT_ID);
    assertThat(assetRows).as("成功路径：组件同步进资产清单").isEqualTo(1);
    String status = jdbc.queryForObject(
        "SELECT status FROM scan_task WHERE business_task_id = ?", String.class, BUSINESS_TASK_ID);
    assertThat(status).isEqualTo("COMPLETED");
    String errorMessage = jdbc.queryForObject(
        "SELECT error_message FROM scan_task WHERE business_task_id = ?",
        String.class, BUSINESS_TASK_ID);
    assertThat(String.valueOf(errorMessage)).as("成功路径不得误写失败提示").isEmpty();
  }

  private static ScannerCallbackController.ScannerCallbackRequest completedCallback() {
    return new ScannerCallbackController.ScannerCallbackRequest(
        BUSINESS_TASK_ID, "scan-1", "COMPLETED", 100, null, Map.of(),
        "results/IT-CALLBACK-001/report.json", List.of("results/IT-CALLBACK-001/report.json"), null);
  }
}
