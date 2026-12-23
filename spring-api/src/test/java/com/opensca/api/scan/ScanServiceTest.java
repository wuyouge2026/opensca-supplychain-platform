package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.asset.AssetService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerClient;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.AiConfigService;
import io.minio.MinioClient;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 扫描回调的 finding 入库失败处理（2026-12 审计 P1-2 + 评审 C1/M1/M2）。
 *
 * <p>背景：{@code applyCallback} 先把任务写成 COMPLETED，再解析结果 JSON 入库 finding/资产/SBOM。
 * 入库段经 {@link org.springframework.transaction.support.TransactionTemplate}
 * （PROPAGATION_REQUIRES_NEW）在独立事务里执行——否则 {@code FindingService.ingestFindings}
 * / {@code AssetService.syncComponentsFromScan} 自带的 {@code @Transactional}(REQUIRED) 会加入
 * 回调事务，入库失败把共享事务标 rollback-only，catch 里的 error_message 回写随整事务回滚，
 * scanner 还会收到 500。隔离失败后：入库段自己回滚，外层事务保持健康，error_message 正常提交。
 *
 * <p>失败线索口径（M1/M2）：两条路径都回写同一文案——明细 JSON 读取失败（对象存储丢文件，
 * {@code loadDetailJson} 返 null，信号异常 {@link IngestFailureSignal} 走同一 catch）与入库段
 * 抛异常。文案与 {@code reingestFindings} 实际能力对齐：只重放 findings+assets，SBOM/拓扑需重跑。
 *
 * <p>mock 形态沿用 {@code ScanServiceRetestCallbackTest}：jdbcTemplate 全 mock、
 * queryForObject 桩任务行；MinIO 结果流用 {@code ScanServiceArtifactHashTest} 同款
 * GetObjectResponse mock（GetObjectResponse 无 builder）。REQUIRES_NEW 的事务隔离语义由
 * 真库集成测试 {@code ScanCallbackIngestIntegrationTest} 复刻缺陷场景验证。
 */
class ScanServiceTest {

  private static final long TASK_ID = 42L;
  private static final String BUSINESS_TASK_ID = "scan_abc123";
  private static final long PROJECT_ID = 50L;

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private MinioClient minioClient;
  private ScanService scanService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    findingService = mock(FindingService.class);
    minioClient = mock(MinioClient.class);
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(1L);
    scanService =
        new ScanService(
            jdbcTemplate,
            new JsonSupport(new ObjectMapper()),
            mock(ScannerClient.class),
            minioClient,
            new AppProperties(),
            findingService,
            mock(AuditService.class),
            tenantScope,
            mock(AiConfigService.class),
            mock(AssetService.class));
    ScanTaskDto task =
        new ScanTaskDto(
            TASK_ID, BUSINESS_TASK_ID, PROJECT_ID, "Demo", "scan-1", "uploads/biz/x.zip",
            "results/biz", "x.zip", List.of("json"), "RUNNING", 50, Map.of(), "",
            List.of(), "", Instant.now(), Instant.now());
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(task);
  }

  /** COMPLETED 回调：report.json 是明细键（回调链会读它做 finding/资产入库）。 */
  private static ScannerCallbackController.ScannerCallbackRequest completedCallback() {
    return new ScannerCallbackController.ScannerCallbackRequest(
        BUSINESS_TASK_ID, "scan-1", "COMPLETED", 100, null, Map.of(),
        "results/biz/result.json", List.of("results/biz/report.json"), null);
  }

  /** 把 MinIO 结果 JSON 流指到本地字节（GetObjectResponse 无 builder：mock 实例，既有测试同口径）。 */
  private void stubDetailJson(byte[] bytes) throws Exception {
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
    when(minioClient.getObject(any(io.minio.GetObjectArgs.class))).thenReturn(response);
  }

  /** MinIO 读对象直接失败（fetchResultJson 吞异常返 null 的另一形态）。 */
  private void stubDetailJsonUnreadable() throws Exception {
    when(minioClient.getObject(any(io.minio.GetObjectArgs.class)))
        .thenThrow(new RuntimeException("object gone"));
  }

  /** 捕获全部 jdbcTemplate.update 调用（SQL 文本 + 绑定参数）。 */
  private record CapturedUpdates(List<String> sqls, List<Object[]> allArgs) {

    /** 定位「结果解析入库失败」回写语句的下标；不存在返回 -1。 */
    int indexOfWriteback() {
      for (int i = 0; i < allArgs.size(); i++) {
        for (Object arg : allArgs.get(i)) {
          if (arg instanceof String message && message.startsWith("结果解析入库失败")) {
            return i;
          }
        }
      }
      return -1;
    }
  }

  private CapturedUpdates capturedUpdates() {
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, org.mockito.Mockito.atLeastOnce()).update(sql.capture(), args.capture());
    return new CapturedUpdates(sql.getAllValues(), args.getAllValues());
  }

  /** 文案口径（M2）：与 reingestFindings 实际能力（只重放 findings+assets）对齐。 */
  private static String expectedHintSuffix() {
    return "；部分结果（发现清单）可用 POST /api/scans/" + TASK_ID
        + "/reingest 重放（管理员操作），SBOM/拓扑需重跑扫描";
  }

  private static void assertWritebackShape(CapturedUpdates updates, String expectedBodyPart) {
    int writebackIndex = updates.indexOfWriteback();
    assertThat(writebackIndex)
        .as("入库失败时必须有一条 jdbcTemplate.update 把「结果解析入库失败：…」写进 error_message")
        .isGreaterThanOrEqualTo(0);
    assertThat(updates.sqls().get(writebackIndex))
        .contains("UPDATE scan_task")
        .contains("error_message")
        .contains("WHERE business_task_id = ?");
    Object[] writebackArgs = updates.allArgs().get(writebackIndex);
    assertThat((String) writebackArgs[0])
        .startsWith("结果解析入库失败：")
        .contains(expectedBodyPart)
        .endsWith(expectedHintSuffix());
    // 按 business_task_id 定位（与状态行 UPDATE 同款 WHERE）：末参是回调的业务任务号
    assertThat(writebackArgs[writebackArgs.length - 1]).isEqualTo(BUSINESS_TASK_ID);
  }

  @Test
  void completed回调_入库失败_回写error_message并引导reingest不改状态() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    doThrow(new RuntimeException("数据库连接中断")).when(findingService)
        .ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());

    scanService.applyCallback(completedCallback());

    CapturedUpdates updates = capturedUpdates();
    // 第一条仍是回调状态行：任务状态保持 COMPLETED（结果 JSON 已落对象存储，不改语义）
    assertThat(updates.sqls().get(0)).contains("UPDATE scan_task").contains("status = ?");
    assertThat(updates.allArgs().get(0)).contains("COMPLETED");

    // 回写语句存在且文案与 reingest 实际能力对齐
    assertWritebackShape(updates, "数据库连接中断");

    // 入库段在独立事务里跑（评审 C1）：REQUIRES_NEW 的事务语义由 TransactionTemplate.execute 提供
    verify(findingService).ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());
  }

  @Test
  void completed回调_入库失败_异常message超300字符被截断() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    // 400 字符异常 message：300 截断点之后的内容（TAIL_BEYOND_300）不得出现在回写里
    String longMessage = "X".repeat(300) + "TAIL_BEYOND_300";
    doThrow(new RuntimeException(longMessage)).when(findingService)
        .ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());

    scanService.applyCallback(completedCallback());

    CapturedUpdates updates = capturedUpdates();
    int writebackIndex = updates.indexOfWriteback();
    assertThat(writebackIndex).as("截断用例同样要求回写存在").isGreaterThanOrEqualTo(0);
    String message = (String) updates.allArgs().get(writebackIndex)[0];
    String prefix = "结果解析入库失败：";
    String suffix = expectedHintSuffix();
    assertThat(message).startsWith(prefix).endsWith(suffix);
    String body = message.substring(prefix.length(), message.length() - suffix.length());
    assertThat(body).as("原始异常 message 必须截断到 300 字符").hasSize(300);
    assertThat(message).as("截断点之后的内容不得残留").doesNotContain("TAIL_BEYOND_300");
  }

  @Test
  void completed回调_明细JSON缺失_同样回写入库失败提示() throws Exception {
    // M1：对象存储丢文件——loadDetailJson/fetchResultJson 吞异常返回 null，此时之前没有任何线索
    stubDetailJsonUnreadable();

    scanService.applyCallback(completedCallback());

    assertWritebackShape(capturedUpdates(), "No available detail JSON");
    // null 路径没有可入库的明细：findingService 不得被调
    verify(findingService, never()).ingestFindings(any(long.class), any(), anyMap());
  }

  @Test
  void completed回调_入库成功_不写入库失败提示() throws Exception {
    stubDetailJson("{\"findings\": [], \"components\": []}".getBytes(StandardCharsets.UTF_8));
    when(findingService.ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap())).thenReturn(3);

    scanService.applyCallback(completedCallback());

    // 成功路径不受影响：没有任何回写语句带「结果解析入库失败」提示
    CapturedUpdates updates = capturedUpdates();
    assertThat(updates.indexOfWriteback())
        .as("入库成功时不得误写失败提示到 error_message")
        .isNegative();
    verify(findingService).ingestFindings(eq(TASK_ID), eq(PROJECT_ID), anyMap());
  }

  /**
   * Spring 构造器解析的结构性护栏（复审新 Critical 闭环）：候选公共构造器多于一个且都无
   * {@code @Autowired} 时，组件扫描回退 getDefaultConstructor 失败——应用上下文启动即
   * {@code BeanCreationException}。编译期与 mock 单测都不暴露（直调不走容器），只能在
   * 静态结构上钉死：ScanService 必须恰好有一个 {@code @Autowired} 构造器，且它带
   * {@code PlatformTransactionManager}（事务隔离能力的载体，防止注解挂错到兼容构造器上）。
   * 仓库先例：FindingService/AuditService 的「全参 @Autowired + 兼容短构造器委托」同款。
   */
  @Test
  void scanService构造器可被Spring解析_唯一autowired候选() {
    java.lang.reflect.Constructor<?>[] constructors = ScanService.class.getConstructors();
    java.util.List<java.lang.reflect.Constructor<?>> annotated =
        java.util.Arrays.stream(constructors)
            .filter(c -> c.isAnnotationPresent(
                org.springframework.beans.factory.annotation.Autowired.class))
            .toList();

    assertThat(annotated)
        .as("ScanService 必须恰好有一个 @Autowired 构造器——多公共构造器且无注解时 "
                + "Spring 上下文启动抛 BeanCreationException（No default constructor found），"
                + "实际公共构造器 %d 个", constructors.length)
        .hasSize(1);
    assertThat(annotated.get(0).getParameterTypes())
        .as("@Autowired 必须落在全参构造器上（含 PlatformTransactionManager）")
        .contains(org.springframework.transaction.PlatformTransactionManager.class);
  }
}
