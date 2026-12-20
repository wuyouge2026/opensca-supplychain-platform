package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * 阶段列表读取与状态推进（2026-12-18 P0 编排骨架）。
 *
 * <p>锁定：① 列表租户隔离（跨租户 404）+ projectName；② 存量项目 0 行时惰性补齐；
 * ③ 状态机主路径/受阻/打回/乱序完成 409；④ 时间戳只在边界写入；⑤ 审计
 * PROJECT_STAGE_STATUS_CHANGED 记 from/to/stageNo；⑥ dataSummary 七个阶段各自的
 * 防御式取数（缺失→null，来源查询炸了也不 500）。
 */
class ProjectStageServiceTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectStageService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    service = new ProjectStageService(jdbcTemplate, tenantScope, auditService);
  }

  // ── 列表读取 ─────────────────────────────────────────────

  /** 列表 SQL 分派：project_stage 查询 → 阶段行；project 查询 → 租户校验。
   *  注意先判 project_stage（"FROM project" 是它的子串）。 */
  private void stubListSql(String projectName, List<ProjectStageService.StageRow> rows) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage")) {
            return rows;
          }
          if (sql.contains("FROM project")) {
            return projectName == null ? List.of() : List.of(projectName);
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
  }

  private static ProjectStageService.StageRow stageRow(int no, String key, String name, String status,
      String owner, String note, java.time.Instant startedAt, java.time.Instant completedAt) {
    return new ProjectStageService.StageRow(no, key, name, status, owner, note, startedAt, completedAt);
  }

  /** 七行阶段行（阶段 1 IN_PROGRESS，其余 PENDING）——已实例化项目的稳定读态。 */
  private static List<ProjectStageService.StageRow> sevenRows() {
    return List.of(
        stageRow(1, "asset_intake", "资产接入", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null),
        stageRow(2, "auto_scan", "自动化检测", "PENDING", null, null, null, null),
        stageRow(3, "dep_governance", "依赖治理", "PENDING", null, null, null, null),
        stageRow(4, "sbom_transparency", "SBOM 透明化", "PENDING", null, null, null, null),
        stageRow(5, "risk_grading", "风险定级", "PENDING", null, null, null, null),
        stageRow(6, "closed_loop", "闭环处置", "PENDING", null, null, null, null),
        stageRow(7, "trusted_verify", "可信验证", "PENDING", null, null, null, null));
  }

  @Test
  void 列表_返回七阶段与项目名() {
    stubListSql("演示项目", sevenRows());

    Map<String, Object> result = service.listStages(PROJECT_ID);

    assertThat(result.get("projectName")).isEqualTo("演示项目");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items).hasSize(7);
    assertThat(items.get(0))
        .containsEntry("stageNo", 1)
        .containsEntry("stageKey", "asset_intake")
        .containsEntry("stageName", "资产接入")
        .containsEntry("status", "IN_PROGRESS");
    // 每个阶段都有 dataSummary 键（防御式：缺数据时字段为 null，而非键缺失）
    assertThat(items.get(0)).containsKey("dataSummary");
  }

  @Test
  void 列表_跨租户按不存在404() {
    stubListSql(null, List.of());

    assertThatThrownBy(() -> service.listStages(PROJECT_ID))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining(String.valueOf(PROJECT_ID));
  }

  @Test
  void 列表_存量项目零行时惰性实例化() {
    // project 存在但 project_stage 0 行：先走 ensureStages（COUNT=0 → INSERT），再读回
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);
    stubListSql("存量项目", List.of());

    service.listStages(PROJECT_ID);

    verify(jdbcTemplate).update(contains("INSERT INTO project_stage"), any(Object[].class));
  }

  // ── 状态推进 ─────────────────────────────────────────────

  /** 推进 SQL 分派：project_stage → 阶段行（先判，"FROM project" 是子串）；project → 租户校验。 */
  private void stubTransitionSql(ProjectStageService.StageRow row, int completedBefore) {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage WHERE")) {
            return row == null ? List.of() : List.of(row);
          }
          if (sql.contains("FROM project")) {
            return List.of("演示项目");
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
    when(jdbcTemplate.queryForObject(contains("status = 'COMPLETED'"), eq(Integer.class),
        any(Object[].class))).thenReturn(completedBefore);
  }

  @Test
  void 推进_PENDING到IN_PROGRESS_写started_at() {
    stubTransitionSql(
        stageRow(1, "asset_intake", "资产接入", "PENDING", null, null, null, null), 0);

    service.changeStatus(PROJECT_ID, 1, new ProjectStageController.StatusChangeRequest(
        "IN_PROGRESS", "张三", "开工"));

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("started_at")
        .contains("status = ?")
        .contains("tenant_id = ?")
        .contains("stage_no = ?");
    Object[] args = argsCaptor.getValue();
    assertThat(args[0]).isEqualTo("IN_PROGRESS");
    assertThat(args[1]).isEqualTo("张三");
    assertThat(args[2]).isEqualTo("开工");
    assertThat(args[3]).isInstanceOf(java.sql.Timestamp.class);
  }

  @Test
  void 推进_IN_PROGRESS到COMPLETED_写completed_at() {
    stubTransitionSql(
        stageRow(2, "auto_scan", "自动化检测", "IN_PROGRESS", "张三", null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 1);

    service.changeStatus(PROJECT_ID, 2, new ProjectStageController.StatusChangeRequest(
        "COMPLETED", "张三", "扫描完成"));

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("completed_at");
    Object[] args = argsCaptor.getValue();
    assertThat(args[0]).isEqualTo("COMPLETED");
    assertThat(args[3]).isInstanceOf(java.sql.Timestamp.class);
  }

  @Test
  void 推进_完成保留既有started_at() {
    stubTransitionSql(
        stageRow(2, "auto_scan", "自动化检测", "IN_PROGRESS", "张三", null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 1);

    service.changeStatus(PROJECT_ID, 2, new ProjectStageController.StatusChangeRequest(
        "COMPLETED", null, null));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(anyString(), argsCaptor.capture());
    // started_at 参数位置取行上已有值（Timestamp），不是 null（完成不抹掉开始时间）
    assertThat(argsCaptor.getValue()[3]).isInstanceOf(java.sql.Timestamp.class);
  }

  @Test
  void 推进_任意状态到BLOCKED_允许() {
    stubTransitionSql(
        stageRow(3, "dep_governance", "依赖治理", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 2);

    service.changeStatus(PROJECT_ID, 3, new ProjectStageController.StatusChangeRequest(
        "BLOCKED", null, "上游依赖待确认"));

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(argsCaptor.getValue()[0]).isEqualTo("BLOCKED");
  }

  @Test
  void 推进_BLOCKED到IN_PROGRESS_打回允许() {
    stubTransitionSql(
        stageRow(3, "dep_governance", "依赖治理", "BLOCKED", null, null, null, null), 2);

    service.changeStatus(PROJECT_ID, 3, new ProjectStageController.StatusChangeRequest(
        "IN_PROGRESS", null, "解除阻塞"));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(anyString(), argsCaptor.capture());
    assertThat(argsCaptor.getValue()[0]).isEqualTo("IN_PROGRESS");
  }

  @Test
  void 推进_乱序完成_前序未完成时409() {
    // 阶段 3 想完成，但前序 2 个阶段只有 1 个 COMPLETED
    stubTransitionSql(
        stageRow(3, "dep_governance", "依赖治理", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 1);

    assertThatThrownBy(() -> service.changeStatus(PROJECT_ID, 3,
        new ProjectStageController.StatusChangeRequest("COMPLETED", null, null)))
        .isInstanceOf(StateConflictException.class)
        .as("用户可读消息：说明顺序门禁，HTTP 层的 409 由异常映射承担，不进文案")
        .hasMessageContaining("顺序")
        .hasMessageContaining("COMPLETED");

    verify(jdbcTemplate, org.mockito.Mockito.never())
        .update(anyString(), any(Object[].class));
  }

  @Test
  void 推进_前序全部完成_允许完成() {
    stubTransitionSql(
        stageRow(3, "dep_governance", "依赖治理", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 2);

    service.changeStatus(PROJECT_ID, 3, new ProjectStageController.StatusChangeRequest(
        "COMPLETED", null, null));

    verify(jdbcTemplate).update(contains("completed_at"), any(Object[].class));
  }

  @Test
  void 推进_COMPLETED为终态_不可再变() {
    stubTransitionSql(
        stageRow(2, "auto_scan", "自动化检测", "COMPLETED", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"),
            java.time.Instant.parse("2026-12-18T01:00:00Z")), 1);

    assertThatThrownBy(() -> service.changeStatus(PROJECT_ID, 2,
        new ProjectStageController.StatusChangeRequest("IN_PROGRESS", null, null)))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("COMPLETED")
        .hasMessageContaining("终态");
  }

  @Test
  void 推进_非法状态名_400() {
    assertThatThrownBy(() -> service.changeStatus(PROJECT_ID, 1,
        new ProjectStageController.StatusChangeRequest("DONE", null, null)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("DONE");
  }

  @Test
  void 推进_阶段不存在_404() {
    stubTransitionSql(null, 0);

    assertThatThrownBy(() -> service.changeStatus(PROJECT_ID, 9,
        new ProjectStageController.StatusChangeRequest("IN_PROGRESS", null, null)))
        .isInstanceOf(NotFoundException.class);
  }

  @Test
  void 推进_写审计含from与to与stageNo() {
    stubTransitionSql(
        stageRow(1, "asset_intake", "资产接入", "PENDING", null, null, null, null), 0);

    service.changeStatus(PROJECT_ID, 1, new ProjectStageController.StatusChangeRequest(
        "IN_PROGRESS", "张三", "开工"));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detailCaptor =
        ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("tester"), eq(ProjectStageService.ACTION_STAGE_STATUS_CHANGED),
        eq("project_stage"), eq(String.valueOf(PROJECT_ID)), detailCaptor.capture());
    Map<String, Object> detail = detailCaptor.getValue();
    assertThat(detail)
        .containsEntry("projectId", PROJECT_ID)
        .containsEntry("stageNo", 1)
        .containsEntry("stageKey", "asset_intake")
        .containsEntry("fromStatus", "PENDING")
        .containsEntry("toStatus", "IN_PROGRESS");
  }

  // ── dataSummary（防御式取数） ────────────────────────────

  /** 只分派 dataSummary 的来源查询；阶段行按已实例化的 7 行读态返回。 */
  private void stubSummaryDefault() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenAnswer(inv -> {
          String sql = inv.getArgument(0);
          if (sql.contains("FROM project_stage")) {
            return sevenRows();
          }
          if (sql.contains("FROM project")) {
            return List.of("演示项目");
          }
          throw new IllegalStateException("未预期的 SQL: " + sql);
        });
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new org.springframework.dao.EmptyResultDataAccessException(1));
  }

  @Test
  void dataSummary_阶段一_资产数() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForObject(contains("FROM asset"), eq(Integer.class), any(Object[].class)))
        .thenReturn(3);

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(0).get("dataSummary"))
        .isEqualTo(Map.of("assetCount", 3));
  }

  @Test
  void dataSummary_阶段二_最近扫描状态与发现数() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(Map.of("id", 9L, "status", "COMPLETED"));
    when(jdbcTemplate.queryForObject(contains("FROM finding"), eq(Integer.class), any(Object[].class)))
        .thenReturn(12);

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(1).get("dataSummary"))
        .isEqualTo(Map.of("latestScanTaskId", 9L, "latestScanStatus", "COMPLETED", "findingCount", 12));
  }

  @Test
  void dataSummary_阶段三_可达性发现计数() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForObject(contains("source = 'depreach'"), eq(Integer.class),
        any(Object[].class))).thenReturn(5);

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(2).get("dataSummary"))
        .isEqualTo(Map.of("reachabilityFindingCount", 5));
  }

  @Test
  void dataSummary_阶段四_SBOM记录数() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForObject(contains("FROM sbom_record"), eq(Integer.class),
        any(Object[].class))).thenReturn(2);

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(3).get("dataSummary"))
        .isEqualTo(Map.of("sbomCount", 2));
  }

  @Test
  void dataSummary_阶段五_最近报告() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForMap(contains("FROM report"), any(Object[].class)))
        .thenReturn(Map.of("id", 7L, "report_count", 4));

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(4).get("dataSummary"))
        .isEqualTo(Map.of("latestReportId", 7L, "reportCount", 4));
  }

  @Test
  void dataSummary_阶段六_整改计划与复测计数() {
    stubSummaryDefault();
    when(jdbcTemplate.queryForMap(contains("FROM remediation_plan"), any(Object[].class)))
        .thenReturn(Map.of("open_count", 3, "done_count", 2));
    when(jdbcTemplate.queryForObject(contains("FROM finding_retest"), eq(Integer.class),
        any(Object[].class))).thenReturn(6);

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items.get(5).get("dataSummary"))
        .isEqualTo(Map.of("planOpenCount", 3, "planDoneCount", 2, "retestCount", 6));
  }

  @Test
  void dataSummary_阶段七_制品哈希尚未落库时返回null并注明() {
    stubSummaryDefault();

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    // P0 不建哈希：无任何制品 SHA-256 留档列可查，如实返回 null 并注明口径
    Map<String, Object> expected = new java.util.LinkedHashMap<>();
    expected.put("artifactSha256", null);
    expected.put("artifactSha256Available", false);
    expected.put("note", "尚无上传制品的扫描任务（制品哈希在上传/登记时点留档）");
    assertThat(items.get(6).get("dataSummary")).isEqualTo(expected);
  }

  @Test
  void dataSummary_来源查询炸掉也不影响整个列表() {
    stubSummaryDefault();
    // 资产计数查询直接抛错：整个列表仍要返回，阶段 1 的 dataSummary 归 null
    when(jdbcTemplate.queryForObject(contains("FROM asset"), eq(Integer.class), any(Object[].class)))
        .thenThrow(new RuntimeException("asset 表不可用"));

    Map<String, Object> result = service.listStages(PROJECT_ID);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
    assertThat(items).hasSize(7);
    assertThat(items.get(0).get("dataSummary")).isNull();
    assertThat(items.get(3).get("dataSummary"))
        .as("其它阶段的取数不受单个阶段失败影响")
        .isNotNull();
  }

  /**
   * {@code recordGateRejection} 必须是 {@code REQUIRES_NEW}（Task 4 评审 C1，2026-12-19）。
   *
   * <p>为什么不可替代：CopilotActionService.confirm 带 {@code @Transactional}，stage.transition
   * 执行器的 {@code changeStatus} 以 REQUIRED 加入同一事务；门禁抛 {@code GateRejectedException}
   * 会把该事务标记 rollback-only——执行器 catch 后补调的 {@code recordGateRejection} 若仍在
   * 这条事务里执行，note 留痕 + {@code PROJECT_STAGE_GATE_REJECTED} 审计会随 confirm 的整体
   * 回滚一起丢失。控制器先例成立的前提（端点无事务包裹）在 confirm 里不存在。
   * 本方法自带 catch(RuntimeException)：正常失败（留痕的 update 失败）被吞掉、409 保持可读；
   * 极窄边界（audit 写失败）会在 commit 边界抛 UnexpectedRollbackException 冒泡——调用点若在
   * confirm 事务内，409 降级 500（无数据损坏）。真库行为已于 2026-12-19 e2e 实证：
   * 阶段 4 SBOM 门禁拒绝后 PROJECT_STAGE_GATE_REJECTED 审计与 note 留痕落库、阶段状态未变、
   * 提案保持 PENDING。
   *
   * <p>结构断言而非真库集成：本仓库无 @SpringBootTest 基建；「注解在不在」是编译产物的静态
   * 事实。真库下的「独立提交/外层回滚不吞留痕」行为已于 2026-12-19 e2e 实证；
   * 自动化集成用例见 StageGateRejectionIntegrationTest（真 MySQL + 真事务）。
   */
  @Test
  void 门禁拒绝留痕标注REQUIRES_NEW以脱离confirm回滚事务() {
    try {
      assertThat(
              ProjectStageService.class
                  .getMethod("recordGateRejection", long.class, int.class, List.class)
                  .getAnnotation(Transactional.class))
          .as("recordGateRejection 的 REQUIRES_NEW 是「留痕独立提交」的唯一执行者；"
                  + "被调进 confirm 的回滚事务时（Copilot 执行器路径），没有它留痕必然丢失")
          .isNotNull()
          .extracting(Transactional::propagation)
          .isEqualTo(Propagation.REQUIRES_NEW);
    } catch (NoSuchMethodException e) {
      throw new AssertionError("recordGateRejection(long,int,List) 方法签名不存在", e);
    }
  }
}
