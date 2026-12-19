package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ApiExceptionHandler;
import com.opensca.api.common.GateRejectedException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.project.ArtifactHashResolver;
import com.opensca.api.security.TenantScope;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.http.ResponseEntity;

/**
 * 阶段门禁数据驱动判定（2026-12-18 P1）。
 *
 * <p>锁定：① 七阶段各自的准出条件从真实数据判定（资产/扫描/SBOM/报告/整改/哈希），
 * 全过才允许 COMPLETED，任一不过 409 且 failures 列出全部失败规则（可读，不只第一条）；
 * ② 门禁在顺序门禁（P0 骨架）之上叠加，二者都过才落 COMPLETED；③ 通过时门禁结论随
 * note 留痕（审计 detail 带 gate），拒绝时经 recordGateRejection 在独立调用里补记
 * note 标记与审计（主事务已回滚，不能靠同一事务）；④ 阶段 7 的哈希惰性补算走
 * {@link ArtifactHashResolver}（无解析器或补算失败 → 可读失败，不伪造哈希）；
 * ⑤ 409 响应体带 {@code gate:{passed:false, failures:[{rule,message}]}}。
 */
class ProjectStageGateTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ArtifactHashResolver hashResolver;
  private ProjectStageService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    hashResolver = mock(ArtifactHashResolver.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    service = new ProjectStageService(jdbcTemplate, tenantScope, auditService, hashResolver);
  }

  // ── 各阶段门禁判定 ───────────────────────────────────────

  @Test
  void 门禁_阶段一_无资产且无扫描时失败() {
    when(jdbcTemplate.queryForObject(contains("FROM asset"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);
    when(jdbcTemplate.queryForObject(contains("FROM scan_task"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(1, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures).hasSize(1);
    assertThat(failures.get(0).get("rule")).isEqualTo("asset_intake_no_data");
    assertThat(failures.get(0).get("message")).isEqualTo("资产接入未完成：项目下无资产/扫描记录");
  }

  @Test
  void 门禁_阶段一_有资产即过() {
    when(jdbcTemplate.queryForObject(contains("FROM asset"), eq(Integer.class), any(Object[].class)))
        .thenReturn(2);

    Map<String, Object> gate = service.evaluateCompletionGate(1, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段一_无资产但有扫描也过() {
    when(jdbcTemplate.queryForObject(contains("FROM asset"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);
    when(jdbcTemplate.queryForObject(contains("FROM scan_task"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);

    Map<String, Object> gate = service.evaluateCompletionGate(1, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段二_无已完成扫描时失败() {
    when(jdbcTemplate.queryForObject(contains("status = 'COMPLETED'"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(2, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("auto_scan_no_completed_scan");
    assertThat(failures.get(0).get("message")).isEqualTo("自动化检测未完成：尚无已完成的扫描任务");
  }

  @Test
  void 门禁_阶段二_有已完成扫描即过() {
    when(jdbcTemplate.queryForObject(contains("status = 'COMPLETED'"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);

    Map<String, Object> gate = service.evaluateCompletionGate(2, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段三_无扫描结果时失败且不强制可达性() {
    when(jdbcTemplate.queryForObject(contains("status = 'COMPLETED'"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(3, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("dep_governance_no_scan");
    assertThat(failures.get(0).get("message")).isEqualTo("依赖治理未完成：尚无扫描结果可判定");
  }

  @Test
  void 门禁_阶段三_有扫描即过_可达性发现数不影响() {
    when(jdbcTemplate.queryForObject(contains("status = 'COMPLETED'"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);

    Map<String, Object> gate = service.evaluateCompletionGate(3, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段四_无SBOM记录时失败() {
    when(jdbcTemplate.queryForObject(contains("FROM sbom_record"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(4, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("sbom_transparency_no_sbom");
    assertThat(failures.get(0).get("message")).isEqualTo("透明化未完成：尚未生成 SBOM");
  }

  @Test
  void 门禁_阶段四_有SBOM即过() {
    when(jdbcTemplate.queryForObject(contains("FROM sbom_record"), eq(Integer.class), any(Object[].class)))
        .thenReturn(2);

    Map<String, Object> gate = service.evaluateCompletionGate(4, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段五_无报告时失败() {
    when(jdbcTemplate.queryForObject(contains("FROM report"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(5, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("risk_grading_no_report");
    assertThat(failures.get(0).get("message")).isEqualTo("风险定级未完成：尚未生成风险报告");
  }

  @Test
  void 门禁_阶段五_有报告即过() {
    when(jdbcTemplate.queryForObject(contains("FROM report"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);

    Map<String, Object> gate = service.evaluateCompletionGate(5, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段六_高危未闭环且无处置计划时失败() {
    when(jdbcTemplate.queryForObject(contains("FROM remediation_plan"), eq(Integer.class), any(Object[].class)))
        .thenReturn(3);

    Map<String, Object> gate = service.evaluateCompletionGate(6, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("closed_loop_unhandled_high_risk");
    assertThat(failures.get(0).get("message")).isEqualTo("存在高危未闭环发现且无处置计划");
  }

  @Test
  void 门禁_阶段六_无未处置高危即过_整改计划可选() {
    when(jdbcTemplate.queryForObject(contains("FROM remediation_plan"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    Map<String, Object> gate = service.evaluateCompletionGate(6, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  @Test
  void 门禁_阶段七_无上传制品任务时失败() {
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    Map<String, Object> gate = service.evaluateCompletionGate(7, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("trusted_verify_no_scan");
  }

  @Test
  void 门禁_阶段七_哈希缺失且解析器缺位时失败给可读文案() {
    stubLatestArtifactTask(9L, null);

    ProjectStageService noResolverService =
        new ProjectStageService(jdbcTemplate, tenantScope, auditService, null);

    Map<String, Object> gate = noResolverService.evaluateCompletionGate(7, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("trusted_verify_no_artifact_hash");
    assertThat(failures.get(0).get("message"))
        .isEqualTo("制品哈希未留档，请重新上传制品或等待补算");
  }

  @Test
  void 门禁_阶段七_哈希缺失时惰性补算成功即过() {
    stubLatestArtifactTask(9L, null);
    when(hashResolver.ensureSha256(9L))
        .thenReturn("ab".repeat(32));

    Map<String, Object> gate = service.evaluateCompletionGate(7, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
    verify(hashResolver).ensureSha256(9L);
  }

  @Test
  void 门禁_阶段七_哈希已留档即过_不触发补算() {
    stubLatestArtifactTask(9L, "cd".repeat(32));

    Map<String, Object> gate = service.evaluateCompletionGate(7, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    verify(hashResolver, never()).ensureSha256(9L);
  }

  @Test
  void 门禁_阶段七_补算失败时按哈希缺失口径失败() {
    stubLatestArtifactTask(9L, null);
    when(hashResolver.ensureSha256(9L)).thenReturn(null);

    Map<String, Object> gate = service.evaluateCompletionGate(7, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("trusted_verify_no_artifact_hash");
    assertThat(failures.get(0).get("message"))
        .isEqualTo("制品哈希未留档，请重新上传制品或等待补算");
  }

  @Test
  void 门禁_取数炸掉时fail_closed给统一失败规则() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenThrow(new RuntimeException("db down"));

    Map<String, Object> gate = service.evaluateCompletionGate(2, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(false);
    List<Map<String, Object>> failures = failuresOf(gate);
    assertThat(failures.get(0).get("rule")).isEqualTo("gate_evaluation_failed");
  }

  // ── COMPLETED 推进门禁联动 ────────────────────────────────

  /** 推进 SQL 分派：project_stage → 阶段行；project → 租户校验（与 P0 同口径）。 */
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

  private static ProjectStageService.StageRow stageRow(int no, String key, String name, String status,
      String owner, String note, java.time.Instant startedAt, java.time.Instant completedAt) {
    return new ProjectStageService.StageRow(no, key, name, status, owner, note, startedAt, completedAt);
  }

  @Test
  void 推进_门禁未过时409且不落COMPLETED() {
    stubTransitionSql(
        stageRow(2, "auto_scan", "自动化检测", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 1);
    // 顺序门禁通过（前序 1 个已完成），但阶段 2 数据门禁失败：无已完成扫描
    when(jdbcTemplate.queryForObject(contains("FROM scan_task"), eq(Integer.class), any(Object[].class)))
        .thenReturn(0);

    assertThatThrownBy(() -> service.changeStatus(PROJECT_ID, 2,
        new ProjectStageController.StatusChangeRequest("COMPLETED", null, null)))
        .isInstanceOf(GateRejectedException.class)
        .hasMessageContaining("准出条件未通过")
        .hasMessageContaining("尚无已完成的扫描任务");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 推进_门禁通过时COMPLETED且note带门禁结论() {
    stubTransitionSql(
        stageRow(2, "auto_scan", "自动化检测", "IN_PROGRESS", null, null,
            java.time.Instant.parse("2026-12-18T00:00:00Z"), null), 1);
    when(jdbcTemplate.queryForObject(contains("FROM scan_task"), eq(Integer.class), any(Object[].class)))
        .thenReturn(1);

    service.changeStatus(PROJECT_ID, 2,
        new ProjectStageController.StatusChangeRequest("COMPLETED", "张三", "扫描完成"));

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("completed_at");
    Object note = argsCaptor.getValue()[2];
    assertThat(String.valueOf(note))
        .contains("扫描完成")
        .contains("门禁通过");
    // 审计 detail 带门禁结论
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detailCaptor = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("tester"), eq(ProjectStageService.ACTION_STAGE_STATUS_CHANGED),
        eq("project_stage"), eq(String.valueOf(PROJECT_ID)), detailCaptor.capture());
    assertThat(detailCaptor.getValue().get("gate"))
        .as("通过的门禁结论进审计 detail")
        .isEqualTo(Map.of("passed", true, "failures", List.of()));
  }

  @Test
  void 记录门禁拒绝_补写note标记与审计() {
    List<Map<String, Object>> failures = List.of(
        Map.of("rule", "sbom_transparency_no_sbom", "message", "透明化未完成：尚未生成 SBOM"));

    service.recordGateRejection(PROJECT_ID, 4, failures);

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("CONCAT(COALESCE(note");
    assertThat(String.valueOf(argsCaptor.getValue()[0]))
        .contains("门禁未过")
        .contains("透明化未完成：尚未生成 SBOM");
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detailCaptor = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("tester"),
        eq(ProjectStageService.ACTION_STAGE_GATE_REJECTED),
        eq("project_stage"), eq(String.valueOf(PROJECT_ID)), detailCaptor.capture());
    assertThat(detailCaptor.getValue().get("stageNo")).isEqualTo(4);
    assertThat(detailCaptor.getValue().get("failures")).isEqualTo(failures);
  }

  // ── 409 响应体 ───────────────────────────────────────────

  @Test
  void 门禁拒绝异常映射为409并带gate结构() {
    List<Map<String, Object>> failures = List.of(
        Map.of("rule", "auto_scan_no_completed_scan", "message", "自动化检测未完成：尚无已完成的扫描任务"),
        Map.of("rule", "trusted_verify_no_artifact_hash", "message", "制品哈希未留档，请重新上传制品或等待补算"));
    GateRejectedException ex = new GateRejectedException("阶段 2「自动化检测」准出条件未通过", failures);

    ResponseEntity<Map<String, Object>> response = new ApiExceptionHandler().gateRejected(ex);

    assertThat(response.getStatusCode().value()).isEqualTo(409);
    Map<String, Object> body = response.getBody();
    assertThat(body.get("message")).isEqualTo("阶段 2「自动化检测」准出条件未通过");
    @SuppressWarnings("unchecked")
    Map<String, Object> gate = (Map<String, Object>) body.get("gate");
    assertThat(gate.get("passed")).isEqualTo(false);
    assertThat(gate.get("failures")).isEqualTo(failures);
  }

  @Test
  void 非法阶段号不走门禁直接跳过() {
    Map<String, Object> gate = service.evaluateCompletionGate(9, PROJECT_ID);

    assertThat(gate.get("passed")).isEqualTo(true);
    assertThat(failuresOf(gate)).isEmpty();
  }

  // ── helpers ──────────────────────────────────────────────

  private void stubLatestArtifactTask(Long scanTaskId, String sha256) {
    Map<String, Object> row = new HashMap<>();
    row.put("id", scanTaskId);
    row.put("artifact_sha256", sha256);
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class))).thenReturn(row);
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> failuresOf(Map<String, Object> gate) {
    return (List<Map<String, Object>>) gate.get("failures");
  }
}
