package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 复测结论的自动收口：复测扫描跑完后，「这条问题还在不在」必须有一个可解释、可复现的判定，
 * 并据此更新状态——不再让人工去翻两次扫描结果。
 *
 * <p>判定身份 = 同组件名（忽略大小写）+ 同 rule_id；两边都没有 rule_id 时才退回标题相等。
 * **rule_id 优先是现场实测逼出来的**：Semgrep 的标题尾部带容器内临时路径
 * （{@code /tmp/opensca-scan-XXXX/.../Dockerfile:19}），随机段每轮都不同——只比标题会把
 * 「同一个问题仍然存在」判成「已修复」（真实案例：finding 547 与复测任务的 finding 891）。
 *
 * <p>**刻意不比版本**：升级后版本变了但同一漏洞仍可能命中（3.3.12 → 4.0.0 仍在受影响区间），
 * 把版本算进身份会把「仍存在」误判成「已修复」。
 *
 * <p>另一条硬约束来自现场事故：收口动作必须跑在扫描结果入库的事务**提交之后**——就地调用时，
 * 这里任何一条 SQL 出错都会把事务标成 rollback-only，把整批发现一起回滚。
 */
class FindingRetestResolutionTest {

  private static final long SCAN_TASK_ID = 99L;
  private static final long FINDING_ID = 547L;
  private static final long RETEST_ROW_ID = 7L;
  private static final String DOCKERFILE_RULE =
      "dockerfile.security.missing-user-entrypoint.missing-user-entrypoint";

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private FindingService findingService;

  @SuppressWarnings("unchecked")
  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    ObjectProvider<ScanService> provider = mock(ObjectProvider.class);
    when(provider.getObject()).thenReturn(mock(ScanService.class));
    findingService = new FindingService(
        jdbcTemplate, new JsonSupport(new ObjectMapper()), auditService, mock(TenantScope.class),
        mock(CustomerScope.class), provider);
  }

  @SuppressWarnings("unchecked")
  private void stubPending(String previousStatus) {
    when(jdbcTemplate.query(
        contains("FROM finding_retest"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(SCAN_TASK_ID)))
        .thenReturn((List<Object>) (List<?>) List.of(
            new FindingService.PendingRetest(RETEST_ROW_ID, FINDING_ID, previousStatus)));
  }

  @SuppressWarnings("unchecked")
  private void stubCurrentFindings(FindingService.FindingRow... rows) {
    when(jdbcTemplate.query(
        contains("AS rule_id"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(SCAN_TASK_ID)))
        .thenReturn((List<Object>) (List<?>) List.of(rows));
  }

  @SuppressWarnings("unchecked")
  private void stubBaseline(FindingService.FindingRow row) {
    when(jdbcTemplate.query(
        contains("FROM finding WHERE id = ?"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(FINDING_ID)))
        .thenReturn((List<Object>) (List<?>) (row == null ? List.of() : List.of(row)));
  }

  /** 复测任务 summary_json 的引擎覆盖（P0-3）：stage/ran/findings/error。 */
  @SuppressWarnings("unchecked")
  private void stubCoverage(String summaryJson) {
    when(jdbcTemplate.query(
        contains("summary_json"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(SCAN_TASK_ID)))
        .thenReturn((List<Object>) (List<?>) List.of(summaryJson));
  }

  private void stubStageRan(String stage) {
    stubCoverage("{\"engine_coverage\":[{\"stage\":\"" + stage
        + "\",\"ran\":true,\"findings\":0,\"error\":\"\"}]}");
  }

  @Test
  void 未再检出_引擎已运行_标记已修复() {
    stubPending("CONFIRMED");
    // 复测这一轮完全未再检出该问题
    stubCurrentFindings();
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF", "osv-scanner"));
    stubStageRan("osvscanner");

    int resolved = findingService.resolveRetestsForScan(SCAN_TASK_ID);

    assertThat(resolved).isEqualTo(1);
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);
    verify(jdbcTemplate).update(anyString(), eq("FIXED"), anyString(), eq(RETEST_ROW_ID));
  }

  @Test
  void 仍然检出_还原人工判定而不是置成已修复() {
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
    verify(jdbcTemplate).update(anyString(), eq("STILL_PRESENT"), anyString(), eq(RETEST_ROW_ID));
  }

  /** 现场假结论的护栏：标题尾部的容器临时路径每轮都变，靠 rule_id 才认得出是同一条问题。 */
  @Test
  void 同组件同ruleId但标题临时路径不同_必须判为仍然存在() {
    stubPending("OPEN");
    stubCurrentFindings(new FindingService.FindingRow(
        "Dockerfile", DOCKERFILE_RULE,
        "[Semgrep] By not specifying a USER ... - /tmp/opensca-scan-b9f1c2/project/spring-api/Dockerfile:19"));
    stubBaseline(new FindingService.FindingRow(
        "Dockerfile", DOCKERFILE_RULE,
        "[Semgrep] By not specifying a USER ... - /tmp/opensca-scan-_u_ye4m3/project/spring-api/Dockerfile:19"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "OPEN", FINDING_ID);
    verify(jdbcTemplate).update(anyString(), eq("STILL_PRESENT"), anyString(), eq(RETEST_ROW_ID));
  }

  @Test
  void 组件名大小写不同_仍视为同一条问题() {
    stubPending("OPEN");
    stubCurrentFindings(new FindingService.FindingRow("AXIOS", "CVE-2025-1111", "其它标题"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update(anyString(), eq("STILL_PRESENT"), anyString(), eq(RETEST_ROW_ID));
  }

  @Test
  void 升级后版本变了但同一漏洞仍命中_不得误判为已修复() {
    // 基线是 3.3.12，复测里组件升到 4.0.0，rule_id 不变
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("nanoid", "CVE-2026-1", "nanoid before 5.1.6 无限循环"));
    stubBaseline(new FindingService.FindingRow("nanoid", "CVE-2026-1", "nanoid before 5.1.6 无限循环"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
  }

  @Test
  void 两边都没有ruleId_退回标题相等() {
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("Dockerfile", "", "Dockerfile 末行是 root"));
    stubBaseline(new FindingService.FindingRow("Dockerfile", "", "Dockerfile 末行是 root"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update(anyString(), eq("STILL_PRESENT"), anyString(), eq(RETEST_ROW_ID));
  }

  @Test
  void 换了组件_不算同一条问题_引擎已运行时判已修复() {
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("lodash", "CVE-2025-1111", "axios SSRF"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF", "osv-scanner"));
    stubStageRan("osvscanner");

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);
  }

  @Test
  void 引擎未运行_未再检出_判为INCONCLUSIVE并还原状态与写审计() {
    stubPending("CONFIRMED");
    stubCurrentFindings();
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF", "trivy"));
    stubCoverage("{\"engine_coverage\":[{\"stage\":\"trivy\",\"ran\":false,"
        + "\"findings\":0,\"error\":\"Trivy CLI 不可用: /usr/bin/trivy\"}]}");

    int resolved = findingService.resolveRetestsForScan(SCAN_TASK_ID);

    assertThat(resolved).isEqualTo(1);
    // 不置 FIXED：还原 previous_status，且不留 RETESTING
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
    verify(jdbcTemplate).update(
        contains("SET status = 'DONE'"), eq("INCONCLUSIVE"),
        contains("复测未覆盖"), eq(RETEST_ROW_ID));
    verify(jdbcTemplate, never()).update(
        "UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_INCONCLUSIVE"), eq("finding"),
        eq(String.valueOf(FINDING_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("scanTaskId", SCAN_TASK_ID)
        .containsEntry("result", "INCONCLUSIVE")
        .containsEntry("engine", "trivy");
    assertThat(String.valueOf(detail.getValue().get("reason"))).contains("Trivy CLI 不可用");
  }

  @Test
  void 未上报engine_coverage_未再检出_必须fail_closed判为INCONCLUSIVE() {
    stubPending("OPEN");
    stubCurrentFindings();
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF", "osv-scanner"));
    // 不 stub coverage：模拟老扫描器/未上报 summary_json.engine_coverage

    int resolved = findingService.resolveRetestsForScan(SCAN_TASK_ID);

    assertThat(resolved).isEqualTo(1);
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "OPEN", FINDING_ID);
    verify(jdbcTemplate).update(
        contains("SET status = 'DONE'"), eq("INCONCLUSIVE"),
        contains("engine_coverage"), eq(RETEST_ROW_ID));
    verify(jdbcTemplate, never()).update(
        "UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_INCONCLUSIVE"), eq("finding"),
        eq(String.valueOf(FINDING_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("engine", "osvscanner");
    assertThat(String.valueOf(detail.getValue().get("reason"))).contains("未上报");
  }

  @Test
  void 仍然检出_无论覆盖如何都判为STILL_PRESENT() {
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF", "trivy"));
    // 引擎这次没跑也不影响“仍检出”的确定结论
    stubCoverage("{\"engine_coverage\":[{\"stage\":\"trivy\",\"ran\":false,"
        + "\"findings\":0,\"error\":\"Trivy CLI 不可用\"}]}");

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
    verify(jdbcTemplate).update(anyString(), eq("STILL_PRESENT"), anyString(), eq(RETEST_ROW_ID));
  }

  @Test
  void 来源为空且ruleId无法映射_未再检出_判为INCONCLUSIVE() {
    stubPending("CONFIRMED");
    stubCurrentFindings();
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));
    stubStageRan("trivy");

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
    verify(jdbcTemplate).update(
        contains("SET status = 'DONE'"), eq("INCONCLUSIVE"),
        contains("复测未覆盖"), eq(RETEST_ROW_ID));
    verify(jdbcTemplate, never()).update(
        "UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_INCONCLUSIVE"), eq("finding"),
        eq(String.valueOf(FINDING_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("engine", "unattributed");
    assertThat(String.valueOf(detail.getValue().get("reason"))).contains("无法");
  }

  @Test
  void 已知source值映射到对应引擎阶段() {
    assertThat(FindingService.stagesForSource("trivy")).containsExactly("trivy");
    assertThat(FindingService.stagesForSource("trivy-config")).containsExactly("misconfig");
    assertThat(FindingService.stagesForSource("semgrep")).containsExactly("semgrep");
    assertThat(FindingService.stagesForSource("depreach")).containsExactly("depreach");
    assertThat(FindingService.stagesForSource("osv-scanner")).containsExactly("osvscanner");
    assertThat(FindingService.stagesForSource("jelly")).containsExactly("jelly");
    assertThat(FindingService.stagesForSource("zizmor")).containsExactly("zizmor");
    assertThat(FindingService.stagesForSource("code-clone")).containsExactly("code_clone");
    assertThat(FindingService.stagesForSource("secret-builtin")).containsExactly("secret");
    assertThat(FindingService.stagesForSource("provenance")).containsExactly("provenance");
    assertThat(FindingService.stagesForSource("nuclei")).containsExactly("dast");
    assertThat(FindingService.stagesForSource("zap")).containsExactly("dast");
    assertThat(FindingService.stagesForSource("iast-heuristic")).containsExactly("iast");
    assertThat(FindingService.stagesForSource("fuzzing-heuristic")).containsExactly("fuzzing");
    // 去重合并出的组合来源：任一来源引擎都要覆盖（拆分映射）
    assertThat(FindingService.stagesForSource("osv-scanner+trivy"))
        .containsExactlyInAnyOrder("osvscanner", "trivy");
    // 规则引擎/黑名单来源不是 stage，必须保持不可归属（不得误归属到 osvscanner 等）
    assertThat(FindingService.stagesForSource("ai_malicious")).isEmpty();
    assertThat(FindingService.stagesForSource("OSV-MALICIOUS")).isEmpty();
    assertThat(FindingService.stagesForSource(null)).isEmpty();
    assertThat(FindingService.stagesForSource("")).isEmpty();
    // 组合来源里混入未知引擎 → 整体不可归属（fail-closed）
    assertThat(FindingService.stagesForSource("trivy+unknown-engine")).isEmpty();
    // source 缺失时的 rule_id 前缀回退规则
    assertThat(FindingService.stageForRuleId("CODE_CLONE_LODASH")).isEqualTo("code_clone");
    assertThat(FindingService.stageForRuleId("SECRET_UNKNOWN")).isEqualTo("secret");
    assertThat(FindingService.stageForRuleId("CVE-2025-1111")).isNull();
  }

  @Test
  void 没有待处理复测_不写任何状态() {
    when(jdbcTemplate.query(
        contains("FROM finding_retest"),
        any(RowMapper.class),
        eq(SCAN_TASK_ID)))
        .thenReturn(List.of());

    assertThat(findingService.resolveRetestsForScan(SCAN_TASK_ID)).isZero();

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 复测扫描失败_标记失败并还原状态_不留在复测中() {
    stubPending("CONFIRMED");

    int failed = findingService.failRetestsForScan(SCAN_TASK_ID, "容器 OOM");

    assertThat(failed).isEqualTo(1);
    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "CONFIRMED", FINDING_ID);
    verify(jdbcTemplate).update(
        contains("SET status = 'FAILED'"), eq("复测任务 #99 未完成：容器 OOM"), eq(RETEST_ROW_ID));
  }

  @Test
  void 历史行没有previous_status_还原为待处理() {
    stubPending(null);
    stubCurrentFindings(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "OPEN", FINDING_ID);
  }

  @Test
  void 基线finding已被删除_保留记录等人工_不写成已修复() {
    stubPending("CONFIRMED");
    stubCurrentFindings();
    stubBaseline(null);

    assertThat(findingService.resolveRetestsForScan(SCAN_TASK_ID)).isZero();

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void sameIssue_同组件同ruleId为真_不同ruleId为假() {
    FindingService.FindingRow baseline = new FindingService.FindingRow("axios", "CVE-1", "标题 A");
    assertThat(FindingService.sameIssue(new FindingService.FindingRow("AXIOS", "CVE-1", "标题 B"), baseline))
        .isTrue();
    assertThat(FindingService.sameIssue(new FindingService.FindingRow("axios", "CVE-2", "标题 A"), baseline))
        .isFalse();
    assertThat(FindingService.restoredStatus(null)).isEqualTo("OPEN");
    assertThat(FindingService.restoredStatus("FALSE_POSITIVE")).isEqualTo("FALSE_POSITIVE");
  }
}
