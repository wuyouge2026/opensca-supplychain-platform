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

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantScope;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
        jdbcTemplate, mock(JsonSupport.class), auditService, mock(TenantScope.class),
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
        contains("WHERE id = ?"),
        (RowMapper<Object>) any(RowMapper.class),
        eq(FINDING_ID)))
        .thenReturn((List<Object>) (List<?>) (row == null ? List.of() : List.of(row)));
  }

  @Test
  void 未再检出_标记已修复() {
    stubPending("CONFIRMED");
    // 复测这一轮完全未再检出该问题
    stubCurrentFindings();
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));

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
  void 换了组件_不算同一条问题() {
    stubPending("CONFIRMED");
    stubCurrentFindings(new FindingService.FindingRow("lodash", "CVE-2025-1111", "axios SSRF"));
    stubBaseline(new FindingService.FindingRow("axios", "CVE-2025-1111", "axios SSRF"));

    findingService.resolveRetestsForScan(SCAN_TASK_ID);

    verify(jdbcTemplate).update("UPDATE finding SET status = ? WHERE id = ?", "FIXED", FINDING_ID);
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
