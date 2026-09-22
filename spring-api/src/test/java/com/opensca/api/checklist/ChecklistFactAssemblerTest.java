package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 事实聚合的口径与契约测试。
 *
 * <p>守三件事：
 * <ol>
 *   <li><b>口径</b>：代码类扫描的 component_name 是文件路径，不能算进"含漏洞组件数"；</li>
 *   <li><b>契约</b>：序列化后的 JSON 键必须与扫描服务侧 {@code Facts} 的字段名逐一对应
 *       （改一个名字就会让 Python 侧读不到，属于静默失效）；</li>
 *   <li><b>安全</b>：项目不属于当前租户时，越权与不存在返回同一错误。</li>
 * </ol>
 */
class ChecklistFactAssemblerTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final LicensePolicyService licensePolicyService = mock(LicensePolicyService.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final ChecklistFactAssembler assembler =
      new ChecklistFactAssembler(jdbcTemplate, licensePolicyService, tenantScope);

  /** 构造一行发现记录。 */
  private static ResultSet findingRow(String level, String component, String source, boolean hasFix)
      throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getString("level")).thenReturn(level);
    when(rs.getString("component_name")).thenReturn(component);
    when(rs.getString("source")).thenReturn(source);
    when(rs.getBoolean("has_fix")).thenReturn(hasFix);
    return rs;
  }

  // ── 口径 ──────────────────────────────────────────────────────────

  @Test
  void 代码类发现不计入含漏洞组件() throws Exception {
    ChecklistFactAssembler.FindingTally tally = new ChecklistFactAssembler.FindingTally();
    tally.add(findingRow("high", "lodash", "osv-scanner", true));
    tally.add(findingRow("critical", "axios", "trivy", false));
    tally.add(findingRow("medium", "src/app.js", "semgrep", false));
    tally.add(findingRow("high", "src/config/secret.txt", "secret-builtin", false));
    tally.add(findingRow("high", "lodash", "osv-scanner+trivy", false));

    assertThat(tally.total).isEqualTo(5);
    assertThat(tally.severity).containsEntry("high", 3).containsEntry("critical", 1)
        .containsEntry("medium", 1);
    assertThat(tally.vulnComponents).containsExactlyInAnyOrder("lodash", "axios");
    assertThat(tally.vulnComponents).as("代码类发现的文件名不是组件").doesNotContain("src/app.js");
  }

  @Test
  void 静态分析与敏感信息分开计数() throws Exception {
    ChecklistFactAssembler.FindingTally tally = new ChecklistFactAssembler.FindingTally();
    tally.add(findingRow("medium", "a.py", "semgrep", false));
    tally.add(findingRow("medium", "b.py", "semgrep", false));
    tally.add(findingRow("high", "id_rsa", "secret-builtin", false));
    tally.add(findingRow("high", "keys.env", "gitleaks", false));
    tally.add(findingRow("low", "left-pad", "", true));

    assertThat(tally.sastFindings).isEqualTo(2);
    assertThat(tally.secretFindings).isEqualTo(2);
    assertThat(tally.fixVersionAvailable).isEqualTo(1);
  }

  @Test
  void 严重级别缺失记为unknown而不是丢掉() throws Exception {
    ChecklistFactAssembler.FindingTally tally = new ChecklistFactAssembler.FindingTally();
    tally.add(findingRow(null, "x", "trivy", false));
    tally.add(findingRow("", "y", "trivy", false));

    assertThat(tally.severity).containsEntry("unknown", 2);
    assertThat(tally.total).isEqualTo(2);
  }

  @Test
  void 中危以上按critical加high加medium() {
    ChecklistFacts facts = factsWith(Map.of("critical", 1, "high", 16, "medium", 34, "low", 2));

    assertThat(facts.aboveMedium()).isEqualTo(51);
    assertThat(facts.severity("HIGH")).as("大小写不敏感").isEqualTo(16);
    assertThat(facts.severity("nonexistent")).isZero();
    assertThat(facts.scanned()).as("扫描完成过即算已扫描").isTrue();
  }

  // ── 契约（漂移守门） ───────────────────────────────────────────────

  @Test
  void 序列化字段名与扫描服务侧Facts契约一致() throws Exception {
    String json = new ObjectMapper().writeValueAsString(factsWith(Map.of("high", 3)));
    @SuppressWarnings("unchecked")
    Map<String, Object> parsed = new ObjectMapper().readValue(json, Map.class);

    // 与 opensca_scanner/core/checklist/models.py 的 Facts 字段一一对应（少一个都会静默读不到）
    Set<String> expected = Set.of(
        "findings_by_severity", "finding_total", "fix_version_available", "components_total",
        "components_with_vulns", "sbom_count", "topology_nodes", "topology_edges",
        "license_total", "license_allow", "license_review", "license_deny", "license_undeclared",
        "asset_count", "sast_findings", "secret_findings", "scans_total", "scans_completed",
        "eol_components", "scan_task_id", "external_registry_only", "has_alternative_analysis",
        "audit_report_present", "config_baseline_present", "container_runs_as_root");
    assertThat(parsed.keySet()).isEqualTo(expected);
  }

  @Test
  void 手工确认项必须序列化为null而不是false() throws Exception {
    String json = new ObjectMapper().writeValueAsString(factsWith(Map.of("high", 1)));
    @SuppressWarnings("unchecked")
    Map<String, Object> parsed = new ObjectMapper().readValue(json, Map.class);

    for (String key : List.of("external_registry_only", "has_alternative_analysis",
        "audit_report_present", "config_baseline_present", "container_runs_as_root")) {
      assertThat(parsed).as("未确认的事实不能默认成 false").containsEntry(key, null);
    }
  }

  // ── 安全 ──────────────────────────────────────────────────────────

  @Test
  void 项目不属于该租户时报不存在而不是空数据() {
    when(jdbcTemplate.queryForObject(contains("FROM project"), eq(Integer.class), any(), any()))
        .thenReturn(0);

    assertThatThrownBy(() -> assembler.assemble(7L, 50L, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("项目不存在");
  }

  /** 一份最小事实快照（只为验证 record 语义与序列化契约）。 */
  private static ChecklistFacts factsWith(Map<String, Integer> severity) {
    return new ChecklistFacts(severity, 53, 1, 13, 13, 1, 14, 3,
        13, 12, 1, 0, 1, 13, 10, 4, 2, 1,
        List.of(), 38L, null, null, null, null, null);
  }
}
