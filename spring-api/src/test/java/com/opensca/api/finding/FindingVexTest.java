package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * VEX 词表与校验的行为约束。
 *
 * <p>关键点：VEX 是"合法豁免漏洞"的通道，因此取值必须封闭、理由必须强制、
 * 权限必须收紧。这里锁定三件事：
 *
 * <ol>
 *   <li>状态/理由只接受标准词表，且词表内容不得被随手扩充；
 *   <li>{@code NOT_AFFECTED} 必须带理由，其余状态不得带理由；
 *   <li>非管理员在触达数据库之前就被拒绝（不是"查完再拒"）。
 * </ol>
 */
class FindingVexTest {

  /** VEX 用例不碰复测派发，但构造函数需要提供器（复测编排用）。 */
  @SuppressWarnings("unchecked")
  private static ObjectProvider<ScanService> mockScanServiceProvider() {
    ObjectProvider<ScanService> provider = mock(ObjectProvider.class);
    return provider;
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void parseStatus_接受标准词表且大小写不敏感() {
    assertThat(FindingVex.parseStatus("not_affected")).isEqualTo(FindingVex.Status.NOT_AFFECTED);
    assertThat(FindingVex.parseStatus(" FIXED ")).isEqualTo(FindingVex.Status.FIXED);
    assertThat(FindingVex.parseStatus("NOT_STARTED")).isEqualTo(FindingVex.Status.NOT_STARTED);
  }

  @Test
  void parseStatus_取值不在词表_给出可读错误与可选值() {
    assertThatThrownBy(() -> FindingVex.parseStatus("MAYBE_FINE"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("VEX 状态不合法")
        .hasMessageContaining("NOT_AFFECTED");
  }

  @Test
  void 状态词表_与OpenVEX标准一致_不得被随手扩充() {
    List<String> expected =
        List.of("NOT_STARTED", "NOT_AFFECTED", "AFFECTED", "FIXED", "UNDER_INVESTIGATION");
    assertThat(Arrays.stream(FindingVex.Status.values()).map(Enum::name).toList())
        .isEqualTo(expected);
  }

  @Test
  void 理由词表_与OpenVEX标准一致_不得被随手扩充() {
    List<String> expected =
        List.of(
            "COMPONENT_NOT_PRESENT",
            "VULNERABLE_CODE_NOT_PRESENT",
            "VULNERABLE_CODE_NOT_IN_EXECUTE_PATH",
            "VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY",
            "INLINE_MITIGATIONS_ALREADY_EXIST");
    assertThat(Arrays.stream(FindingVex.Justification.values()).map(Enum::name).toList())
        .isEqualTo(expected);
  }

  @Test
  void validate_NOT_AFFECTED必须带理由() {
    assertThatThrownBy(
            () -> FindingVex.validate(FindingVex.Status.NOT_AFFECTED, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("必须给出理由");
  }

  @Test
  void validate_非NOT_AFFECTED不得带理由() {
    assertThatThrownBy(
            () ->
                FindingVex.validate(
                    FindingVex.Status.FIXED, FindingVex.Justification.COMPONENT_NOT_PRESENT))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("仅 NOT_AFFECTED 可携带理由");
  }

  @Test
  void validate_合法的NOT_AFFECTED组合_通过() {
    FindingVex.validate(
        FindingVex.Status.NOT_AFFECTED,
        FindingVex.Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH);
    // 未带理由的非豁免状态同样合法
    FindingVex.validate(FindingVex.Status.UNDER_INVESTIGATION, null);
  }

  @Test
  void submitVex_非管理员_在访问数据库前被拒() {
    FindingService service =
        new FindingService(
            mock(JdbcTemplate.class),
            new JsonSupport(new ObjectMapper()),
            mock(AuditService.class),
            mock(TenantScope.class),
            mockScanServiceProvider());
    // 业务用户（非 ADMIN）：必须在 AdminGuard 这一步就被拦下
    TenantContext.set(new AuthService.SessionUser(2L, "user", "普通用户", "USER", 0L, 7L));

    assertThatThrownBy(
            () ->
                service.submitVex(
                    1L, "NOT_AFFECTED", "VULNERABLE_CODE_NOT_IN_EXECUTE_PATH"))
        .hasMessageContaining("管理员");
  }

  // ── OpenVEX 互操作的不变量 ──────────────────────────────

  @Test
  void OpenVEX状态互转_必须可逆() {
    for (FindingVex.Status status : FindingVex.Status.values()) {
      String openVex = FindingVex.toOpenVexStatus(status);
      assertThat(openVex).isEqualTo(status.name().toLowerCase(java.util.Locale.ROOT));
      assertThat(FindingVex.parseStatus(openVex)).isEqualTo(status);
    }
  }

  @Test
  void OpenVEX理由互转_必须可逆且空理由导出为空串() {
    for (FindingVex.Justification justification : FindingVex.Justification.values()) {
      assertThat(FindingVex.parseJustification(FindingVex.toOpenVexJustification(justification)))
          .isEqualTo(justification);
    }
    assertThat(FindingVex.toOpenVexJustification(null)).isEmpty();
  }

  @Test
  void 从标题抽取漏洞编号_取不到时返回空串而不编造() {
    assertThat(FindingVex.vulnerabilityIdFromTitle("CVE-2021-44228 Apache Log4j 远程代码执行"))
        .isEqualTo("CVE-2021-44228");
    assertThat(FindingVex.vulnerabilityIdFromTitle("cve-2024-1234 大小写混写"))
        .isEqualTo("CVE-2024-1234");
    assertThat(FindingVex.vulnerabilityIdFromTitle("组件使用了不推荐许可证"))
        .isEqualTo("");
    assertThat(FindingVex.vulnerabilityIdFromTitle(null)).isEqualTo("");
  }

  @Test
  void 从purl取组件名_带类型前缀与版本号都能处理() {
    assertThat(FindingVex.componentNameFromPurl("pkg:npm/lodash@4.17.21")).isEqualTo("lodash");
    assertThat(FindingVex.componentNameFromPurl("pkg:generic/openssl")).isEqualTo("openssl");
    assertThat(FindingVex.componentNameFromPurl("")).isEqualTo("");
    assertThat(FindingVex.componentNameFromPurl(null)).isEqualTo("");
  }

  @Test
  void 嵌套字段取值_返回的是值而不是Map的toString() {
    // 回归：曾把 {name=CVE-...} 这种 Map.toString() 当成漏洞编号拼进 LIKE，
    // 接口仍返回 200 但永远匹配不上（静默不生效），比报错更难查。
    Map<String, Object> statement = Map.of("vulnerability", Map.of("name", "CVE-2021-44228"));
    assertThat(VexService.nested(statement, "vulnerability", "name")).isEqualTo("CVE-2021-44228");
    assertThat(VexService.nested(statement, "vulnerability", "missing")).isNull();
    assertThat(VexService.nested(null, "vulnerability", "name")).isNull();
    assertThat(VexService.nested(Map.of("vulnerability", "not-a-map"), "vulnerability", "name"))
        .isNull();
  }

  @Test
  void 附录必须同时给出两套口径并转义不可信文本() {
    Map<String, Object> summary =
        Map.of(
            "total", 10,
            "exempted", 3,
            "effective", 7,
            "byStatus", Map.of("NOT_STARTED", 6, "NOT_AFFECTED", 3));
    Map<String, Object> row =
        Map.of(
            "id", 1L,
            "title", "CVE-2021-44228 <script>alert(1)</script>",
            "component_name", "log4j-core",
            "component_version", "2.14.1",
            "vex_status", "NOT_AFFECTED",
            "vex_justification", "VULNERABLE_CODE_NOT_IN_EXECUTE_PATH",
            "vex_source", "MANUAL",
            "vex_updated_by", "admin",
            "vex_updated_at", "2026-09-20");

    String html = VexAppendix.render(summary, List.of(row), "admin", "当前租户全部项目");

    // 决策 D-6：两套数字必须同时出现，否则附录就成了“风险已清”的证据
    assertThat(html).contains("不含豁免的有效风险 <b>7</b>");
    assertThat(html).contains("已声明不受影响（豁免） <b>3</b>");
    assertThat(html).contains("VEX 声明不等于风险已消除");
    // 逐条声明要带责任人与理由（事后能归因）
    assertThat(html).contains("admin");
    assertThat(html).contains("VULNERABLE_CODE_NOT_IN_EXECUTE_PATH");
    // 标题来自扫描结果，属不可信文本：附录是浏览器可渲染文档，必须转义
    assertThat(html).doesNotContain("<script>");
    assertThat(html).contains("&lt;script&gt;");
  }
}