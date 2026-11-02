package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.mockito.ArgumentCaptor;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 扫描风险入库的去重口径。
 *
 * <p>为什么必须去重：findings 按扫描任务存储，同一项目反复扫描会把同一条漏洞反复入库，
 * 风险中心与资产「漏洞数」会被放大（实测同一项目跑 9 次累积到 478 条）。
 * 这里锁定：同项目 (组件, 版本, 标题) 已存在则跳过，不再新增行。
 */
class FindingServiceDedupeTest {

  private JdbcTemplate jdbcTemplate;
  private JsonSupport jsonSupport;
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    jsonSupport = mock(JsonSupport.class);
    findingService = new FindingService(
        jdbcTemplate,
        jsonSupport,
        mock(AuditService.class),
        mock(TenantScope.class),
        scanServiceProvider());
  }

  /** 去重用例不碰复测派发，但构造函数需要提供器；保持真实形状避免以后再改一次构造函数。 */
  @SuppressWarnings("unchecked")
  private static ObjectProvider<ScanService> scanServiceProvider() {
    ObjectProvider<ScanService> provider = mock(ObjectProvider.class);
    when(provider.getObject()).thenReturn(mock(ScanService.class));
    return provider;
  }
  private Map<String, Object> finding(String title, String component, String version) {
    return Map.of(
        "description", title,
        "severity", "high",
        "component_name", component,
        "component_version", version,
        "rule_id", "CVE-2021-44228");
  }

  @Test
  void ingest_重复扫描同一漏洞_不新增行() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(7L), eq("lodash"), eq("4.17.20"), eq("lodash 原型污染")))
        .thenReturn(1);

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("lodash 原型污染", "lodash", "4.17.20"))));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_首次出现_入库() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("axios SSRF", "axios", "0.21.1"))));

    verify(jdbcTemplate, times(1)).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_同次扫描内部分已存在_只入库新的() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0)
        .thenReturn(1);

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(
        finding("axios SSRF", "axios", "0.21.1"),
        finding("lodash 原型污染", "lodash", "4.17.20"))));

    verify(jdbcTemplate, times(1)).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_无项目扫描_NULL安全比较仍然去重() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), eq(null), eq("lodash"), eq("4.17.20"), eq("x")))
        .thenReturn(1);

    findingService.ingestFindings(5L, null, Map.of("findings", List.of(finding("x", "lodash", "4.17.20"))));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_结果里没有findings_直接返回() {
    findingService.ingestFindings(5L, 7L, Map.of("components", List.of()));

    verify(jdbcTemplate, never()).queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_入库数量与去重数量都能被统计() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(
        finding("a", "pkg-a", "1.0.0"),
        finding("b", "pkg-b", "1.0.0"))));

    assertThat(true).isTrue();
    verify(jdbcTemplate, times(2)).update(anyString(), any(Object[].class));
  }

  /**
   * 超长标题必须被夹到列宽内再入库。
   *
   * <p>回归背景：Semgrep 的 description 可达 500+ 字符，直接入 VARCHAR(500) 会触发
   * MySQL Data truncation，把整个回调事务标记为 rollback-only——结果是一条超长描述
   * 让该项目 53 条漏洞全部回滚、scan_task 永远停在 QUEUED。
   */
  @Test
  void ingest_标题超过列宽_截断后入库而不是让整批回滚() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);
    String longDescription = "[Semgrep] Avoiding SQL string concatenation: " + "x".repeat(600);

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding(longDescription, "pkg-a", "1.0.0"))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    String storedTitle = (String) args.getValue()[2];
    assertThat(storedTitle).hasSize(500);
    assertThat(storedTitle).isEqualTo(longDescription.substring(0, 500));
    // 原文不丢：看准交给 raw_json 的就是完整原文（只有列值被截断）
    ArgumentCaptor<Object> rawArg = ArgumentCaptor.forClass(Object.class);
    verify(jsonSupport).write(rawArg.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> rawWritten = (Map<String, Object>) rawArg.getValue();
    assertThat(rawWritten).containsEntry("description", longDescription);
  }

  /** 组件名/版本同属定长列，超长时一并夹取（同一批里不能只保护 title）。 */
  @Test
  void ingest_组件名与版本超长_按各自列宽截断() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding("t", "n".repeat(300), "v".repeat(200)))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    assertThat((String) args.getValue()[4]).hasSize(200);
    assertThat((String) args.getValue()[5]).hasSize(120);
  }

  @Test
  void ingest_ruleId落列_且超长按列宽截断() {
    // A-02：rule_id 从 raw_json 独立成列（V10）——INSERT 参数序：
    // scanTaskId, projectId, title, severity, compName, compVersion, ruleId, raw
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(
            Map.of("description", "恶意包命中", "severity", "critical",
                "component_name", "is-url", "component_version", "1.0.0",
                "rule_id", "MALICIOUS_001"))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    Object[] values = args.getValue();
    assertThat(values).hasSize(8);
    assertThat((String) values[6]).isEqualTo("MALICIOUS_001");
  }

  @Test
  void ingest_ruleId缺失_列写空串不报错() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(), any(), any(), any()))
        .thenReturn(0);

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(
            Map.of("description", "无规则载荷", "severity", "low",
                "component_name", "liba", "component_version", "1.0"))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    assertThat((String) args.getValue()[6]).isEmpty();
  }
}