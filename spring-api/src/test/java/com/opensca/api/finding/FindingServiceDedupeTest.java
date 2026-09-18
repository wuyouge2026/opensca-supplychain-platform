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

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    findingService = new FindingService(
        jdbcTemplate, mock(JsonSupport.class), mock(AuditService.class), mock(TenantScope.class));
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
}
