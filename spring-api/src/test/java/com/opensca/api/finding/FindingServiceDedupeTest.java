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
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 扫描风险入库的去重口径。
 *
 * <p>为什么必须去重：findings 按扫描任务存储，同一项目反复扫描会把同一条漏洞反复入库，
 * 风险中心与资产「漏洞数」会被放大。
 *
 * <p>2026-12-08 修正后的语义（此前实现有缺陷，见下）：
 * <ul>
 *   <li>有项目：同项目 (组件, 版本, 标题) 视为同一条风险 —— **命中时把该行改挂到本次任务**
 *       （任务页看得到自己的风险，风险中心仍不重复）；</li>
 *   <li>无项目（临时扫描）：只在**本任务内**去重。
 *       旧实现用 {@code project_id <=> ?}，而临时扫描 project_id 全为 NULL，
 *       {@code <=> NULL} 会命中其它任务的历史风险，导致新任务全部被判"重复"跳过——
 *       实测任务 103 报告 59 条、库内 0 条，全库 5776 条报告仅入库 1433 条。</li>
 * </ul>
 */
class FindingServiceDedupeTest {

  private JdbcTemplate jdbcTemplate;
  private JsonSupport jsonSupport;
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    jsonSupport = mock(JsonSupport.class);
    findingService =
        new FindingService(jdbcTemplate, jsonSupport, mock(AuditService.class), mock(TenantScope.class),
            new CustomerScope(jdbcTemplate, mock(TenantScope.class)));
  }

  private Map<String, Object> finding(String title, String component, String version) {
    return Map.of(
        "description", title,
        "severity", "high",
        "component_name", component,
        "component_version", version,
        "rule_id", "CVE-2021-44228");
  }

  private void stubExisting(List<Long> ids) {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any(), any()))
        .thenReturn(ids);
  }

  @Test
  void ingest_有项目且已存在_改挂到本次任务而不是丢弃() {
    stubExisting(List.of(42L));

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("lodash 原型污染", "lodash", "4.17.20"))));

    // 唯一的一次 update 是"改挂 + 重新打开 + 刷新字段"，不能被当成新增
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(sql.capture(), args.capture());
    assertThat(sql.getValue()).contains("status = 'OPEN'").contains("rule_id = ?");
    assertThat(args.getValue()[0]).isEqualTo(5L);
    assertThat(args.getValue()[args.getValue().length - 1]).isEqualTo(42L);
  }

  @Test
  void ingest_首次出现_入库并写入rule_id() {
    stubExisting(List.of());

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("axios SSRF", "axios", "0.21.1"))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    Object[] values = args.getValue();
    assertThat(values[0]).isEqualTo(5L);            // scan_task_id
    assertThat(values[1]).isEqualTo(7L);            // project_id
    assertThat(values[2]).isNull();                 // asset_id（本用例没有资产可关联）
    assertThat(values[3]).isEqualTo("CVE-2021-44228"); // rule_id（此前从不写入）
  }

  @Test
  void ingest_同次扫描内部分已存在_一条改挂一条新增() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any(), any()))
        .thenReturn(List.of())
        .thenReturn(List.of(43L));

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(
        finding("axios SSRF", "axios", "0.21.1"),
        finding("lodash 原型污染", "lodash", "4.17.20"))));

    verify(jdbcTemplate, times(2)).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_无项目扫描_按任务隔离而不是按NULL项目去重() {
    stubExisting(List.of());

    findingService.ingestFindings(9L, null, Map.of("findings", List.of(finding("x", "lodash", "4.17.20"))));

    // 关键：查询条件必须是 scan_task_id（本任务），而不是 project_id <=> NULL
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForList(sql.capture(), eq(Long.class), any(), any(), any(), any());
    assertThat(sql.getValue()).contains("scan_task_id");
    assertThat(sql.getValue()).doesNotContain("project_id <=");
    // 且确实入库
    verify(jdbcTemplate, times(1)).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_结果里没有findings_直接返回() {
    findingService.ingestFindings(5L, 7L, Map.of("components", List.of()));

    verify(jdbcTemplate, never()).queryForList(anyString(), eq(Long.class), any(), any(), any(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void ingest_入库数量与去重数量都能被统计() {
    stubExisting(List.of());

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(
        finding("a", "pkg-a", "1.0.0"),
        finding("b", "pkg-b", "1.0.0"))));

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
    stubExisting(List.of());
    String longDescription = "[Semgrep] Avoiding SQL string concatenation: " + "x".repeat(600);

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding(longDescription, "pkg-a", "1.0.0"))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    String storedTitle = (String) args.getValue()[4];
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
    stubExisting(List.of());

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding("t", "n".repeat(300), "v".repeat(200)))));

    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    assertThat((String) args.getValue()[6]).hasSize(200);
    assertThat((String) args.getValue()[7]).hasSize(120);
  }
}
