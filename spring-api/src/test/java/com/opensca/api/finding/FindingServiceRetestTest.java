package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 「发起复测」必须真的能提交。
 *
 * <p>回归背景：审计明细用 {@code Map.of("scanTaskId", scanTaskId, ...)} 拼装，而
 * {@code Map.of} **拒绝 null 值**；风险详情页与复核详情页两个入口都发
 * {@code scanTaskId: null}，于是在 @Transactional 里抛 NPE，事务整体回滚、接口返回 500，
 * 用户点什么都没发生（真实栈上报错位置：{@code FindingService.submitRetest}）。
 * 这里钉住：不指定扫描任务时也必须完成落库 + 写审计，且明细如实记录 null。
 */
class FindingServiceRetestTest {

  private static final long FINDING_ID = 547L;
  private static final long TENANT_ID = 1L;

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private TenantScope tenantScope;
  private FindingService findingService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    tenantScope = mock(TenantScope.class);
    findingService = new FindingService(jdbcTemplate, mock(JsonSupport.class), auditService, tenantScope);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
  }

  private FindingDto existingFinding() {
    return new FindingDto(
        FINDING_ID, 38L, 50L, "[Semgrep] Dockerfile USER", "high", "Dockerfile", "", "OPEN",
        "NOT_STARTED", null, null, null, null,
        Map.of(), List.of(), List.of(), Instant.parse("2026-09-21T10:43:00Z"), Instant.parse("2026-09-21T10:43:00Z"));
  }

  @SuppressWarnings("unchecked")
  private void stubLoad() {
    when(jdbcTemplate.queryForObject(
        anyString(), (RowMapper<FindingDto>) any(RowMapper.class), eq(FINDING_ID), eq(TENANT_ID)))
        .thenReturn(existingFinding());
    when(jdbcTemplate.query(anyString(), (RowMapper<Object>) any(RowMapper.class), eq(FINDING_ID)))
        .thenReturn((List<Object>) (List<?>) List.of());
  }

  @Test
  void submitRetest_未指定扫描任务_仍然落库并写审计_不再抛NPE() {
    stubLoad();

    assertThatCode(() -> findingService.submitRetest(FINDING_ID, null, "手动触发复测"))
        .doesNotThrowAnyException();

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_FINDING"), eq("finding"), eq(String.valueOf(FINDING_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("comment", "手动触发复测")
        .containsEntry("scanTaskId", null);
    // 复测记录入库 + finding 进入复测中：两件事都必须发生
    verify(jdbcTemplate).update(anyString(), any(Object[].class));
  }

  @Test
  void submitRetest_指定扫描任务_照旧落库并记录任务号() {
    stubLoad();

    findingService.submitRetest(FINDING_ID, 99L, "带任务复测");

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("system"), eq("RETEST_FINDING"), eq("finding"), eq(String.valueOf(FINDING_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("scanTaskId", 99L);
  }

  @Test
  void submitRetest_备注为null_审计明细不为null且不抛异常() {
    stubLoad();

    assertThatCode(() -> findingService.submitRetest(FINDING_ID, null, null))
        .doesNotThrowAnyException();

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(any(), any(), any(), any(), detail.capture());
    assertThat(detail.getValue()).containsEntry("comment", "");
  }
}
