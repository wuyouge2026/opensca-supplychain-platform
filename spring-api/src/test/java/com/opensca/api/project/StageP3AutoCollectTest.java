package com.opensca.api.project;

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
import com.opensca.api.config.AppProperties;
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

/**
 * P3 自动采证扩其余阶段（2026-12-19）：
 * <pre>
 * 阶段 3 dep_governance    → finding_review  → finding_review/{id}
 * 阶段 4 sbom_transparency → sbom_file       → 最近 sbom_record.object_key
 * 阶段 5 risk_grading      → report          → 最近 report.object_key（缺省 report/{id}）
 * 阶段 6 closed_loop       → retest_record   → finding_retest/{id}
 * 阶段 7 trusted_verify    → artifact_hash   → sha256:{artifact_sha256}
 * </pre>
 * 全部幂等（先查后插）、best-effort（异常吞掉）、带 tenant_id、created_by=system。
 */
class StageP3AutoCollectTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectStageEvidenceService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    service = ProjectStageEvidenceService.createForTest(
        jdbcTemplate, tenantScope, auditService, mock(io.minio.MinioClient.class),
        new AppProperties());
  }

  private void stubNotRegisteredYet() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of());
  }

  @SuppressWarnings("unchecked")
  private ArgumentCaptor<Object[]> captureInsert(int expectedStageNo) {
    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());
    assertThat(sqlCaptor.getValue()).contains("INSERT INTO project_stage_evidence");
    assertThat(argsCaptor.getValue()[0]).isEqualTo(TENANT_ID);
    assertThat(argsCaptor.getValue()[1]).isEqualTo(PROJECT_ID);
    assertThat(argsCaptor.getValue()[2]).isEqualTo(expectedStageNo);
    assertThat(argsCaptor.getValue()[5]).isNull();
    assertThat(argsCaptor.getValue()[7]).isEqualTo("system");
    return argsCaptor;
  }

  @Test
  void 阶段3_finding_review_最近一条复核记录() {
    stubNotRegisteredYet();
    when(jdbcTemplate.queryForMap(contains("FROM finding_review"), any(Object[].class)))
        .thenReturn(Map.of("id", 11L));

    service.collectAutoEvidence(PROJECT_ID, 3);

    Object[] args = captureInsert(3).getValue();
    assertThat(args[3]).isEqualTo("finding_review");
    assertThat(args[4]).isEqualTo("finding_review/11");
    assertThat(args[6]).isEqualTo("自动采集：最近一条发现复核记录");
    verify(auditService).record(eq("system"),
        eq(ProjectStageEvidenceService.ACTION_STAGE_EVIDENCE_ADDED),
        eq("project_stage_evidence"), anyString(), any());
  }

  @Test
  void 阶段4_sbom_file_最近sbom_record的object_key() {
    stubNotRegisteredYet();
    when(jdbcTemplate.queryForMap(contains("FROM sbom_record"), any(Object[].class)))
        .thenReturn(Map.of("id", 5L, "object_key", "sbom/1/42/sbom.json"));

    service.collectAutoEvidence(PROJECT_ID, 4);

    Object[] args = captureInsert(4).getValue();
    assertThat(args[3]).isEqualTo("sbom_file");
    assertThat(args[4]).isEqualTo("sbom/1/42/sbom.json");
    assertThat(args[6]).isEqualTo("自动采集：最近一次 SBOM 文件对象");
  }

  @Test
  void 阶段5_report_优先object_key() {
    stubNotRegisteredYet();
    when(jdbcTemplate.queryForMap(contains("FROM report"), any(Object[].class)))
        .thenReturn(Map.of("id", 7L, "object_key", "reports/1/42/r.html"));

    service.collectAutoEvidence(PROJECT_ID, 5);

    Object[] args = captureInsert(5).getValue();
    assertThat(args[3]).isEqualTo("report");
    assertThat(args[4]).isEqualTo("reports/1/42/r.html");
    assertThat(args[6]).isEqualTo("自动采集：最近一份风险报告");
  }

  @Test
  void 阶段5_report_无object_key时回落report_id() {
    stubNotRegisteredYet();
    Map<String, Object> row = new HashMap<>();
    row.put("id", 7L);
    row.put("object_key", null);
    when(jdbcTemplate.queryForMap(contains("FROM report"), any(Object[].class)))
        .thenReturn(row);

    service.collectAutoEvidence(PROJECT_ID, 5);

    Object[] args = captureInsert(5).getValue();
    assertThat(args[4]).isEqualTo("report/7");
  }

  @Test
  void 阶段6_retest_record_最近finding_retest记录标识() {
    stubNotRegisteredYet();
    when(jdbcTemplate.queryForMap(contains("FROM finding_retest"), any(Object[].class)))
        .thenReturn(Map.of("id", 13L));

    service.collectAutoEvidence(PROJECT_ID, 6);

    Object[] args = captureInsert(6).getValue();
    assertThat(args[3]).isEqualTo("retest_record");
    assertThat(args[4]).isEqualTo("finding_retest/13");
    assertThat(args[6]).isEqualTo("自动采集：最近一条复测记录");
  }

  @Test
  void 阶段7_artifact_hash_最近上传制品哈希() {
    stubNotRegisteredYet();
    String hash = "ab".repeat(32);
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(Map.of("id", 9L, "artifact_sha256", hash));

    service.collectAutoEvidence(PROJECT_ID, 7);

    Object[] args = captureInsert(7).getValue();
    assertThat(args[3]).isEqualTo("artifact_hash");
    assertThat(args[4]).isEqualTo("sha256:" + hash);
    assertThat(args[6]).isEqualTo("自动采集：最近上传制品的 SHA-256");
  }

  @Test
  void 阶段7_哈希缺失_静默跳过() {
    stubNotRegisteredYet();
    Map<String, Object> row = new HashMap<>();
    row.put("id", 9L);
    row.put("artifact_sha256", null);
    when(jdbcTemplate.queryForMap(contains("FROM scan_task"), any(Object[].class)))
        .thenReturn(row);

    service.collectAutoEvidence(PROJECT_ID, 7);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 阶段三到七_无数据时静默跳过() {
    stubNotRegisteredYet();
    when(jdbcTemplate.queryForMap(anyString(), any(Object[].class)))
        .thenThrow(new EmptyResultDataAccessException(1));

    for (int stage = 3; stage <= 7; stage++) {
      service.collectAutoEvidence(PROJECT_ID, stage);
    }

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 阶段五_已登记则幂等跳过() {
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenReturn(List.of(7L));
    when(jdbcTemplate.queryForMap(contains("FROM report"), any(Object[].class)))
        .thenReturn(Map.of("id", 7L, "object_key", "reports/1/42/r.html"));

    service.collectAutoEvidence(PROJECT_ID, 5);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 阶段三_取数异常吞掉不阻断() {
    when(jdbcTemplate.queryForMap(contains("FROM finding_review"), any(Object[].class)))
        .thenThrow(new RuntimeException("db glitch"));
    when(jdbcTemplate.queryForList(contains("FROM project_stage_evidence"), eq(Long.class),
        any(), any(), any())).thenThrow(new RuntimeException("db glitch"));

    org.junit.jupiter.api.Assertions.assertDoesNotThrow(
        () -> service.collectAutoEvidence(PROJECT_ID, 3));
  }
}
