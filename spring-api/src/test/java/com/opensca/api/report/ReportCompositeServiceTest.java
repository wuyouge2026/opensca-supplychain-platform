package com.opensca.api.report;

import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.checklist.ChecklistEngineClient;
import com.opensca.api.checklist.ChecklistFacts;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 综合报告编排测试：租户/项目校验、引擎调用与登记、错误语义（plan.md 任务 7）。
 *
 * <p>守四件事：
 * <ol>
 *   <li>正常路径：引擎 docx → MinIO → INSERT report（business_task_id=composite:）→ 审计；</li>
 *   <li>越权：URL projectId 与作业归属不一致 → NotFoundException；</li>
 *   <li>引擎 4xx → IllegalArgumentException（不重试，与 ChecklistEngineClient 同语义）；</li>
 *   <li>技术发现行只透传（评分不在 Java 侧重算，CON-1）。</li>
 * </ol>
 */
class ReportCompositeServiceTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final ChecklistAssessmentService assessmentService = mock(ChecklistAssessmentService.class);
  private final ChecklistEngineClient engineClient = mock(ChecklistEngineClient.class);
  private final MinioClient minioClient = mock(MinioClient.class);
  private final AppProperties properties = new AppProperties();

  private final ReportCompositeService service = new ReportCompositeService(
      jdbcTemplate, tenantScope, auditService, assessmentService, engineClient,
      new JsonSupport(new com.fasterxml.jackson.databind.ObjectMapper()), minioClient, properties);

  private static final long PROJECT_ID = 50L;
  private static final long ASSESSMENT_ID = 8L;

  private void stubHappyPath() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(assessmentService.assembleEnginePayload(eq(ASSESSMENT_ID), isNull(), any()))
        .thenReturn(new ChecklistAssessmentService.EnginePayload(
            ASSESSMENT_ID, PROJECT_ID, 3L, 38L,
            List.of(Map.of("itemNo", "A1-1", "manualVerdict", "符合")),
            mock(ChecklistFacts.class),
            Map.of("standards", List.of(Map.of("no", "1", "name", "GB/T 43698—2024")))));
    when(jdbcTemplate.query(contains("FROM finding"), any(RowMapper.class), eq(PROJECT_ID),
        eq(38L), eq(38L), eq(ReportCompositeService.MAX_FINDING_ROWS)))
        .thenReturn(List.of(
            "{\"rule_id\":\"VULN_001\",\"rule_name\":\"已知漏洞\",\"category\":\"vulnerability\","
                + "\"severity\":\"high\",\"description\":\"CVE\",\"component_name\":\"axios@0.18.0\"}"));
    when(engineClient.renderComposite(any(), any(), any(), any(), any()))
        .thenReturn("PK-DOCX-BYTES".getBytes(StandardCharsets.UTF_8));
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(inv -> {
          KeyHolder kh = inv.getArgument(1);
          kh.getKeyList().add(Map.of("GENERATED_KEY", 101L));
          return 1;
        });
  }

  @Test
  void 正常路径_上传登记并审计() throws Exception {
    stubHappyPath();
    Map<String, Object> result = service.generate(PROJECT_ID, ASSESSMENT_ID, null);

    assertThat(result)
        .containsEntry("reportId", 101L)
        .containsEntry("sizeBytes", "PK-DOCX-BYTES".getBytes(StandardCharsets.UTF_8).length);
    assertThat((String) result.get("objectKey")).startsWith("composite-reports/1/8/");
    verify(minioClient).putObject(any(PutObjectArgs.class));
    verify(auditService).record(eq(null), eq(AuditService.ACTION_COMPOSITE_REPORT_EXPORT),
        eq("checklist_assessment"), eq("8"), any());

    ArgumentCaptor<List<Map<String, Object>>> findings = ArgumentCaptor.captor();
    verify(engineClient).renderComposite(findings.capture(), any(), any(), any(), any());
    assertThat(findings.getValue()).hasSize(1);
    assertThat(findings.getValue().get(0)).containsEntry("category", "vulnerability");
  }

  @Test
  void 作业不属于URL项目_拒绝() throws Exception {
    stubHappyPath();
    assertThatThrownBy(() -> service.generate(999L, ASSESSMENT_ID, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("999");
    verify(engineClient, never()).renderComposite(any(), any(), any(), any(), any());
  }

  @Test
  void 引擎4xx_转IllegalArgument不重试() throws Exception {
    stubHappyPath();
    when(engineClient.renderComposite(any(), any(), any(), any(), any()))
        .thenThrow(new IllegalArgumentException("综合报告渲染被拒绝（400）：缺少根键: standards"));

    assertThatThrownBy(() -> service.generate(PROJECT_ID, ASSESSMENT_ID, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("standards");
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
  }

  @Test
  void 缺省参数_自动生成编号与日期() throws Exception {
    stubHappyPath();
    service.generate(PROJECT_ID, ASSESSMENT_ID, null);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> params = ArgumentCaptor.forClass(Map.class);
    verify(engineClient).renderComposite(any(), any(), any(), any(), params.capture());
    assertThat(params.getValue().get("报告编号")).asString().startsWith("SSR-").endsWith("-8");
    assertThat(params.getValue().get("评估日期")).asString().matches("\\d{4}-\\d{2}-\\d{2}");
  }
}

