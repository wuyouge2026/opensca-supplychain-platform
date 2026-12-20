package com.opensca.api.customer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.checklist.ChecklistAssessmentService;
import com.opensca.api.checklist.ChecklistEngineClient;
import com.opensca.api.checklist.ChecklistFacts;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.MinioClient;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 客户整体报告编排测试：多软件发现行透传、管理评估装配接入、落库与审计。
 */
class CustomerReportServiceTest {

  private final JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
  private final TenantScope tenantScope = mock(TenantScope.class);
  private final AuditService auditService = mock(AuditService.class);
  private final CustomerService customerService = mock(CustomerService.class);
  private final ChecklistAssessmentService assessmentService = mock(ChecklistAssessmentService.class);
  private final ChecklistEngineClient engineClient = mock(ChecklistEngineClient.class);
  private final MinioClient minioClient = mock(MinioClient.class);
  private final AppProperties properties = new AppProperties();

  private final CustomerReportService service = new CustomerReportService(
      jdbcTemplate, tenantScope, auditService, customerService, assessmentService,
      engineClient, new JsonSupport(new com.fasterxml.jackson.databind.ObjectMapper()),
      minioClient, properties);

  private static final long CUSTOMER_ID = 1L;

  private void stubHappyPath() {
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(customerService.get(CUSTOMER_ID)).thenReturn(Map.of(
        "id", CUSTOMER_ID, "name", "某航空公司", "code", "CUST-1"));
    when(jdbcTemplate.query(contains("FROM project WHERE customer_id = ?"),
        any(RowMapper.class), eq(CUSTOMER_ID), eq(1L)))
        .thenReturn(List.of(Map.of("id", 61L, "name", "订座系统"),
                            Map.of("id", 62L, "name", "官网门户")));
    when(jdbcTemplate.query(contains("FROM finding"), any(RowMapper.class),
        eq(61L), isNull(), isNull(), eq(CustomerReportService.MAX_FINDING_ROWS)))
        .thenReturn(List.of(
            "{\"rule_id\":\"VULN_001\",\"rule_name\":\"已知漏洞\",\"category\":\"vulnerability\","
                + "\"severity\":\"high\",\"description\":\"CVE\",\"component_name\":\"axios@0.18.0\"}"));
    when(jdbcTemplate.query(contains("FROM finding"), any(RowMapper.class),
        eq(62L), isNull(), isNull(), eq(CustomerReportService.MAX_FINDING_ROWS)))
        .thenReturn(List.of());
    when(jdbcTemplate.query(contains("FROM checklist_assessment WHERE customer_id = ?"),
        any(RowMapper.class), eq(CUSTOMER_ID))).thenReturn(List.of(8L));
    // 2026-12-20：客户报告的评估作业归属校验（必须为本客户 CUSTOMER 级作业）
    when(jdbcTemplate.queryForObject(
            contains("FROM checklist_assessment WHERE id = ?"),
            eq(Integer.class), eq(8L), eq(1L), eq(CUSTOMER_ID)))
        .thenReturn(1);
    when(assessmentService.assembleEnginePayload(eq(8L), isNull(), any()))
        .thenReturn(new ChecklistAssessmentService.EnginePayload(
            8L, 61L, 3L, 38L, List.of(), mock(ChecklistFacts.class), Map.of()));
    when(engineClient.renderCustomer(any(), any(), any(), any(), any(), any()))
        .thenReturn("PK-CUSTOMER-DOCX".getBytes(StandardCharsets.UTF_8));
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(inv -> {
          KeyHolder kh = inv.getArgument(1);
          kh.getKeyList().add(Map.of("GENERATED_KEY", 301L));
          return 1;
        });
  }

  @Test
  void 生成_多软件透传_管理评估装配_落库审计() throws Exception {
    stubHappyPath();
    Map<String, Object> result = service.generate(CUSTOMER_ID, 8L, null);

    assertThat(result).containsEntry("reportId", 301L);
    assertThat((String) result.get("objectKey")).startsWith("customer-reports/1/1/");

    ArgumentCaptor<List<Map<String, Object>>> softwares = ArgumentCaptor.captor();
    verify(engineClient).renderCustomer(any(), softwares.capture(), any(), any(), any(), any());
    assertThat(softwares.getValue()).hasSize(2);
    assertThat(softwares.getValue().get(0)).containsEntry("name", "订座系统");
    verify(auditService).record(eq(null), eq(AuditService.ACTION_CUSTOMER_REPORT_EXPORT),
        eq("customer"), eq("1"), any());
  }

  @Test
  void 无管理评估时_items为空_引擎侧降级() throws Exception {
    stubHappyPath();
    when(jdbcTemplate.query(contains("FROM checklist_assessment WHERE customer_id = ?"),
        any(RowMapper.class), eq(CUSTOMER_ID))).thenReturn(List.of());

    service.generate(CUSTOMER_ID, null, null);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<List<Map<String, Object>>> items = ArgumentCaptor.captor();
    verify(engineClient).renderCustomer(any(), any(), items.capture(), any(), any(), any());
    assertThat(items.getValue()).isEmpty();
  }

  @Test
  void 评估作业不属于当前客户_拒绝生成() {
    stubHappyPath();
    when(jdbcTemplate.queryForObject(
            contains("FROM checklist_assessment WHERE id = ?"),
            eq(Integer.class), eq(8L), eq(1L), eq(CUSTOMER_ID)))
        .thenReturn(0);

    org.assertj.core.api.Assertions.assertThatThrownBy(
            () -> service.generate(CUSTOMER_ID, 8L, null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不属于当前客户");
    verify(assessmentService, never()).assembleEnginePayload(
        org.mockito.ArgumentMatchers.anyLong(), any(), any());
  }

  @Test
  void 缺省参数_自动生成编号与日期() throws Exception {
    stubHappyPath();
    service.generate(CUSTOMER_ID, 8L, null);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> params = ArgumentCaptor.forClass(Map.class);
    verify(engineClient).renderCustomer(any(), any(), any(), any(), any(), params.capture());
    assertThat(params.getValue().get("报告编号")).asString().startsWith("CSR-").endsWith("-1");
  }
}
