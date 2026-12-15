package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import io.minio.GetObjectArgs;
import io.minio.GetObjectResponse;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.RemoveObjectArgs;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import okhttp3.Headers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.web.multipart.MultipartFile;

/**
 * P1-3：管理评估生命周期（提交/复核/锁定/重开）与证据上传的行为契约。
 *
 * <p>纯 JUnit 5 + Mockito + AssertJ，不启动 Spring 上下文。假库按 SQL 断言租户隔离、
 * 状态机、row_version 乐观条件、不可变守卫与审计留痕；MinIO 用 mock 隔离。
 */
class ChecklistAssessmentLifecycleTest {

  private static final long TENANT_ID = 9L;
  private static final long OTHER_TENANT_ID = 99L;
  private static final long ASSESSMENT_ID = 501L;
  private static final long PROJECT_ID = 101L;
  private static final long TEMPLATE_VERSION_ID = 5L;
  private static final long ITEM_ID = 901L;
  private static final long SCAN_TASK_ID = 77L;
  private static final long EVIDENCE_ID = 701L;
  private static final String EVIDENCE_OBJECT_KEY = "checklist-evidence/9/501/abc.pdf";

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private TenantScope tenantScope;
  private ChecklistFactAssembler factAssembler;
  private ChecklistEngineClient engineClient;
  private JsonSupport json;
  private MinioClient minioClient;
  private ChecklistAssessmentService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    tenantScope = mock(TenantScope.class);
    factAssembler = mock(ChecklistFactAssembler.class);
    engineClient = mock(ChecklistEngineClient.class);
    json = new JsonSupport(new ObjectMapper());
    minioClient = mock(MinioClient.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("alice");
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
    service = new ChecklistAssessmentService(jdbcTemplate, tenantScope, auditService,
        factAssembler, engineClient, json, minioClient, new AppProperties());
  }

  // ── 状态机：合法路径 ─────────────────────────────────────────────

  @Test
  void submit_DRAFT到SUBMITTED_写时间戳与row_version并记审计() {
    stubAssessment("DRAFT", 0, null);

    Map<String, Object> result = service.submit(ASSESSMENT_ID);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), eq("SUBMITTED"), eq(ASSESSMENT_ID),
        eq(TENANT_ID), eq("draft"), eq(0));
    assertThat(sql.getValue())
        .contains("UPDATE checklist_assessment")
        .contains("started_at = COALESCE(started_at, CURRENT_TIMESTAMP)")
        .contains("submitted_at = CURRENT_TIMESTAMP")
        .contains("row_version = row_version + 1")
        .contains("WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?");
    assertThat(result)
        .containsEntry("assessmentId", ASSESSMENT_ID)
        .containsEntry("fromStatus", "DRAFT")
        .containsEntry("status", "SUBMITTED")
        .containsEntry("rowVersion", 1);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_SUBMITTED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("fromStatus", "DRAFT")
        .containsEntry("toStatus", "SUBMITTED")
        .containsEntry("assessmentId", ASSESSMENT_ID)
        .containsEntry("rowVersion", 1);
  }

  @Test
  void review_SUBMITTED到REVIEWED_复核说明写入signer_json并保留既有签署栏() {
    stubAssessment("SUBMITTED", 1, "{\"preparedBy\":\"alice\"}");

    Map<String, Object> result = service.review(ASSESSMENT_ID, "  复核通过  ");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> signerJson = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), eq("REVIEWED"), signerJson.capture(),
        eq(ASSESSMENT_ID), eq(TENANT_ID), eq("submitted"), eq(1));
    assertThat(sql.getValue())
        .contains("reviewed_at = CURRENT_TIMESTAMP")
        .contains("signer_json = CAST(? AS JSON)")
        .contains("row_version = row_version + 1")
        .contains("WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?");

    Map<String, Object> parsed = json.readMap(signerJson.getValue());
    assertThat(parsed).containsEntry("preparedBy", "alice");
    @SuppressWarnings("unchecked")
    Map<String, Object> review = (Map<String, Object>) parsed.get("review");
    assertThat(review)
        .containsEntry("note", "复核通过")
        .containsEntry("reviewedBy", "alice")
        .containsKey("reviewedAt");
    assertThat(result).containsEntry("fromStatus", "SUBMITTED")
        .containsEntry("status", "REVIEWED").containsEntry("rowVersion", 2);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_REVIEWED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("note", "复核通过")
        .containsEntry("toStatus", "REVIEWED");
  }

  @Test
  void lock_REVIEWED到LOCKED_写locked_by当前用户并记审计() {
    stubAssessment("REVIEWED", 2, null);

    Map<String, Object> result = service.lock(ASSESSMENT_ID);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), eq("LOCKED"), eq("alice"),
        eq(ASSESSMENT_ID), eq(TENANT_ID), eq("reviewed"), eq(2));
    assertThat(sql.getValue())
        .contains("locked_at = CURRENT_TIMESTAMP")
        .contains("locked_by = ?")
        .contains("row_version = row_version + 1")
        .contains("WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?");
    assertThat(result).containsEntry("fromStatus", "REVIEWED")
        .containsEntry("status", "LOCKED").containsEntry("rowVersion", 3);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_LOCKED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue()).containsEntry("lockedBy", "alice")
        .containsEntry("toStatus", "LOCKED");
  }

  @Test
  void reopen_LOCKED回DRAFT_清空锁定与提交复核时间戳并记审计() {
    stubAssessment("LOCKED", 3, null);

    Map<String, Object> result = service.reopen(ASSESSMENT_ID, " 补充材料 ");

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(sql.capture(), eq("DRAFT"), eq(ASSESSMENT_ID),
        eq(TENANT_ID), eq("locked"), eq(3));
    assertThat(sql.getValue())
        .contains("submitted_at = NULL")
        .contains("reviewed_at = NULL")
        .contains("locked_at = NULL")
        .contains("locked_by = NULL")
        .contains("row_version = row_version + 1")
        .contains("WHERE id = ? AND tenant_id = ? AND LOWER(status) = ? AND row_version = ?");
    assertThat(result).containsEntry("fromStatus", "LOCKED")
        .containsEntry("status", "DRAFT").containsEntry("rowVersion", 4);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_REOPENED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("fromStatus", "LOCKED")
        .containsEntry("toStatus", "DRAFT")
        .containsEntry("reason", "补充材料");
  }

  @Test
  void reopen_REVIEWED回DRAFT也允许() {
    stubAssessment("REVIEWED", 2, null);

    Map<String, Object> result = service.reopen(ASSESSMENT_ID, null);

    assertThat(result).containsEntry("fromStatus", "REVIEWED")
        .containsEntry("status", "DRAFT");
    verify(jdbcTemplate).update(contains("UPDATE checklist_assessment"), eq("DRAFT"),
        eq(ASSESSMENT_ID), eq(TENANT_ID), eq("reviewed"), eq(2));
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_ASSESSMENT_REOPENED),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), any());
  }

  // ── 状态机：非法跃迁与权限/租户 ───────────────────────────────────

  @Test
  void submit_重复提交_可读409且不写库不审计() {
    stubAssessment("SUBMITTED", 1, null);

    StateConflictException ex = catchThrowableOfType(
        () -> service.submit(ASSESSMENT_ID), StateConflictException.class);

    assertThat(ex).isNotNull().hasMessageContaining("SUBMITTED")
        .hasMessageContaining("不允许").hasMessageContaining("REVIEWED");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void review_从DRAFT越级复核_可读409且不写库不审计() {
    stubAssessment("DRAFT", 0, null);

    StateConflictException ex = catchThrowableOfType(
        () -> service.review(ASSESSMENT_ID, "跳过提交"), StateConflictException.class);

    assertThat(ex).isNotNull().hasMessageContaining("DRAFT").hasMessageContaining("REVIEWED")
        .hasMessageContaining("不允许");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void lock_从SUBMITTED未复核就锁定_可读409且不写库不审计() {
    stubAssessment("SUBMITTED", 1, null);

    StateConflictException ex = catchThrowableOfType(
        () -> service.lock(ASSESSMENT_ID), StateConflictException.class);

    assertThat(ex).isNotNull().hasMessageContaining("SUBMITTED").hasMessageContaining("LOCKED");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void reopen_从DRAFT或SUBMITTED重开_可读409且不写库不审计() {
    stubAssessment("DRAFT", 0, null);
    StateConflictException draft = catchThrowableOfType(
        () -> service.reopen(ASSESSMENT_ID, null), StateConflictException.class);
    assertThat(draft).isNotNull().hasMessageContaining("DRAFT").hasMessageContaining("不允许");

    stubAssessment("SUBMITTED", 1, null);
    StateConflictException submitted = catchThrowableOfType(
        () -> service.reopen(ASSESSMENT_ID, null), StateConflictException.class);
    assertThat(submitted).isNotNull().hasMessageContaining("SUBMITTED");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 跨租户作业_提交按不存在404且不写库不审计() {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.submit(ASSESSMENT_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void 并发改判_row_version不匹配更新0行_返回可读409且不审计() {
    stubAssessment("DRAFT", 4, null);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(0);

    StateConflictException ex = catchThrowableOfType(
        () -> service.submit(ASSESSMENT_ID), StateConflictException.class);

    assertThat(ex).isNotNull().hasMessageContaining("状态已变更").hasMessageContaining("刷新");
    verifyNoInteractions(auditService);
  }

  // ── 不可变性：LOCKED / SUBMITTED 冻结写路径 ──────────────────────

  @Test
  void locked_拒绝应答批量自动回填重算报告绑扫描章节与人工事实() {
    stubAssessment("LOCKED", 4, null);

    assertAll(
        () -> assertThatThrownBy(() -> service.saveResponse(
            ASSESSMENT_ID, "1.1", "CONFORM", "说明", "alice"))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.saveResponses(ASSESSMENT_ID,
            List.of(Map.of("itemNo", "1.1", "verdict", "CONFORM"))))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.autofill(ASSESSMENT_ID))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.recomputeSummary(ASSESSMENT_ID))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.bindScan(ASSESSMENT_ID, SCAN_TASK_ID, true))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.generateReport(
            ASSESSMENT_ID, Map.of(), Map.of()))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.putReportBlocks(ASSESSMENT_ID, Map.of()))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"),
        () -> assertThatThrownBy(() -> service.putManualFacts(ASSESSMENT_ID,
            Map.of("external_registry_only", true)))
            .isInstanceOf(StateConflictException.class)
            .hasMessageContaining("LOCKED").hasMessageContaining("不可修改"));

    verifyNoInteractions(engineClient, factAssembler);
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void submitted_同样冻结写路径() {
    stubAssessment("SUBMITTED", 1, null);

    assertThatThrownBy(() -> service.saveResponse(
        ASSESSMENT_ID, "1.1", "CONFORM", null, null))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("SUBMITTED").hasMessageContaining("不可修改");
    assertThatThrownBy(() -> service.autofill(ASSESSMENT_ID))
        .isInstanceOf(StateConflictException.class).hasMessageContaining("SUBMITTED");
    assertThatThrownBy(() -> service.generateReport(ASSESSMENT_ID, Map.of(), Map.of()))
        .isInstanceOf(StateConflictException.class).hasMessageContaining("SUBMITTED");

    verifyNoInteractions(engineClient, factAssembler);
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verifyNoInteractions(auditService);
  }

  @Test
  void locked_证据上传与删除被拒绝() throws Exception {
    stubAssessment("LOCKED", 4, null);
    MultipartFile file = multipart("evidence.pdf", "application/pdf",
        "hello".getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> service.uploadEvidence(
        ASSESSMENT_ID, file, null, null, null))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("LOCKED").hasMessageContaining("不可修改");
    assertThatThrownBy(() -> service.deleteEvidence(ASSESSMENT_ID, EVIDENCE_ID))
        .isInstanceOf(StateConflictException.class)
        .hasMessageContaining("LOCKED").hasMessageContaining("不可修改");

    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verifyNoInteractions(auditService);
  }

  // ── 证据：上传 ────────────────────────────────────────────────────

  @Test
  void uploadEvidence_合法文件_计算SHA256并落库与对象存储_记审计() throws Exception {
    stubAssessment("DRAFT", 0, null);
    when(jdbcTemplate.queryForObject(
        contains("FROM checklist_item WHERE id = ? AND version_id = ?"),
        eq(Integer.class), eq(ITEM_ID), eq(TEMPLATE_VERSION_ID))).thenReturn(1);
    byte[] bytes = "hello evidence".getBytes(StandardCharsets.UTF_8);
    MultipartFile file = multipart(" 报告证据.PDF ", "application/pdf", bytes);
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    PreparedStatement ps = stubEvidenceInsert(insertSql);

    Map<String, Object> result = service.uploadEvidence(
        ASSESSMENT_ID, file, ITEM_ID, "  情况说明  ", " text ");

    String expectedChecksum = sha256Hex(bytes);
    assertThat(insertSql.getValue().replaceAll("\\s+", " "))
        .contains("INSERT INTO checklist_evidence")
        .contains("assessment_id, item_id, evidence_type, object_key, file_name, content_type,"
            + " size_bytes, checksum, note, uploaded_by");
    verify(ps).setLong(1, ASSESSMENT_ID);
    verify(ps).setLong(2, ITEM_ID);
    verify(ps).setString(3, "TEXT");
    verify(ps).setString(4, String.valueOf(result.get("objectKey")));
    verify(ps).setString(5, "报告证据.PDF");
    verify(ps).setString(6, "application/pdf");
    verify(ps).setLong(7, bytes.length);
    verify(ps).setString(8, expectedChecksum);
    verify(ps).setString(9, "情况说明");
    verify(ps).setString(10, "alice");
    verify(minioClient).putObject(any(PutObjectArgs.class));

    assertThat(result)
        .containsEntry("evidenceId", EVIDENCE_ID)
        .containsEntry("itemId", ITEM_ID)
        .containsEntry("evidenceType", "TEXT")
        .containsEntry("fileName", "报告证据.PDF")
        .containsEntry("contentType", "application/pdf")
        .containsEntry("sizeBytes", bytes.length)
        .containsEntry("checksum", expectedChecksum)
        .containsEntry("note", "情况说明")
        .containsEntry("uploadedBy", "alice");
    assertThat(String.valueOf(result.get("objectKey")))
        .startsWith("checklist-evidence/9/501/").endsWith(".pdf");

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("alice"), eq(AuditService.ACTION_CHECKLIST_EVIDENCE_ADD),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("evidenceId", EVIDENCE_ID)
        .containsEntry("checksum", expectedChecksum)
        .containsEntry("sizeBytes", bytes.length);
  }

  @Test
  void uploadEvidence_缺省证据类型为FILE且itemId与note为空() throws Exception {
    stubAssessment("DRAFT", 0, null);
    MultipartFile file = multipart("evidence.bin", null, new byte[] {1, 2, 3});
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    PreparedStatement ps = stubEvidenceInsert(insertSql);

    Map<String, Object> result = service.uploadEvidence(
        ASSESSMENT_ID, file, null, null, null);

    verify(ps).setNull(2, Types.BIGINT);
    verify(ps).setString(3, "FILE");
    verify(ps).setString(6, "application/octet-stream");
    verify(ps).setNull(9, Types.VARCHAR);
    assertThat(result).containsEntry("evidenceType", "FILE")
        .containsEntry("itemId", null).containsEntry("note", null);
  }

  @Test
  void uploadEvidence_空文件_可读400且不触碰存储与库() {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(true);

    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.uploadEvidence(ASSESSMENT_ID, file, null, null, null),
        IllegalArgumentException.class);

    assertThat(ex).isNotNull().hasMessageContaining("不能为空");
    verifyNoInteractions(jdbcTemplate, minioClient, auditService);
  }

  @Test
  void uploadEvidence_超20MB_可读400且不触碰存储与库() {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn(ChecklistAssessmentService.MAX_EVIDENCE_BYTES + 1L);

    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.uploadEvidence(ASSESSMENT_ID, file, null, null, null),
        IllegalArgumentException.class);

    assertThat(ex).isNotNull().hasMessageContaining("过大")
        .hasMessageContaining("20MB");
    verifyNoInteractions(jdbcTemplate, minioClient, auditService);
  }

  @Test
  void uploadEvidence_跨租户作业_404且不写对象() throws Exception {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());
    MultipartFile file = multipart("evidence.pdf", "application/pdf",
        "hello".getBytes(StandardCharsets.UTF_8));

    NotFoundException ex = catchThrowableOfType(
        () -> service.uploadEvidence(ASSESSMENT_ID, file, null, null, null),
        NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void uploadEvidence_itemId不属于作业模板版本_404且不写对象() throws Exception {
    stubAssessment("DRAFT", 0, null);
    when(jdbcTemplate.queryForObject(
        contains("FROM checklist_item WHERE id = ? AND version_id = ?"),
        eq(Integer.class), eq(ITEM_ID), eq(TEMPLATE_VERSION_ID))).thenReturn(0);
    MultipartFile file = multipart("evidence.pdf", "application/pdf",
        "hello".getBytes(StandardCharsets.UTF_8));

    NotFoundException ex = catchThrowableOfType(
        () -> service.uploadEvidence(ASSESSMENT_ID, file, ITEM_ID, null, null),
        NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("条款");
    verify(minioClient, never()).putObject(any(PutObjectArgs.class));
    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
  }

  // ── 证据：列表 / 下载 / 删除 ─────────────────────────────────────

  @Test
  void listEvidence_按作业与租户返回元数据() throws Exception {
    stubAssessment("DRAFT", 0, null);
    Map<String, Object> row = evidenceRow();
    when(jdbcTemplate.query(
        contains("FROM checklist_evidence WHERE assessment_id = ? ORDER BY id"),
        any(RowMapper.class), eq(ASSESSMENT_ID)))
        .thenAnswer(inv -> List.of(mapRow(inv.getArgument(1), resultSet(row))));

    List<Map<String, Object>> rows = service.listEvidence(ASSESSMENT_ID);

    assertThat(rows).hasSize(1);
    assertThat(rows.get(0))
        .containsEntry("evidenceId", EVIDENCE_ID)
        .containsEntry("assessmentId", ASSESSMENT_ID)
        .containsEntry("itemId", ITEM_ID)
        .containsEntry("evidenceType", "FILE")
        .containsEntry("objectKey", EVIDENCE_OBJECT_KEY)
        .containsEntry("fileName", "evidence.pdf")
        .containsEntry("contentType", "application/pdf")
        .containsEntry("sizeBytes", 5L)
        .containsEntry("checksum", "abc123")
        .containsEntry("note", "补充材料")
        .containsEntry("uploadedBy", "alice");
  }

  @Test
  void listEvidence_跨租户作业_404且不查证据表() {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.listEvidence(ASSESSMENT_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(jdbcTemplate, never()).query(
        contains("FROM checklist_evidence WHERE assessment_id = ? ORDER BY id"),
        any(RowMapper.class), eq(ASSESSMENT_ID));
  }

  @Test
  void openEvidence_返回原文件名与流_租户与作业均校验() throws Exception {
    stubAssessment("DRAFT", 0, null);
    stubEvidenceLookup(evidenceRow());
    byte[] bytes = "hello".getBytes(StandardCharsets.UTF_8);
    when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(
        new GetObjectResponse(new Headers.Builder().build(), "test-bucket",
            EVIDENCE_OBJECT_KEY, "", new ByteArrayInputStream(bytes)));

    ChecklistAssessmentService.EvidenceDownload download =
        service.openEvidence(ASSESSMENT_ID, EVIDENCE_ID);

    assertThat(download.fileName()).isEqualTo("evidence.pdf");
    assertThat(download.contentType()).isEqualTo("application/pdf");
    assertThat(download.sizeBytes()).isEqualTo(5L);
    assertThat(download.resource().getInputStream().readAllBytes()).isEqualTo(bytes);
    verify(minioClient).getObject(any(GetObjectArgs.class));
  }

  @Test
  void openEvidence_同租户跨作业或不存在证据_404且不读对象() throws Exception {
    stubAssessment("DRAFT", 0, null);
    when(jdbcTemplate.query(
        contains("FROM checklist_evidence WHERE id = ? AND assessment_id = ?"),
        any(RowMapper.class), eq(EVIDENCE_ID), eq(ASSESSMENT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.openEvidence(ASSESSMENT_ID, EVIDENCE_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("证据不存在");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void openEvidence_跨租户作业_404且不读对象() throws Exception {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.openEvidence(ASSESSMENT_ID, EVIDENCE_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(minioClient, never()).getObject(any(GetObjectArgs.class));
  }

  @Test
  void deleteEvidence_DRAFT删除_删库行并尽力删对象且记审计() throws Exception {
    stubAssessment("DRAFT", 0, null);
    stubEvidenceLookup(evidenceRow());

    Map<String, Object> result = service.deleteEvidence(ASSESSMENT_ID, EVIDENCE_ID);

    verify(jdbcTemplate).update(
        eq("DELETE FROM checklist_evidence WHERE id = ? AND assessment_id = ?"),
        eq(EVIDENCE_ID), eq(ASSESSMENT_ID));
    verify(minioClient).removeObject(any(RemoveObjectArgs.class));
    assertThat(result).containsEntry("evidenceId", EVIDENCE_ID)
        .containsEntry("deleted", true);
    verify(auditService).record(eq("alice"),
        eq(AuditService.ACTION_CHECKLIST_EVIDENCE_DELETE),
        eq("checklist_assessment"), eq(String.valueOf(ASSESSMENT_ID)), any());
  }

  @Test
  void deleteEvidence_跨租户作业_404且不删库与对象() throws Exception {
    when(tenantScope.requireTenantId()).thenReturn(OTHER_TENANT_ID);
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(OTHER_TENANT_ID))).thenReturn(List.of());

    NotFoundException ex = catchThrowableOfType(
        () -> service.deleteEvidence(ASSESSMENT_ID, EVIDENCE_ID), NotFoundException.class);

    assertThat(ex).isNotNull().hasMessageContaining("作业不存在");
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
    verify(minioClient, never()).removeObject(any(RemoveObjectArgs.class));
    verifyNoInteractions(auditService);
  }

  // ── 辅助 ─────────────────────────────────────────────────────────

  private void stubAssessment(String status, int rowVersion, String signerJson) {
    when(jdbcTemplate.query(contains("FROM checklist_assessment a"), any(RowMapper.class),
        eq(ASSESSMENT_ID), eq(TENANT_ID))).thenAnswer(inv -> {
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("id", ASSESSMENT_ID);
          row.put("project_id", PROJECT_ID);
          row.put("template_version_id", TEMPLATE_VERSION_ID);
          row.put("template_version_no", 1);
          row.put("name", "管理评估");
          row.put("assessor_org", "某客户");
          row.put("status", status);
          row.put("scope", "PROJECT");
          row.put("row_version", rowVersion);
          if (signerJson != null) {
            row.put("signer_json", signerJson);
          }
          return List.of(mapRow(inv.getArgument(1), resultSet(row)));
        });
  }

  private void stubEvidenceLookup(Map<String, Object> row) throws Exception {
    when(jdbcTemplate.query(
        contains("FROM checklist_evidence WHERE id = ? AND assessment_id = ?"),
        any(RowMapper.class), eq(EVIDENCE_ID), eq(ASSESSMENT_ID)))
        .thenAnswer(inv -> List.of(mapRow(inv.getArgument(1), resultSet(row))));
  }

  private Map<String, Object> evidenceRow() {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", EVIDENCE_ID);
    row.put("assessment_id", ASSESSMENT_ID);
    row.put("item_id", ITEM_ID);
    row.put("evidence_type", "FILE");
    row.put("ref_type", null);
    row.put("ref_id", null);
    row.put("object_key", EVIDENCE_OBJECT_KEY);
    row.put("file_name", "evidence.pdf");
    row.put("content_type", "application/pdf");
    row.put("size_bytes", 5L);
    row.put("checksum", "abc123");
    row.put("note", "补充材料");
    row.put("uploaded_by", "alice");
    row.put("created_at", Timestamp.valueOf("2026-12-15 10:00:00"));
    return row;
  }

  private MultipartFile multipart(String name, String contentType, byte[] content) throws Exception {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn((long) content.length);
    when(file.getBytes()).thenReturn(content);
    when(file.getOriginalFilename()).thenReturn(name);
    when(file.getContentType()).thenReturn(contentType);
    return file;
  }

  private PreparedStatement stubEvidenceInsert(ArgumentCaptor<String> sqlCaptor) throws Exception {
    Connection connection = mock(Connection.class);
    PreparedStatement ps = mock(PreparedStatement.class);
    when(connection.prepareStatement(sqlCaptor.capture(), any(String[].class))).thenReturn(ps);
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder keyHolder = invocation.getArgument(1);
          if (keyHolder instanceof GeneratedKeyHolder generated) {
            generated.getKeyList().add(Map.of("GENERATED_KEY", EVIDENCE_ID));
          }
          PreparedStatementCreator creator = invocation.getArgument(0);
          creator.createPreparedStatement(connection);
          return 1;
        });
    return ps;
  }

  private static Object mapRow(RowMapper<?> mapper, ResultSet row) {
    try {
      return mapper.mapRow(row, 0);
    } catch (SQLException ex) {
      throw new IllegalStateException(ex);
    }
  }

  /** 按列名取值的 ResultSet 替身；缺席列视为 NULL，wasNull 与 getLong/getInt 一致。 */
  private static ResultSet resultSet(Map<String, Object> values) throws SQLException {
    ResultSet rs = mock(ResultSet.class);
    boolean[] wasNull = {false};
    when(rs.getLong(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      if (value instanceof Number number) {
        wasNull[0] = false;
        return number.longValue();
      }
      wasNull[0] = true;
      return 0L;
    });
    when(rs.getInt(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      if (value instanceof Number number) {
        wasNull[0] = false;
        return number.intValue();
      }
      wasNull[0] = true;
      return 0;
    });
    when(rs.wasNull()).thenAnswer(invocation -> wasNull[0]);
    when(rs.getString(anyString()))
        .thenAnswer(invocation -> (String) values.get(invocation.<String>getArgument(0)));
    when(rs.getObject(anyString()))
        .thenAnswer(invocation -> values.get(invocation.<String>getArgument(0)));
    when(rs.getTimestamp(anyString())).thenAnswer(invocation -> {
      Object value = values.get(invocation.<String>getArgument(0));
      return value instanceof Timestamp timestamp ? timestamp : null;
    });
    return rs;
  }

  private static String sha256Hex(byte[] content) throws Exception {
    return HexFormat.of().formatHex(
        MessageDigest.getInstance("SHA-256").digest(content));
  }
}
