package com.opensca.api.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.security.TenantScope;
import java.sql.Timestamp;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 七阶段实例化（2026-12-18 P0 编排骨架）。
 *
 * <p>不依赖 Spring 上下文：JdbcTemplate/TenantScope/AuditService 均 Mockito mock。
 * 锁四件事：① 建项目实例化 7 行、stage 1 自动开始（一条参数化批量 INSERT）；
 * ② ensureStages 幂等（已有行不重插、不写审计）；③ ProjectService.create 钩子在插入
 * 项目后确实被调用（存量项目没有路径能拿到阶段行）；④ 实例化失败不阻断建项目
 * （编排层是增强，不是建项目的准入条件）。
 */
class ProjectStageInstantiationTest {

  private static final long TENANT_ID = 1L;
  private static final long PROJECT_ID = 42L;

  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private ProjectStageService stageService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    when(tenantScope.currentUsername()).thenReturn("tester");
    stageService = new ProjectStageService(jdbcTemplate, tenantScope, auditService);
  }

  private void stubStageCount(int count) {
    when(jdbcTemplate.queryForObject(anyString(), eq(Integer.class), any(Object[].class)))
        .thenReturn(count);
  }

  /** createProject 的两处 KeyHolder 写入统一回填 id（workspace 或 project，测试不区分）。 */
  private void stubKeyHolderInserts() {
    when(jdbcTemplate.update(any(org.springframework.jdbc.core.PreparedStatementCreator.class),
        any(org.springframework.jdbc.support.KeyHolder.class))).thenAnswer(inv -> {
          org.springframework.jdbc.support.KeyHolder holder = inv.getArgument(1);
          holder.getKeyList().add(java.util.Map.of("id", (long) PROJECT_ID));
          return 1;
        });
  }

  @Test
  void 实例化_一条批量插入写入七行且阶段一自动开始() {
    stubStageCount(0);

    stageService.ensureStages(PROJECT_ID);

    ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
    @SuppressWarnings("unchecked")
    ArgumentCaptor<Object[]> argsCaptor =
        ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(sqlCaptor.capture(), argsCaptor.capture());

    String sql = sqlCaptor.getValue();
    assertThat(sql).contains("INSERT INTO project_stage")
        .contains("(project_id, tenant_id, stage_no, stage_key, stage_name, status, started_at)");
    assertThat(sql.split("\\(\\?, \\?, \\?, \\?, \\?, \\?, \\?\\)", -1).length - 1)
        .as("7 行一条语句，不是逐行插入")
        .isEqualTo(7);

    Object[] args = argsCaptor.getValue();
    assertThat(args).hasSize(49);
    // 阶段 1：资产接入，IN_PROGRESS + started_at 非空
    assertThat(args[0]).isEqualTo(PROJECT_ID);
    assertThat(args[1]).isEqualTo(TENANT_ID);
    assertThat(args[2]).isEqualTo(1);
    assertThat(args[3]).isEqualTo("asset_intake");
    assertThat(args[4]).isEqualTo("资产接入");
    assertThat(args[5]).isEqualTo("IN_PROGRESS");
    assertThat(args[6]).isInstanceOf(Timestamp.class);
    // 阶段 2：自动化检测，PENDING + started_at 为空
    assertThat(args[9]).isEqualTo(2);
    assertThat(args[10]).isEqualTo("auto_scan");
    assertThat(args[11]).isEqualTo("自动化检测");
    assertThat(args[12]).isEqualTo("PENDING");
    assertThat(args[13]).isNull();
    // 阶段 7：可信验证
    assertThat(args[44]).isEqualTo(7);
    assertThat(args[45]).isEqualTo("trusted_verify");
    assertThat(args[46]).isEqualTo("可信验证");
    assertThat(args[47]).isEqualTo("PENDING");
  }

  @Test
  void 实例化_七个阶段键与名称顺序固定() {
    assertThat(ProjectStageService.STAGE_KEYS).containsExactly(
        "asset_intake", "auto_scan", "dep_governance", "sbom_transparency",
        "risk_grading", "closed_loop", "trusted_verify");
    assertThat(ProjectStageService.STAGE_NAMES).containsExactly(
        "资产接入", "自动化检测", "依赖治理", "SBOM 透明化", "风险定级", "闭环处置", "可信验证");
  }

  @Test
  void ensureStages_幂等_已有阶段行时不再插入() {
    stubStageCount(7);

    stageService.ensureStages(PROJECT_ID);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void 实例化_写审计() {
    stubStageCount(0);

    stageService.ensureStages(PROJECT_ID);

    verify(auditService).record(anyString(), eq("PROJECT_STAGE_INSTANTIATED"),
        eq("project"), eq(String.valueOf(PROJECT_ID)), anyMap());
  }

  @Test
  void ensureStages_幂等_不重复写审计() {
    stubStageCount(7);

    stageService.ensureStages(PROJECT_ID);

    verify(auditService, never()).record(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void 建项目_钩子自动实例化七阶段() {
    stubStageCount(0);
    ProjectService projectService = newProjectService(stageService);
    stubKeyHolderInserts();
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of(11L));
    when(jdbcTemplate.queryForObject(contains("FROM project"), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ProjectDto(PROJECT_ID, "演示项目", "demo", "", "", "ACTIVE", "",
            null, null, null, null));

    projectService.createProject(new ProjectController.CreateProjectRequest(
        "演示项目", null, null, null, null, null));

    // 钩子的可观察效果：createProject 自身不会写 project_stage，
    // 出现七阶段批量 INSERT 即证明 createProject → ensureStages 被调用
    verify(jdbcTemplate).update(contains("INSERT INTO project_stage"), any(Object[].class));
  }

  @Test
  void 实例化失败不阻断建项目() {
    ProjectStageService failing = mock(ProjectStageService.class);
    org.mockito.Mockito.doThrow(new RuntimeException("阶段表不可用"))
        .when(failing).ensureStages(eq(PROJECT_ID));
    ProjectService projectService = newProjectService(failing);
    stubKeyHolderInserts();
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(List.of(11L));
    when(jdbcTemplate.queryForObject(contains("FROM project"), any(RowMapper.class), any(Object[].class)))
        .thenReturn(new ProjectDto(PROJECT_ID, "演示项目", "demo", "", "", "ACTIVE", "",
            null, null, null, null));

    ProjectDto created = projectService.createProject(new ProjectController.CreateProjectRequest(
        "演示项目", null, null, null, null, null));

    assertThat(created.id()).isEqualTo(PROJECT_ID);
    verify(failing).ensureStages(PROJECT_ID);
  }

  private ProjectService newProjectService(ProjectStageService stages) {
    return new ProjectService(
        jdbcTemplate, auditService, tenantScope,
        mock(com.opensca.api.customer.CustomerScope.class), stages);
  }
}
