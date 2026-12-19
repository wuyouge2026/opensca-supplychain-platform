package com.opensca.api.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantScope;
import com.opensca.api.system.SystemSettingsService;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * 审计中心 P1 修复的服务端查询能力（2026-12-17）。
 *
 * <p>为什么是纯 JUnit + mock JdbcTemplate：本仓库测试约定（无 Spring 上下文 / 无 H2），
 * SQL 语义由 Testcontainers 的租户隔离测试体系覆盖；这里守的是两件结构性的事——
 * <b>过滤谓词必须被 COUNT 与明细查询共享</b>（否则总数与翻页各说各话），以及
 * <b>分页参数必须钳制</b>（pageSize=500 上限与既有 limit 口径一致，负页码不能产生负 OFFSET）。
 */
class AuditSearchTest {

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    JsonSupport json = new JsonSupport(new ObjectMapper());
    // P3（2026-12-19）：审计查询追加 tenant_id = ? 过滤（NULL fail-closed）
    TenantScope tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(7L);
    auditService = new AuditService(jdbcTemplate, json, mock(SystemSettingsService.class), tenantScope);
  }

  private void stubListQuery() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
  }

  @Test
  void 过滤条件同时进入计数与明细查询() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(57L);
    stubListQuery();

    AuditService.PageResult result =
        auditService.searchAudits("SCAN_CREATED", "scan_task", " 通道密钥 ", 2, 20);

    // 明细查询
    ArgumentCaptor<String> listSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> listParams = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(listSql.capture(), any(RowMapper.class), listParams.capture());

    // 计数查询
    ArgumentCaptor<String> countSql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> countParams = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).queryForObject(countSql.capture(), eq(Long.class), countParams.capture());

    // 三个过滤器都在两条 SQL 里（共享 WHERE，不许只过滤一边）
    for (ArgumentCaptor<String> sql : List.of(countSql, listSql)) {
      assertThat(sql.getValue()).contains("action = ?");
      assertThat(sql.getValue()).contains("target_type = ?");
      assertThat(sql.getValue()).contains("CAST(detail_json AS CHAR) LIKE");
    }
    // 计数参数：tenant_id、action、targetType、q（q 先 trim）
    assertThat(countParams.getValue()).containsExactly(7L, "SCAN_CREATED", "scan_task", "通道密钥");
    // 明细参数在计数参数之后追加 LIMIT 与 OFFSET：page=2、size=20 → LIMIT 20 OFFSET 40
    assertThat(listParams.getValue()).hasSize(6);
    assertThat(listSql.getValue()).contains("LIMIT ? OFFSET ?");
    // 租户过滤同时进入两条 SQL
    assertThat(countSql.getValue()).contains("tenant_id = ?");
    assertThat(listSql.getValue()).contains("tenant_id = ?");
    // 返回形状：total + 回显的分页参数
    assertThat(result.total()).isEqualTo(57L);
    assertThat(result.page()).isEqualTo(2);
    assertThat(result.pageSize()).isEqualTo(20);
    assertThat(result.items()).isEmpty();
  }

  @Test
  void 空白过滤条件不进WHERE() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(0L);
    stubListQuery();

    auditService.searchAudits("  ", null, "", 0, 20);

    ArgumentCaptor<String> countSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForObject(countSql.capture(), eq(Long.class), any(Object[].class));
    // 租户过滤恒在，空白业务过滤条件不进 WHERE
    assertThat(countSql.getValue()).contains("tenant_id = ?");
    assertThat(countSql.getValue()).doesNotContain("action = ?");
    assertThat(countSql.getValue()).doesNotContain("LIKE");
  }

  @Test
  void pageSize钳制到500且负页码按0处理() {
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(Object[].class)))
        .thenReturn(0L);
    stubListQuery();

    auditService.searchAudits(null, null, null, -3, 5000);

    ArgumentCaptor<Object[]> listParams = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(anyString(), any(RowMapper.class), listParams.capture());
    // LIMIT=500（上限钳制），OFFSET = 0 * 500 = 0（负页码归零）；首位为租户参数
    assertThat(listParams.getValue()).containsExactly(7L, 500, 0L);
  }

  @Test
  void 动作字典返回真实动作名与条数() {
    // P3 收尾：listActions 按当前租户过滤（与 listAudits/searchAudits 同口径），
    // stub 需覆盖带 tenantId 参数的 query 形态
    when(jdbcTemplate.<AuditService.ActionCount>query(anyString(), any(RowMapper.class), eq(7L)))
        .thenReturn(List.of(
            new AuditService.ActionCount("AUTH_LOGIN_SUCCESS", 69),
            new AuditService.ActionCount("SCAN_CREATED", 10)));

    List<AuditService.ActionCount> actions = auditService.listActions();

    assertThat(actions).hasSize(2);
    assertThat(actions.get(0).action()).isEqualTo("AUTH_LOGIN_SUCCESS");
    assertThat(actions.get(0).count()).isEqualTo(69L);
    assertThat(actions.get(1).count()).isEqualTo(10L);
    // 排序口径在 SQL 里：条数降序、同数按动作名稳定排序；租户过滤恒在（P3 收尾）
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object> tenantCaptor = ArgumentCaptor.forClass(Object.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), tenantCaptor.capture());
    assertThat(sql.getValue())
        .contains("GROUP BY action")
        .contains("ORDER BY cnt DESC, action ASC")
        .contains("WHERE tenant_id = ?");
    assertThat(tenantCaptor.getValue()).isEqualTo(7L);
  }
}
