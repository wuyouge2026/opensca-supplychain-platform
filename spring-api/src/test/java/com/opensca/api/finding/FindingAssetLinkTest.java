package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * P0：风险 ↔ 资产显式关联（V26）在服务层与入库侧的口径。
 *
 * <p>核心约束是"**宁可为空，不可猜错**"：{@code asset_id} 为 NULL 表示这条发现不是组件级风险
 * （SHEEP.yaml / Cargo.toml 这类文件、配置、密钥发现），或无法唯一归属到某个资产。一旦为了
 * "字段看起来满"随便挂一个资产，资产风险画像就出现假数据，而且用户无从分辨——比空着更糟。
 * 所以这里逐条钉住：0 条命中 → NULL、2 条同名 → NULL、查询失败 → NULL（但发现必须入库）。
 */
class FindingAssetLinkTest {

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    TenantScope tenantScope = mock(TenantScope.class);
    // CustomerScope.projectFilter 会 List.of(requireTenantId())：null 会直接 NPE，
    // 这与 FindingListScopeTest 的桩一致。
    when(tenantScope.requireTenantId()).thenReturn(1L);
    findingService =
        new FindingService(
            jdbcTemplate,
            mock(JsonSupport.class),
            mock(AuditService.class),
            tenantScope,
            new CustomerScope(jdbcTemplate, tenantScope));
    Logger logger = (Logger) LoggerFactory.getLogger(FindingService.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @AfterEach
  void tearDown() {
    Logger logger = (Logger) LoggerFactory.getLogger(FindingService.class);
    logger.detachAppender(logs);
  }

  // --- listFindings：assetId 过滤 ---

  @Test
  void listFindings_带assetId_按资产过滤且参数被绑定() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService.listFindings(null, null, null, null, null, 77L);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), params.capture());
    assertThat(sql.getValue()).contains("AND f.asset_id = ?");
    assertThat(sql.getValue()).contains("f.asset_id");
    assertThat(params.getValue()).contains(77L);
  }

  @Test
  void listFindings_不带assetId_不加该条件但列仍要select() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService.listFindings(null, null, null, null, null, null);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue()).doesNotContain("AND f.asset_id = ?");
    assertThat(sql.getValue())
        .as("行映射读 asset_id：不 select 这一列，mapper 会直接抛 Unknown column")
        .contains("f.asset_id");
    assertThat(sql.getValue())
        .as("既有项目归属过滤不能被新增的 assetId 逻辑挤掉（多租户隔离）")
        .contains("IN (SELECT id FROM project WHERE tenant_id = ?)");
  }

  @Test
  void listFindings_既有过滤条件与assetId共存() {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), anyLong(), anyLong()))
        .thenReturn(List.of(107L));
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    findingService.listFindings(3L, "high", "OPEN", 107L, null, 77L);

    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), any(Object[].class));
    assertThat(sql.getValue())
        .contains("f.project_id = ?")
        .contains("f.scan_task_id = ?")
        .contains("f.severity = ?")
        .contains("f.status = ?")
        .contains("AND f.asset_id = ?");
  }

  @Test
  void listFindings_行映射读出assetId() throws Exception {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong("id")).thenReturn(5L);
    when(rs.getLong("asset_id")).thenReturn(77L);

    FindingDto dto = mappedRow(rs);

    assertThat(dto.id()).isEqualTo(5L);
    assertThat(dto.assetId()).isEqualTo(77L);
  }

  @Test
  void listFindings_行映射在asset_id为NULL时给出null而不是0() throws Exception {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong("id")).thenReturn(5L);
    when(rs.getLong("asset_id")).thenReturn(0L);
    when(rs.wasNull()).thenReturn(true);

    FindingDto dto = mappedRow(rs);

    assertThat(dto.assetId())
        .as("NULL 有语义（非组件级风险）。映射成 0 会被前端当成一个不存在的资产")
        .isNull();
  }

  // --- ingest：入库时解析 assetId ---

  @Test
  void ingest_精确匹配_写入assetId并只按name加version查资产() {
    stubDedupe(List.of());
    stubAssetLookupWithVersion(List.of(7L));

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding("lodash 原型污染", "lodash", "4.17.20"))));

    ArgumentCaptor<String> lookupSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForList(lookupSql.capture(), eq(Long.class), any(), any(), any());
    assertThat(lookupSql.getValue())
        .as("精确规则必须带上 version，且限定 project_id + name")
        .contains("FROM asset")
        .contains("project_id = ?")
        .contains("name = ?")
        .contains("version = ?");

    assertThat(insertedAssetId()).isEqualTo(7L);
  }

  @Test
  void ingest_缺version且同名资产唯一_按收窄规则写入assetId() {
    stubDedupe(List.of());
    stubAssetLookupWithoutVersion(List.of(9L));

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("t", "lodash", ""))));

    ArgumentCaptor<String> lookupSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).queryForList(lookupSql.capture(), eq(Long.class), any(), any());
    assertThat(lookupSql.getValue())
        .as("缺 version 时只能按 name 收窄，且必须限定 project_id")
        .contains("project_id = ?")
        .contains("name = ?")
        .doesNotContain("version = ?");

    assertThat(insertedAssetId()).isEqualTo(9L);
  }

  @Test
  void ingest_文件级发现_没有同名资产_写入NULL() {
    stubDedupe(List.of());
    stubAssetLookupWithoutVersion(List.of());

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("t", "SHEEP.yaml", ""))));

    assertThat(insertedAssetId())
        .as("SHEEP.yaml 这类配置发现不对应组件资产，硬塞一个就是假数据")
        .isNull();
  }

  @Test
  void ingest_同名资产有两条_歧义写入NULL() {
    stubDedupe(List.of());
    stubAssetLookupWithoutVersion(List.of(11L, 12L));

    findingService.ingestFindings(5L, 7L, Map.of("findings", List.of(finding("t", "lodash", ""))));

    assertThat(insertedAssetId())
        .as("同名两条且没有 version：说不清是哪一条，必须 NULL（不许按 id 大小挑）")
        .isNull();
  }

  @Test
  void ingest_精确匹配命中两条_同样按歧义写入NULL() {
    stubDedupe(List.of());
    stubAssetLookupWithVersion(List.of(11L, 12L));

    findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding("t", "lodash", "4.17.20"))));

    assertThat(insertedAssetId())
        .as("(project,name,version) 在库里没有唯一约束；多条命中只能留空")
        .isNull();
  }

  @Test
  void ingest_资产查询失败_发现仍入库且WARN() {
    stubDedupe(List.of());
    when(jdbcTemplate.queryForList(
            contains("FROM asset"), eq(Long.class), any(), any(), any()))
        .thenThrow(new DataAccessResourceFailureException("asset table unavailable"));

    int affected = findingService.ingestFindings(
        5L, 7L, Map.of("findings", List.of(finding("axios SSRF", "axios", "0.21.1"))));

    assertThat(affected)
        .as("关联查询失败绝不能吞掉风险：发现必须照常入库")
        .isEqualTo(1);
    assertThat(insertedAssetId()).isNull();
    assertThat(logs.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .as("WARN 要点名是哪条组件解析失败，否则无法事后补关联")
                  .contains("asset_id=NULL")
                  .contains("axios");
            });
  }

  @Test
  void ingest_临时扫描没有项目_不查资产直接NULL() {
    stubDedupe(List.of());

    findingService.ingestFindings(9L, null, Map.of("findings", List.of(finding("t", "lodash", "1.0.0"))));

    verify(jdbcTemplate, times(0)).queryForList(contains("FROM asset"), eq(Long.class),
        any(), any(), any());
    assertThat(insertedAssetId()).isNull();
  }

  // --- helpers ---

  /** 走一遍 listFindings，把内部 RowMapper 拿出来直接映射一行。 */
  @SuppressWarnings("unchecked")
  private FindingDto mappedRow(ResultSet rs) throws Exception {
    findingService.listFindings(null, null, null, null, null, null);
    ArgumentCaptor<RowMapper<FindingDto>> mapper = ArgumentCaptor.forClass(RowMapper.class);
    verify(jdbcTemplate).query(anyString(), mapper.capture(), any(Object[].class));
    return mapper.getValue().mapRow(rs, 0);
  }

  /** 取出 INSERT 语句里 asset_id 那个参数（第 3 个占位符）。 */
  private Object insertedAssetId() {
    ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate, times(1)).update(anyString(), args.capture());
    return args.getValue()[2];
  }

  private Map<String, Object> finding(String title, String component, String version) {
    return Map.of(
        "description", title,
        "severity", "high",
        "component_name", component,
        "component_version", version,
        "rule_id", "CVE-2021-44228");
  }

  /** 去重查询：4 个占位符（project_id/name/version/title）。 */
  private void stubDedupe(List<Long> existingIds) {
    when(jdbcTemplate.queryForList(anyString(), eq(Long.class), any(), any(), any(), any()))
        .thenReturn(existingIds);
  }

  /** 资产精确匹配查询：3 个占位符（project_id/name/version）。 */
  private void stubAssetLookupWithVersion(List<Long> assetIds) {
    when(jdbcTemplate.queryForList(contains("FROM asset"), eq(Long.class), any(), any(), any()))
        .thenReturn(assetIds);
  }

  /** 资产收窄查询：2 个占位符（project_id/name）。 */
  private void stubAssetLookupWithoutVersion(List<Long> assetIds) {
    when(jdbcTemplate.queryForList(contains("FROM asset"), eq(Long.class), any(), any()))
        .thenReturn(assetIds);
  }
}
