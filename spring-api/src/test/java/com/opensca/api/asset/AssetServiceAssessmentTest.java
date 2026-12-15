package com.opensca.api.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ApiExceptionHandler;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantScope;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;

/**
 * 资产评估字段（asset_type / criticality / owner）与租户归属的行为契约。
 *
 * <p>纯 JUnit + Mockito + AssertJ，不启动 Spring 上下文：沿用本仓库其它服务测试的做法，
 * 用 SQL/参数断言钉住"存了什么、按什么条件查、跨租户会不会漏"。
 */
class AssetServiceAssessmentTest {

  private static final long TENANT_ID = 9L;
  private static final long PROJECT_ID = 101L;
  private static final long ASSET_ID = 201L;

  private JdbcTemplate jdbcTemplate;
  private AuditService auditService;
  private TenantScope tenantScope;
  private AssetService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    auditService = mock(AuditService.class);
    tenantScope = mock(TenantScope.class);
    when(tenantScope.requireTenantId()).thenReturn(TENANT_ID);
    service = new AssetService(jdbcTemplate, auditService, tenantScope,
        new CustomerScope(jdbcTemplate, tenantScope));
  }

  @Test
  void createAsset_持久化评估字段_tenantId取自租户作用域并规范化枚举() throws Exception {
    stubProjectInTenant(1);
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    PreparedStatement ps = stubKeyHolderInsert(insertSql);
    stubGetAsset(asset("SERVICE", "HIGH", "张三"));

    AssetDto result = service.createAsset(request(" service ", " high ", " 张三 "));

    assertThat(result.assetType()).isEqualTo("SERVICE");
    assertThat(result.criticality()).isEqualTo("HIGH");
    assertThat(result.owner()).isEqualTo("张三");
    assertThat(insertSql.getValue())
        .contains("INSERT INTO asset (project_id, tenant_id,")
        .contains("asset_type, criticality, owner)");
    verify(ps).setLong(1, PROJECT_ID);
    verify(ps).setLong(2, TENANT_ID);
    verify(ps).setString(3, "lodash");
    verify(ps).setString(4, "4.17.20");
    verify(ps).setString(5, "npm");
    verify(ps).setString(6, "pkg:npm/lodash@4.17.20");
    verify(ps).setString(7, "MIT");
    verify(ps).setString(8, "SERVICE");
    verify(ps).setString(9, "HIGH");
    verify(ps).setString(10, "张三");
  }

  @Test
  void createAsset_缺省评估字段_落库为COMPONENT_MEDIUM_owner为NULL() throws Exception {
    stubProjectInTenant(1);
    ArgumentCaptor<String> insertSql = ArgumentCaptor.forClass(String.class);
    PreparedStatement ps = stubKeyHolderInsert(insertSql);
    stubGetAsset(asset("COMPONENT", "MEDIUM", null));

    service.createAsset(request(null, "  ", "   "));

    verify(ps).setString(8, "COMPONENT");
    verify(ps).setString(9, "MEDIUM");
    verify(ps).setNull(10, Types.VARCHAR);
  }

  @Test
  void createAsset_非法资产类型_抛可读IllegalArgument且不写库() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.createAsset(request("MALICIOUS", "HIGH", null)),
        IllegalArgumentException.class);

    assertThat(ex)
        .isNotNull()
        .hasMessageContaining("资产类型不合法")
        .hasMessageContaining("COMPONENT/SYSTEM/APPLICATION/SERVICE/OTHER");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void updateAsset_非法重要性_抛可读IllegalArgument且不写库() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.updateAsset(ASSET_ID, request("COMPONENT", "URGENT", null)),
        IllegalArgumentException.class);

    assertThat(ex)
        .isNotNull()
        .hasMessageContaining("资产重要性不合法")
        .hasMessageContaining("CRITICAL/HIGH/MEDIUM/LOW");
    verifyNoInteractions(jdbcTemplate);
  }

  @Test
  void 非法枚举经统一异常处理映射为400() {
    IllegalArgumentException ex = catchThrowableOfType(
        () -> service.createAsset(request("MALICIOUS", "HIGH", null)),
        IllegalArgumentException.class);

    ResponseEntity<Map<String, Object>> response = new ApiExceptionHandler().badRequest(ex);

    assertThat(response.getStatusCode().value()).isEqualTo(400);
    assertThat(response.getBody()).containsEntry("message", ex.getMessage());
  }

  @Test
  void updateAsset_更新评估字段并绑定规范化值与租户() {
    AssetDto existing = asset("COMPONENT", "MEDIUM", null);
    AssetDto updated = asset("APPLICATION", "LOW", "李四");
    stubGetAsset(existing, updated);
    stubProjectInTenant(1);

    AssetDto result = service.updateAsset(ASSET_ID, request(" application ", " low ", " 李四 "));

    ArgumentCaptor<String> updateSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate).update(updateSql.capture(),
        eq(PROJECT_ID), eq(TENANT_ID), eq("lodash"), eq("4.17.20"), eq("npm"),
        eq("pkg:npm/lodash@4.17.20"), eq("MIT"), eq("APPLICATION"), eq("LOW"), eq("李四"), eq(ASSET_ID));
    assertThat(updateSql.getValue())
        .contains("tenant_id = ?")
        .contains("asset_type = ?")
        .contains("criticality = ?")
        .contains("owner = ?");
    assertThat(result.assetType()).isEqualTo("APPLICATION");
    assertThat(result.criticality()).isEqualTo("LOW");
    assertThat(result.owner()).isEqualTo("李四");
  }

  @Test
  void getAsset_映射评估字段() throws Exception {
    ResultSet rs = mock(ResultSet.class);
    when(rs.getLong("id")).thenReturn(ASSET_ID);
    when(rs.getLong("project_id")).thenReturn(PROJECT_ID);
    when(rs.wasNull()).thenReturn(false);
    when(rs.getString("name")).thenReturn("lodash");
    when(rs.getString("version")).thenReturn("4.17.20");
    when(rs.getString("ecosystem")).thenReturn("npm");
    when(rs.getString("purl")).thenReturn("pkg:npm/lodash@4.17.20");
    when(rs.getString("license")).thenReturn("MIT");
    when(rs.getString("asset_type")).thenReturn("SERVICE");
    when(rs.getString("criticality")).thenReturn("CRITICAL");
    when(rs.getString("owner")).thenReturn("王五");
    when(rs.getInt("vulns")).thenReturn(2);
    when(rs.getInt("critical")).thenReturn(1);
    when(rs.getTimestamp("created_at")).thenReturn(Timestamp.from(Instant.EPOCH));
    when(rs.getTimestamp("updated_at")).thenReturn(Timestamp.from(Instant.EPOCH));
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(), any(), any(), any()))
        .thenAnswer(invocation -> {
          RowMapper<?> mapper = invocation.getArgument(1);
          return mapper.mapRow(rs, 0);
        });

    AssetDto asset = service.getAsset(ASSET_ID);

    assertThat(asset.assetType()).isEqualTo("SERVICE");
    assertThat(asset.criticality()).isEqualTo("CRITICAL");
    assertThat(asset.owner()).isEqualTo("王五");
    assertThat(asset.vulns()).isEqualTo(2);
    assertThat(asset.critical()).isEqualTo(1);
  }

  @Test
  void getAsset_跨租户资产_按不存在返回404() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(), any(), any(), any()))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThat(catchThrowableOfType(() -> service.getAsset(999L), NotFoundException.class))
        .isNotNull()
        .hasMessageContaining("999");

    // 详情查询必须同时带资产 id 与当前租户（按 project 归属），不能只按 id 取
    verify(jdbcTemplate).queryForObject(contains("WHERE a.id = ? AND a.project_id IN"
            + " (SELECT id FROM project WHERE tenant_id = ?)"),
        any(RowMapper.class), eq(TENANT_ID), eq(TENANT_ID), eq(999L), eq(TENANT_ID));
  }

  @Test
  void listAssets_跨租户资产不出现_列表为空() {
    when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
        .thenReturn(List.of());

    assertThat(service.listAssets(null)).isEmpty();
  }

  @Test
  void createAsset_项目不属于当前租户_拒绝且不写库() {
    stubProjectInTenant(0);

    assertThat(catchThrowableOfType(() -> service.createAsset(request(null, null, null)),
        ForbiddenException.class))
        .isNotNull()
        .hasMessageContaining("项目不属于当前租户");

    verify(jdbcTemplate, never()).update(any(PreparedStatementCreator.class), any(KeyHolder.class));
    verifyNoInteractions(auditService);
  }

  @Test
  void updateAsset_跨租户资产_按不存在拒绝且不更新() {
    when(jdbcTemplate.queryForObject(anyString(), any(RowMapper.class), any(), any(), any(), any()))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThat(catchThrowableOfType(
        () -> service.updateAsset(999L, request("COMPONENT", "HIGH", null)),
        NotFoundException.class))
        .isNotNull()
        .hasMessageContaining("999");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  private AssetController.UpsertAssetRequest request(
      String assetType, String criticality, String owner) {
    return new AssetController.UpsertAssetRequest(
        PROJECT_ID, "lodash", "4.17.20", "npm", "pkg:npm/lodash@4.17.20", "MIT",
        assetType, criticality, owner);
  }

  private void stubProjectInTenant(int count) {
    when(jdbcTemplate.queryForObject(
        contains("FROM project WHERE id = ? AND tenant_id = ?"),
        eq(Integer.class), eq(PROJECT_ID), eq(TENANT_ID))).thenReturn(count);
  }

  private PreparedStatement stubKeyHolderInsert(ArgumentCaptor<String> sqlCaptor) throws Exception {
    Connection connection = mock(Connection.class);
    PreparedStatement ps = mock(PreparedStatement.class);
    when(connection.prepareStatement(sqlCaptor.capture(), any(String[].class))).thenReturn(ps);
    when(jdbcTemplate.update(any(PreparedStatementCreator.class), any(KeyHolder.class)))
        .thenAnswer(invocation -> {
          KeyHolder keyHolder = invocation.getArgument(1);
          if (keyHolder instanceof GeneratedKeyHolder generated) {
            generated.getKeyList().add(Map.of("GENERATED_KEY", ASSET_ID));
          }
          PreparedStatementCreator creator = invocation.getArgument(0);
          creator.createPreparedStatement(connection);
          return 1;
        });
    return ps;
  }

  private void stubGetAsset(AssetDto asset) {
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any(), any(), any())).thenReturn(asset);
  }

  private void stubGetAsset(AssetDto first, AssetDto second) {
    when(jdbcTemplate.queryForObject(
        anyString(), any(RowMapper.class), any(), any(), any(), any())).thenReturn(first, second);
  }

  private static AssetDto asset(String assetType, String criticality, String owner) {
    return new AssetDto(
        ASSET_ID, PROJECT_ID, "lodash", "4.17.20", "npm", "pkg:npm/lodash@4.17.20", "MIT",
        assetType, criticality, owner, 2, 1, 35, Instant.EPOCH, Instant.EPOCH);
  }
}
