package com.opensca.api.compliance;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 合规检查的租户归属判定。
 *
 * <p>合规检查以「扫描任务」为输入；扫描任务经 project 归属租户。此处把「归属判定」与
 * 「取扫描服务侧任务 id」合并为一次查询：任务不存在、或不属于当前租户（含 project 为空
 * 的历史数据）一律视为不存在（fail-closed），不泄露跨租户资源是否存在。
 */
@Service
public class ComplianceService {

  /** 单次合规检查从 finding 表读取的行上限（与 scanner 侧 findings 上限一致）。 */
  static final int MAX_COMPLIANCE_FINDINGS = 10_000;

  /** 历史扫描任务按租户归属查询的 SQL（与 {@link #scannerTaskIdForTenant} 同一口径）。 */
  static final String SCOPED_TASK_SQL =
      """
      SELECT st.scanner_task_id, st.project_name
      FROM scan_task st
      WHERE st.id = ?
        AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
      """;

  /** 读取任务下持久化 finding 的 SQL；上限直接写死在 SQL 中（常量，无外部输入）。 */
  static final String FINDINGS_SQL =
      """
      SELECT rule_id, severity, source, raw_json
      FROM finding
      WHERE scan_task_id = ?
      ORDER BY id
      LIMIT %d
      """
          .formatted(MAX_COMPLIANCE_FINDINGS);

  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final JsonSupport json;

  public ComplianceService(
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.json = json;
  }

  /**
   * 校验扫描任务归属当前租户，并返回扫描服务侧的任务 id。
   *
   * @param scanTaskId 本服务（MySQL）侧的扫描任务 id
   * @return 扫描服务侧任务 id（用于调用其合规检查接口）
   * @throws NotFoundException 任务不存在或不属于当前租户
   */
  public String scannerTaskIdForTenant(long scanTaskId) {
    return stringOrEmpty(tenantTaskRow(scanTaskId).get("scanner_task_id"));
  }

  /**
   * 读取历史扫描任务的持久化发现，构建 scanner 新端点 {@code /compliance/check-findings}
   * 的请求体（不依赖扫描服务内存结果库）。
   *
   * <p>租户归属沿用 {@link #scannerTaskIdForTenant} 的同一条 scoped SELECT：先在当前租户内
   * 确认任务存在，再按已校验的 scan_task_id 读取 finding，因此不会出现跨租户读取。
   * finding 行优先使用 {@code raw_json}（扫描器原始 Finding 形状）；缺失或无法解析时退回
   * 最小字段组合，并保留 {@code extra_data.source} 供合规匹配使用。
   *
   * @param scanTaskId 本服务侧的扫描任务 id
   * @return 请求体（findings / project_name / scan_id）；baseline 由控制器按需补充
   * @throws NotFoundException 任务不存在或不属于当前租户
   */
  public Map<String, Object> findingsPayloadForTenant(long scanTaskId) {
    Map<String, Object> task = tenantTaskRow(scanTaskId);

    List<Map<String, Object>> findings = jdbcTemplate.query(
        FINDINGS_SQL,
        (rs, rowNum) ->
            toComplianceFinding(
                rs.getString("rule_id"),
                rs.getString("severity"),
                rs.getString("source"),
                rs.getString("raw_json")),
        scanTaskId);

    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("findings", findings);
    payload.put("project_name", stringOrEmpty(task.get("project_name")));
    payload.put("scan_id", stringOrEmpty(task.get("scanner_task_id")));
    return payload;
  }

  /**
   * 在当前租户内读取扫描任务（不存在或不属于当前租户一律视为不存在）。
   *
   * @throws NotFoundException 任务不存在或不属于当前租户
   */
  private Map<String, Object> tenantTaskRow(long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    try {
      if (sessionCustomerId == null) {
        return jdbcTemplate.queryForMap(SCOPED_TASK_SQL, scanTaskId, tenantId);
      }
      return jdbcTemplate.queryForMap("""
          SELECT st.scanner_task_id, st.project_name
          FROM scan_task st
          WHERE st.id = ?
            AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)
          """, scanTaskId, tenantId, sessionCustomerId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("扫描任务不存在: " + scanTaskId);
    }
  }

  /**
   * 把一条 finding 行转换成 scanner 可接受的 Finding 字典。
   *
   * <p>为什么优先 raw_json：它保留扫描器产出的完整原始结构（rule_id/severity/extra_data 等），
   * 与扫描服务自己产出的形状一致；只有 raw_json 缺失/空白/非法/空对象时才用列值兜底。
   */
  private Map<String, Object> toComplianceFinding(
      String ruleId, String severity, String source, String rawJson) {
    Map<String, Object> raw = json.readMap(rawJson);
    if (!raw.isEmpty()) {
      return raw;
    }
    Map<String, Object> fallback = new LinkedHashMap<>();
    fallback.put("rule_id", stringOrEmpty(ruleId));
    fallback.put("severity", stringOrEmpty(severity));
    fallback.put("extra_data", Map.of("source", stringOrEmpty(source)));
    return fallback;
  }

  private static String stringOrEmpty(Object value) {
    return value == null ? "" : String.valueOf(value);
  }
}
