package com.opensca.api.checklist;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.license.LicensePolicyService;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.stereotype.Component;

/**
 * 从 MySQL 聚合「技术事实快照」（设计文档 §D.8 的 IO #1、§D.9 的 Java 侧职责）。
 *
 * <p>为什么事实聚合在 Java：事实全在 MySQL，跨服务逐个取数会 N 次调用且要复制租户过滤逻辑；
 * 而<b>规则判据</b>留在扫描服务，保证口径只有一份实现（§D.9）。
 * 本类只做"数得出来的数"，不做任何推断：取不到就留 {@code null}，与 0（查了没有）严格区分。
 *
 * <p>取数范围（全部为既有表，只读）：
 * <ul>
 *   <li>{@code finding}（按 {@code project_id}）：严重级别分布、可修复数、代码类发现数、含漏洞组件数；</li>
 *   <li>{@code scan_task}（按 {@code project_id + tenant_id}）：扫描总次数 / 已完成次数；</li>
 *   <li>{@code sbom_record}（按 {@code project_id}）：SBOM 份数；</li>
 *   <li>{@code component_node} / {@code component_edge}（按 {@code project_id + tenant_id}）：拓扑规模；</li>
 *   <li>{@link LicensePolicyService#evaluate(Long)}：组件数与许可证放行/审查/拒绝/未声明。</li>
 * </ul>
 *
 * <p>组件口径刻意走许可证评估（按项目的组件集合），不用 {@code /api/assets}：后者忽略
 * {@code projectId} 过滤、返回的是全库资产，拿来做项目级口径会串项目（历史缺陷）。
 */
@Component
public class ChecklistFactAssembler {

  private static final Logger log = LoggerFactory.getLogger(ChecklistFactAssembler.class);

  /**
   * 代码类扫描来源标记：其 {@code component_name} 是文件路径而非组件，不计入"含漏洞组件数"。
   *
   * <p><b>必须与扫描服务侧 {@code core/checklist/facts_source.py} 的 {@code CODE_SCAN_SOURCES}
   * 保持一致</b>：两边不一致会让 R2 规则的理由文案与实际口径对不上。
   */
  private static final List<String> CODE_SCAN_SOURCES =
      List.of("semgrep", "secret", "gitleaks", "trufflehog", "bandit");

  /** 已完成扫描的状态取值（与 {@code scan_task.status} 的既有写入值一致）。 */
  private static final List<String> COMPLETED_STATUS = List.of("COMPLETED", "SUCCESS");

  /**
   * 需**评估人确认**的事实键：平台查不到，只能人工确认。
   *
   * <p>必须与扫描服务 {@code core/checklist/facts_source.py} 的 {@code MANUAL_FACT_KEYS} 一致。
   */
  public static final List<String> MANUAL_FACT_KEYS = List.of(
      "external_registry_only", "has_alternative_analysis", "audit_report_present",
      "config_baseline_present", "container_runs_as_root");

  /** 已停止维护组件清单的键（值类型是字符串数组，与上面五个布尔项分开列）。 */
  public static final String EOL_COMPONENTS_KEY = "eol_components";
  private final JdbcTemplate jdbcTemplate;
  private final LicensePolicyService licensePolicyService;
  private final TenantScope tenantScope;

  public ChecklistFactAssembler(
      JdbcTemplate jdbcTemplate, LicensePolicyService licensePolicyService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.licensePolicyService = licensePolicyService;
    this.tenantScope = tenantScope;
  }

  /**
   * 聚合当前租户下某个项目的事实快照；未指定扫描任务时取该项目最近一次成功扫描。
   *
   * @param projectId 项目 ID
   * @param scanTaskId 本次评估绑定的扫描任务 ID（可空）
   * @return 事实快照
   * @throws com.opensca.api.common.ForbiddenException 未登录/未绑定租户
   * @throws NotFoundException 项目不存在或不属于当前租户（越权与不存在同一错误）
   */
  public ChecklistFacts assemble(long projectId, Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    Long taskId = scanTaskId != null ? scanTaskId : latestCompletedScanTask(tenantId, projectId);
    return assemble(tenantId, projectId, taskId, Map.of());
  }

  /**
   * 聚合指定租户下某个项目的事实快照（不依赖请求上下文，便于单测与后台任务）。
   *
   * @param tenantId 租户 ID
   * @param projectId 项目 ID
   * @param scanTaskId 绑定的扫描任务 ID（可空）
   * @return 事实快照
   * @throws NotFoundException 项目不存在或不属于该租户
   */
  public ChecklistFacts assemble(long tenantId, long projectId, Long scanTaskId) {
    return assemble(tenantId, projectId, scanTaskId, Map.of());
  }

  /**
   * 同上，并叠加**评估人已确认的事实**。
   *
   * <p>为什么要叠加：这五项平台查不到（是否仅用内网源、是否做过替代品分析、是否有审计报告、
   * 是否有配置基线、容器是否 root 运行），只有评估人确认后规则才能判。没确认的保持 {@code null}，
   * 规则据此不预填——这是“取不到 ≠ 查了没有”的落库形式。
   *
   * @param manualFacts 已确认事实；值可为 {@code Boolean}、库里的文本（{@code "true"}/{@code "false"}）
   *     或 {@code List<String>}（{@link #EOL_COMPONENTS_KEY}）；**缺键 = 未确认**
   */
  public ChecklistFacts assemble(long tenantId, long projectId, Long scanTaskId,
                                 Map<String, Object> manualFacts) {
    requireProjectInTenant(tenantId, projectId);
    Aggregate agg = aggregateProject(projectId, tenantId);
    ChecklistFacts facts = buildFacts(agg, manualFacts, scanTaskId);
    log.info(
        "检查表事实聚合完成：project={} 发现 {} 条（中危以上 {}）、组件 {} 个、SBOM {} 份、扫描 {}/{}",
        projectId, facts.findingTotal(), facts.aboveMedium(), facts.componentsTotal(),
        facts.sbomCount(), facts.scansCompleted(), facts.scansTotal());
    return facts;
  }

  /**
   * 客户级事实聚合：管理评估按客户只做一次时，事实取客户下**全部软件**的并集口径——
   * 计数求和（发现/组件/SBOM/拓扑/扫描）、含漏洞组件取并集（同一组件在多软件出现只算一个）、
   * 人工确认事实来自评估作业本身。
   *
   * <p><b>客户下还没有软件不是错误</b>：与项目级“该项目还没有扫描”同口径——各计数取 0、
   * 人工确认事实照常生效。2026-12-15 P0-1b 之前这里抛 {@code IllegalArgumentException}，
   * 结果一个合法的空客户级作业连报告都导不出来（渲染前校验缺根键）；
   * 而“还没登记软件”本来就是客户级评估的合法初始状态，报告应以「暂无数据」呈现。
   *
   * @throws NotFoundException 客户不存在或不属于该租户
   */
  public ChecklistFacts assembleForCustomer(long tenantId, long customerId,
                                            Map<String, Object> manualFacts) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null && !sessionCustomerId.equals(customerId)) {
      throw new NotFoundException("客户不存在: " + customerId);
    }
    requireCustomerInTenant(tenantId, customerId);
    List<Long> projectIds = jdbcTemplate.queryForList(
        "SELECT id FROM project WHERE customer_id = ? AND tenant_id = ?",
        Long.class, customerId, tenantId);
    if (projectIds.isEmpty()) {
      log.info("检查表事实聚合完成（客户口径）：customer={} 下还没有软件，计数全 0", customerId);
      return buildFacts(
          new Aggregate(new FindingTally(), new ScanCounts(0, 0), 0, 0, 0, new LicenseTally()),
          manualFacts, null);
    }

    FindingTally tally = new FindingTally();
    ScanCounts scans = new ScanCounts(0, 0);
    LicenseTally license = new LicenseTally();
    int sbomCount = 0;
    int topologyNodes = 0;
    int topologyEdges = 0;
    for (Long projectId : projectIds) {
      Aggregate agg = aggregateProject(projectId, tenantId);
      tally.mergeFrom(agg.tally());
      scans = scans.plus(agg.scans());
      license.mergeFrom(agg.license());
      sbomCount += agg.sbomCount();
      topologyNodes += agg.topologyNodes();
      topologyEdges += agg.topologyEdges();
    }
    Aggregate merged = new Aggregate(tally, scans, sbomCount, topologyNodes, topologyEdges, license);
    ChecklistFacts facts = buildFacts(merged, manualFacts, null);
    log.info(
        "检查表事实聚合完成（客户口径）：customer={} softwares={} 发现 {} 条、组件 {} 个、SBOM {} 份",
        customerId, projectIds.size(), facts.findingTotal(), facts.componentsTotal(),
        facts.sbomCount());
    return facts;
  }

  /** 客户归属校验；越权与不存在同一错误。 */
  private void requireCustomerInTenant(long tenantId, long customerId) {
    Integer found = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?",
        Integer.class, customerId, tenantId);
    if (found == null || found == 0) {
      throw new NotFoundException("客户不存在");
    }
  }

  /** 单项目事实聚合增量（发现计数/扫描计数/SBOM/拓扑/许可证）。 */
  private Aggregate aggregateProject(long projectId, long tenantId) {
    FindingTally tally = new FindingTally();
    // 显式写 RowCallbackHandler：query 的 ResultSetExtractor 与 RowCallbackHandler 都是
    // (ResultSet) 的函数式接口，不写清楚编译器无法在两者之间选（重载解析不认 void 返回值）
    jdbcTemplate.query(FINDINGS_SQL, (RowCallbackHandler) rs -> tally.add(rs), projectId);

    ScanCounts scans = jdbcTemplate.queryForObject(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN UPPER(status) IN ('COMPLETED', 'SUCCESS') THEN 1 ELSE 0 END), 0)
                 AS completed
        FROM scan_task
        WHERE project_id = ? AND tenant_id = ?
        """,
        (rs, rowNum) -> new ScanCounts(rs.getInt("total"), rs.getInt("completed")),
        projectId, tenantId);

    int sbomCount = count(
        "SELECT COUNT(*) FROM sbom_record WHERE project_id = ?", projectId);
    int topologyNodes = count(
        "SELECT COUNT(*) FROM component_node WHERE project_id = ? AND tenant_id = ?", projectId, tenantId);
    int topologyEdges = count(
        "SELECT COUNT(*) FROM component_edge WHERE project_id = ? AND tenant_id = ?", projectId, tenantId);

    return new Aggregate(tally, scans == null ? new ScanCounts(0, 0) : scans,
        sbomCount, topologyNodes, topologyEdges, licenseTally(projectId));
  }

  /** 由聚合增量构造事实快照（单项目与客户口径共用同一构造，避免两份字段顺序漂移）。 */
  private ChecklistFacts buildFacts(Aggregate agg, Map<String, Object> manualFacts,
                                    Long scanTaskId) {
    FindingTally tally = agg.tally();
    ScanCounts scans = agg.scans();
    LicenseTally license = agg.license();
    return new ChecklistFacts(
        Map.copyOf(tally.severity),
        tally.total,
        tally.fixVersionAvailable,
        license.componentsTotal,
        tally.vulnComponents.size(),
        agg.sbomCount(),
        agg.topologyNodes(),
        agg.topologyEdges(),
        license.componentsTotal,
        license.allow,
        license.review,
        license.deny,
        license.undeclared,
        license.assetCount,
        tally.sastFindings,
        tally.secretFindings,
        scans.total(),
        scans.completed(),
        // 平台查不到、需评估人确认的字段：只取已确认的值，缺键仍是 null（绝不猜成 false）
        eolComponents(manualFacts),
        scanTaskId,
        manualBoolean(manualFacts, "external_registry_only"),
        manualBoolean(manualFacts, "has_alternative_analysis"),
        manualBoolean(manualFacts, "audit_report_present"),
        manualBoolean(manualFacts, "config_baseline_present"),
        manualBoolean(manualFacts, "container_runs_as_root"));
  }

  /** 单项目聚合增量（含漏洞组件取并集时由客户口径合并）。 */
  private record Aggregate(FindingTally tally, ScanCounts scans, int sbomCount,
                           int topologyNodes, int topologyEdges, LicenseTally license) {}

  /**
   * 该项目最近一次成功扫描的任务 ID。
   *
   * @param tenantId 租户 ID
   * @param projectId 项目 ID
   * @return 任务 ID；没有成功扫描时返回 {@code null}
   */
  public Long latestCompletedScanTask(long tenantId, long projectId) {
    List<Long> ids = jdbcTemplate.query(
        """
        SELECT id FROM scan_task
        WHERE project_id = ? AND tenant_id = ? AND UPPER(status) IN ('COMPLETED', 'SUCCESS')
        ORDER BY updated_at DESC, id DESC
        LIMIT 1
        """,
        (rs, rowNum) -> rs.getLong(1),
        projectId, tenantId);
    return ids.isEmpty() ? null : ids.get(0);
  }

  /** 校验项目归属；越权与不存在返回同一错误，不给探测留口子。 */
  private void requireProjectInTenant(long tenantId, long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    Integer found = sessionCustomerId == null
        ? jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
            Integer.class, projectId, tenantId)
        : jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            Integer.class, projectId, tenantId, sessionCustomerId);
    if (found == null || found == 0) {
      throw new NotFoundException("项目不存在");
    }
  }

  private int count(String sql, Object... args) {
    Integer value = jdbcTemplate.queryForObject(sql, Integer.class, args);
    return value == null ? 0 : value;
  }

  /** 许可证口径的组件集合与判定结果。 */
  private LicenseTally licenseTally(long projectId) {
    Map<String, Object> evaluation = licensePolicyService.evaluate(projectId);
    Map<String, Object> summary = asMap(evaluation == null ? null : evaluation.get("summary"));
    List<Map<String, Object>> components = asMapList(evaluation == null ? null : evaluation.get("components"));

    LicenseTally tally = new LicenseTally();
    tally.componentsTotal = intOrZero(summary.get("total"));
    tally.allow = intOrZero(summary.get("allow"));
    tally.review = intOrZero(summary.get("review"));
    tally.deny = intOrZero(summary.get("deny"));
    tally.undeclared = intOrZero(summary.get("undeclared"));
    int distinctAssets = (int) components.stream()
        .map(row -> row.get("assetId"))
        .filter(Objects::nonNull)
        .distinct()
        .count();
    tally.assetCount = distinctAssets > 0 ? distinctAssets : tally.componentsTotal;
    return tally;
  }

  @SuppressWarnings("unchecked")
  private static List<String> eolComponents(Map<String, Object> manualFacts) {
    Object value = manualFacts.get(EOL_COMPONENTS_KEY);
    return value instanceof List<?> list ? list.stream().map(String::valueOf).toList() : List.of();
  }

  /**
   * 读一个人工确认的布尔事实。
   *
   * @return 已确认为 {@code true}/{@code false}；**未确认（缺键或值不可解析）返回 {@code null}**——
   *     不默认 false（默认成 false 等于替被评估方下结论）
   */
  private static Boolean manualBoolean(Map<String, Object> manualFacts, String key) {
    Object value = manualFacts.get(key);
    if (value instanceof Boolean bool) {
      return bool;
    }
    if (value instanceof String text) {
      if ("true".equalsIgnoreCase(text)) {
        return Boolean.TRUE;
      }
      if ("false".equalsIgnoreCase(text)) {
        return Boolean.FALSE;
      }
    }
    return null;
  }

  /** 发现表的一次扫描即完成全部计数（避免按级别各查一遍）。 */
  static final String FINDINGS_SQL = """
      SELECT LOWER(severity) AS level,
             COALESCE(component_name, '') AS component_name,
             COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.extra_data.source')),
                      JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.extra_data.scanner')), '') AS source,
             JSON_EXTRACT(raw_json, '$.extra_data.fixed_version') IS NOT NULL AS has_fix
      FROM finding
      WHERE project_id = ?
      """;

  /** 发现计数的累加器（包级可见，便于单测直接喂假 ResultSet）。 */
  static final class FindingTally {

    /** 客户口径合并：计数求和、严重度分桶求和、含漏洞组件取并集。 */
    void mergeFrom(FindingTally other) {
      this.total += other.total;
      this.fixVersionAvailable += other.fixVersionAvailable;
      this.vulnComponents.addAll(other.vulnComponents);
      this.sastFindings += other.sastFindings;
      this.secretFindings += other.secretFindings;
      for (Map.Entry<String, Integer> e : other.severity.entrySet()) {
        this.severity.merge(e.getKey(), e.getValue(), Integer::sum);
      }
    }
    final Map<String, Integer> severity = new LinkedHashMap<>();
    final Set<String> vulnComponents = new HashSet<>();
    int total;
    int fixVersionAvailable;
    int sastFindings;
    int secretFindings;

    /** 累加一行发现记录（口径与 Python 侧 {@code facts_from_platform} 逐条对应）。 */
    void add(ResultSet rs) throws SQLException {
      total++;
      String level = rs.getString("level");
      severity.merge(level == null || level.isBlank() ? "unknown" : level, 1, Integer::sum);

      if (rs.getBoolean("has_fix")) {
        fixVersionAvailable++;
      }

      String source = rs.getString("source");
      source = source == null ? "" : source.toLowerCase();
      boolean codeScan = CODE_SCAN_SOURCES.stream().anyMatch(source::contains);
      if (codeScan) {
        if (source.contains("secret") || source.contains("gitleaks") || source.contains("trufflehog")) {
          secretFindings++;
        } else {
          sastFindings++;
        }
      } else {
        String component = rs.getString("component_name");
        if (component != null && !component.isBlank()) {
          vulnComponents.add(component);
        }
      }
    }
  }

  /** 扫描次数。 */
  private record ScanCounts(int total, int completed) {

    ScanCounts plus(ScanCounts other) {
      return new ScanCounts(this.total + other.total, this.completed + other.completed);
    }
  }

  /** 许可证口径。 */
  private static final class LicenseTally {
    int componentsTotal;
    int allow;
    int review;
    int deny;
    int undeclared;
    int assetCount;

    /** 客户口径合并：各判定计数求和（组件资产数同口径累加）。 */
    void mergeFrom(LicenseTally other) {
      this.componentsTotal += other.componentsTotal;
      this.allow += other.allow;
      this.review += other.review;
      this.deny += other.deny;
      this.undeclared += other.undeclared;
      this.assetCount += other.assetCount;
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> asMap(Object value) {
    return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> asMapList(Object value) {
    return value instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
  }

  private static int intOrZero(Object value) {
    return value instanceof Number number ? number.intValue() : 0;
  }
}