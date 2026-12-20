package com.opensca.api.finding;

import com.opensca.api.audit.AuditService;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantScope;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * VEX 的 OpenVEX 互操作与双口径统计。
 *
 * <p>为什么从 FindingService 拆出来：单条写入（{@code submitVex}）是"业务动作"，
 * 而导入需要**逐条容错**（一条坏语句不能整单失败）、导出与统计是"文档与口径"问题，
 * 三者的失败语义与权限口径都不同，混在一个类里会让每条路径都变复杂。
 *
 * <p>口径红线（对应决策 D-6）：统计接口**必须同时返回**"含豁免"与"不含豁免"两套数字，
 * 不允许只给降噪后的结果——否则 VEX 就成了"合法地藏风险"。
 */
@Service
public class VexService {

  private static final Logger log = LoggerFactory.getLogger(VexService.class);
  private static final String OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0";

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;

  public VexService(JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
  }

  // ── 导出 ────────────────────────────────────────────────────────────

  /**
   * 把当前租户下**已做 VEX 判定**的发现导出为 OpenVEX 文档。
   *
   * <p>只有 {@code NOT_STARTED} 之外的条目会被导出：没判定过的风险不属于"声明"，导出去会让
   * 接收方误以为平台已经评估过。
   *
   * @param projectId 可选，仅导出该项目
   * @return OpenVEX 文档（Map 形式，由 Jackson 序列化）
   */
  @Transactional(readOnly = true)
  public Map<String, Object> exportOpenVex(Long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    List<Map<String, Object>> rows = judgedRows(projectId, null);
    List<Map<String, Object>> statements = new ArrayList<>();
    for (Map<String, Object> row : rows) {
      statements.add(toStatement(row));
    }

    Map<String, Object> document = new LinkedHashMap<>();
    document.put("@context", OPENVEX_CONTEXT);
    document.put("@id", "urn:opensca:vex:tenant-" + tenantId + ":" + Instant.now());
    document.put("author", "opensca-platform");
    document.put("timestamp", Instant.now().toString());
    document.put("version", 1);
    document.put("statements", statements);
    return document;
  }

  private Map<String, Object> toStatement(Map<String, Object> row) {
    String title = text(row.get("title"));
    String componentName = text(row.get("component_name"));
    String componentVersion = text(row.get("component_version"));
    String vulnId = FindingVex.vulnerabilityIdFromTitle(title);
    if (vulnId.isBlank()) {
      // 取不到 CVE 编号时回退用标题：宁可标识弱一些，也不编造编号
      vulnId = title;
    }

    Map<String, Object> product = new LinkedHashMap<>();
    product.put("@id", purl(componentName, componentVersion));
    product.put("name", componentName);
    product.put("identifiers", Map.of("purl", purl(componentName, componentVersion)));

    Map<String, Object> statement = new LinkedHashMap<>();
    statement.put("vulnerability", Map.of("name", vulnId));
    statement.put("products", List.of(product));
    statement.put(
        "status", FindingVex.toOpenVexStatus(FindingVex.parseStatus(text(row.get("vex_status")))));
    String justification = text(row.get("vex_justification"));
    if (!justification.isBlank()) {
      statement.put(
          "justification",
          FindingVex.toOpenVexJustification(FindingVex.parseJustification(justification)));
    }
    Object updatedAt = row.get("vex_updated_at");
    statement.put("timestamp", updatedAt == null ? Instant.now().toString() : updatedAt.toString());
    // 交付追溯需要：谁在什么时候、依据什么来源做的判定（vendor 扩展字段，标准字段不足以承载）
    statement.put("x-opensca-source", text(row.get("vex_source")));
    statement.put("x-opensca-updated-by", text(row.get("vex_updated_by")));
    statement.put("x-opensca-finding-id", String.valueOf(row.get("id")));
    return statement;
  }

  /** 尽量生成一个可用的 purl；平台未存生态信息时退化为 pkg:generic。 */
  private String purl(String name, String version) {
    String safeName = name == null || name.isBlank() ? "unknown" : name.trim();
    return version == null || version.isBlank()
        ? "pkg:generic/" + safeName
        : "pkg:generic/" + safeName + "@" + version.trim();
  }

  // ── 导入 ────────────────────────────────────────────────────────────

  /**
   * 导入 OpenVEX 文档（**仅管理员**）。
   *
   * <p>逐条容错：单条语句取值非法只计入 {@code errors}，不影响其余语句。
   * 匹配口径：漏洞编号出现在 finding 标题中（平台里 trivy/osv 的标题自带 CVE 号）；
   * 若语句给了 products（name 或 purl），再用组件名收敛。
   *
   * @param document OpenVEX 文档
   * @return 统计：statements / matched / updated / unmatched / errors
   */
  @Transactional
  public Map<String, Object> importOpenVex(Map<String, Object> document) {
    var actor = AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();

    List<Map<String, Object>> statements = mapsOf(document == null ? null : document.get("statements"));
    if (statements.isEmpty()) {
      throw new IllegalArgumentException("OpenVEX 文档缺少 statements：不允许导入空文档（会被误读为\"已评估\"）");
    }

    int matched = 0;
    int updated = 0;
    List<Map<String, Object>> unmatched = new ArrayList<>();
    List<String> errors = new ArrayList<>();

    for (Map<String, Object> statement : statements) {
      String vulnId = text(nested(statement, "vulnerability", "name"));
      if (vulnId.isBlank()) {
        errors.add("语句缺少 vulnerability.name，已跳过");
        continue;
      }
      // 漏洞编号白名单：禁止 % / _ 等 LIKE 通配符与空白；单条 '%' 会匹配租户全部 finding，
      // 把整表风险批量改成 NOT_AFFECTED（实际发生的越界豁免）。
      if (!vulnId.matches("[A-Za-z0-9][A-Za-z0-9.:-]{2,63}")) {
        errors.add(vulnId + "：漏洞编号格式不合法（允许字母/数字/.-:，不含空格与通配符）");
        continue;
      }
      try {
        FindingVex.Status status = FindingVex.parseStatus(text(statement.get("status")));
        FindingVex.Justification justification =
            FindingVex.parseJustification(text(statement.get("justification")));
        FindingVex.validate(status, justification);

        List<Long> ids =
            matchFindingIds(
                tenantId, vulnId, productNames(statement), text(statement.get("x-opensca-finding-id")));
        if (ids.isEmpty()) {
          unmatched.add(Map.of("vulnerability", vulnId, "reason", "当前租户内没有匹配的风险发现"));
          continue;
        }
        matched += ids.size();
        for (Long id : ids) {
          Map<String, Object> before =
              jdbcTemplate.queryForMap("SELECT vex_status FROM finding WHERE id = ?", id);
          String from = text(before.get("vex_status"));
          jdbcTemplate.update(
              """
              UPDATE finding
              SET vex_status = ?, vex_justification = ?, vex_source = 'IMPORT:OPENVEX',
                  vex_updated_by = ?, vex_updated_at = CURRENT_TIMESTAMP
              WHERE id = ?
              """,
              status.name(),
              justification == null ? null : justification.name(),
              actor.username(),
              id);
          auditService.record(
              actor.username(),
              "VEX_FINDING",
              "finding",
              String.valueOf(id),
              Map.of(
                  "from", from,
                  "to", status.name(),
                  "justification", justification == null ? "" : justification.name(),
                  "source", "IMPORT:OPENVEX",
                  "vulnerability", vulnId));
          updated++;
        }
      } catch (IllegalArgumentException ex) {
        errors.add(vulnId + "：" + ex.getMessage());
      }
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("statements", statements.size());
    result.put("matched", matched);
    result.put("updated", updated);
    result.put("unmatched", unmatched);
    result.put("errors", errors);
    auditService.record(
        actor.username(),
        "VEX_IMPORT",
        "finding",
        "*",
        Map.of(
            "statements", statements.size(),
            "matched", matched,
            "updated", updated,
            "unmatched", unmatched.size(),
            "errors", errors.size()));
    log.info("OpenVEX 导入完成：语句 {}，命中 {}，更新 {}，未匹配 {}，错误 {}",
        statements.size(), matched, updated, unmatched.size(), errors.size());
    return result;
  }

  private List<Long> matchFindingIds(
      Long tenantId, String vulnId, List<String> components, String explicitFindingId) {
    // 平台自己导出的文档带 x-opensca-finding-id：优先精确匹配。
    // 为什么需要它：同一个 CVE 可能出现在多条 finding 的标题里（不同组件、不同扫描轮次），
    // 只按 CVE 匹配会把"这一条"的判定连带写到"那一条"上——对 NOT_AFFECTED 来说就是多豁免了几条。
    if (!explicitFindingId.isBlank()) {
      try {
        Long id = Long.valueOf(explicitFindingId);
        return jdbcTemplate.queryForList(
            """
            SELECT f.id FROM finding f
            WHERE f.id = ?
              AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
            """,
            Long.class,
            id,
            tenantId);
      } catch (NumberFormatException ignored) {
        // 非数字（外部文档乱填）落到下面的通用匹配，不因此让整条语失败
      }
    }
    StringBuilder sql =
        new StringBuilder(
            """
            SELECT f.id FROM finding f
            WHERE f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
              AND UPPER(f.title) LIKE ? ESCAPE '!'
            """);
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    // LIKE 通配符转义（ESCAPE '!'）：外部文档里的 % / _ 不得当作通配符参与匹配。
    String escaped =
        vulnId.toUpperCase(java.util.Locale.ROOT)
            .replace("!", "!!")
            .replace("%", "!%")
            .replace("_", "!_");
    params.add("%" + escaped + "%");
    if (!components.isEmpty()) {
      sql.append(" AND f.component_name IN (")
          .append("?,".repeat(components.size() - 1))
          .append("?)");
      params.addAll(components);
    }
    return jdbcTemplate.queryForList(sql.toString(), Long.class, params.toArray());
  }

  /** 从语句的 products 里取组件名候选（支持 name 与 purl 两种写法）。 */
  private List<String> productNames(Map<String, Object> statement) {
    List<String> names = new ArrayList<>();
    for (Map<String, Object> product : mapsOf(statement.get("products"))) {
      String name = text(product.get("name"));
      if (!name.isBlank()) {
        names.add(name);
      }
      Object identifiers = product.get("identifiers");
      if (identifiers instanceof Map<?, ?> map) {
        String purl = text(map.get("purl"));
        String fromPurl = FindingVex.componentNameFromPurl(purl);
        if (!fromPurl.isBlank()) {
          names.add(fromPurl);
        }
      }
    }
    return names;
  }

  // ── 双口径统计 ──────────────────────────────────────────────────────

  /**
   * VEX 双口径统计（仅当前租户；可按项目过滤）。
   *
   * @return 同时包含：总数、已豁免数（NOT_AFFECTED）、**不含豁免的有效风险数**、按状态细分
   */
  @Transactional(readOnly = true)
  public Map<String, Object> summary(Long projectId, Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    StringBuilder sql =
        new StringBuilder(
            """
            SELECT f.vex_status, COUNT(*) AS cnt
            FROM finding f
            WHERE f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
            """);
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    if (projectId != null) {
      sql.append(" AND f.project_id = ?");
      params.add(projectId);
    }
    if (scanTaskId != null) {
      sql.append(" AND f.scan_task_id = ?");
      params.add(scanTaskId);
    }
    sql.append(" GROUP BY f.vex_status");

    long total = 0;
    Map<String, Long> byStatus = new LinkedHashMap<>();
    for (Map<String, Object> row : jdbcTemplate.queryForList(sql.toString(), params.toArray())) {
      long count = row.get("cnt") instanceof Number number ? number.longValue() : 0L;
      byStatus.put(text(row.get("vex_status")), count);
      total += count;
    }
    long exempted = byStatus.getOrDefault(FindingVex.Status.NOT_AFFECTED.name(), 0L);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("total", total);
    result.put("exempted", exempted); // 依据 VEX 声明剔除
    result.put("effective", total - exempted); // 不含豁免的有效风险
    result.put("byStatus", byStatus);
    return result;
  }

  // ── 附录 ────────────────────────────────────────────

  /**
   * 生成 VEX 附录（HTML 文本 + 建议文件名，仅当前租户、仅管理员）。
   *
   * <p>为什么由平台侧生成：主报告在扫描时产生，VEX 在扫描之后判定，时间上不可能一致；
   * 硬塞回主报告要么把扫描耦合到平台，要么重写整套报告渲染。附录与主报告口径并列、可随交付一起发。
   */
  @Transactional(readOnly = true)
  public Map<String, Object> appendix(Long projectId, Long scanTaskId) {
    var actor = AdminGuard.requireAdmin();
    Map<String, Object> summary = summary(projectId, scanTaskId);
    List<Map<String, Object>> rows = judgedRows(projectId, scanTaskId);
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("fileName", VexAppendix.fileName());
    result.put(
        "html", VexAppendix.render(summary, rows, actor.username(), scopeLabel(projectId, scanTaskId)));
    return result;
  }

  /** 已做 VEX 判定的明细（NOT_STARTED 不导出/不入附录：未判定不属于「声明」）。 */
  private List<Map<String, Object>> judgedRows(Long projectId, Long scanTaskId) {
    Long tenantId = tenantScope.requireTenantId();
    StringBuilder sql =
        new StringBuilder(
            """
            SELECT f.id, f.title, f.component_name, f.component_version,
                   f.vex_status, f.vex_justification, f.vex_source,
                   f.vex_updated_by, f.vex_updated_at
            FROM finding f
            WHERE f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
              AND f.vex_status <> 'NOT_STARTED'
            """);
    List<Object> params = new ArrayList<>();
    params.add(tenantId);
    if (projectId != null) {
      sql.append(" AND f.project_id = ?");
      params.add(projectId);
    }
    if (scanTaskId != null) {
      sql.append(" AND f.scan_task_id = ?");
      params.add(scanTaskId);
    }
    sql.append(" ORDER BY f.id");
    return jdbcTemplate.queryForList(sql.toString(), params.toArray());
  }

  /** 附录/导出里的范围说明（写清「这份文件覆盖了什么」，避免被当成全量结论）。 */
  private String scopeLabel(Long projectId, Long scanTaskId) {
    if (scanTaskId != null) {
      return "扫描任务 #" + scanTaskId;
    }
    if (projectId != null) {
      return "项目 #" + projectId;
    }
    return "当前租户全部项目";
  }

  // ── 小工具 ──────────────────────────────────────────────────────────

  private static String text(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  /**
   * 取嵌套字段的值（如 statements[].vulnerability.name）。
   *
   * <p>注意返回的是**值**而不是外层 Map：曾经写成返回 {@code Map.of(subKey, value)}，
   * 调用方再 text() 就会得到 {@code "{name=CVE-2021-44228}"} 这种 Map.toString()，
   * 拼进 LIKE 模式后永远匹配不上，而接口仍返回 200（静默不生效）。
   * 已由 FindingVexTest 锁住这个回归。
   */
  static Object nested(Map<String, Object> map, String key, String subKey) {
    Object value = map == null ? null : map.get(key);
    if (value instanceof Map<?, ?> inner) {
      return inner.get(subKey);
    }
    return null;
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> mapsOf(Object value) {
    List<Map<String, Object>> result = new ArrayList<>();
    if (value instanceof List<?> list) {
      for (Object item : list) {
        if (item instanceof Map<?, ?> map) {
          result.add((Map<String, Object>) map);
        }
      }
    }
    return result;
  }
}