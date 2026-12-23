package com.opensca.api.license;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 许可证策略执行（P1 ⑤：策略即代码 + 义务清单）。
 *
 * <p>存在意义：兼容性检测回答的是"两个许可证互相冲突吗"，而组织真正要的是
 * "**这个组件在我的组织里能不能用、不能用是为什么、能用要承担什么义务**"。
 * 前者是知识库，后者才是可执行的策略。本服务补的就是这一层。
 *
 * <p>三条判定红线（都在测试里锁住）：
 * <ol>
 *   <li>未命中任何策略规则 → REVIEW，**绝不默认 ALLOW**；
 *   <li>组件未声明许可证 → REVIEW（不猜许可证，也不当作无许可证）；
 *   <li>DENY 必须给出命中的规则与义务，否则等于不可解释的拒绝。
 * </ol>
 */
@Service
public class LicensePolicyService {

  private final JdbcTemplate jdbcTemplate;
  private final AuditService auditService;
  private final TenantScope tenantScope;

  public LicensePolicyService(
      JdbcTemplate jdbcTemplate, AuditService auditService, TenantScope tenantScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.auditService = auditService;
    this.tenantScope = tenantScope;
  }

  /**
   * SPDX 已废弃简写 → 现行 ID。
   *
   * <p>为什么需要：现实 SBOM 里 {@code GPL-3.0} 远比 {@code GPL-3.0-only} 常见，
   * 而 SPDX 官方把前者标为 deprecated（等价于 {@code -only}）。不做归一化的话，
   * 这类组件会直接掉进兜底档，用户配置的 GPL 规则形同虚设。
   */
  private static final Map<String, String> LEGACY_ALIASES = legacyAliases();

  private static Map<String, String> legacyAliases() {
    Map<String, String> map = new LinkedHashMap<>();
    map.put("GPL-2.0", "GPL-2.0-only");
    map.put("GPL-2.0+", "GPL-2.0-or-later");
    map.put("GPL-3.0", "GPL-3.0-only");
    map.put("GPL-3.0+", "GPL-3.0-or-later");
    map.put("LGPL-2.1", "LGPL-2.1-only");
    map.put("LGPL-2.1+", "LGPL-2.1-or-later");
    map.put("LGPL-3.0", "LGPL-3.0-only");
    map.put("LGPL-3.0+", "LGPL-3.0-or-later");
    map.put("AGPL-3.0", "AGPL-3.0-only");
    map.put("AGPL-3.0+", "AGPL-3.0-or-later");
    return map;
  }

  /**
   * 默认策略模板：宽松许可放行、强 copyleft 需审查、网络 copyleft 拒绝。
   *
   * <p>为什么 GPL 系是 REVIEW 而不是 DENY：GPL 能否用取决于分发方式与是否开源，
   * 是**法务判断**而不是工具能替用户拍的板；模板把"必须有人看"表达出来即可。
   * AGPL/SSPL 判 DENY 是因为它们在"仅提供网络服务"这种最普遍的场景下也触发开源义务，
   * 与绝大多数组织的实际口径冲突。
   */
  private static final List<DefaultRule> DEFAULT_TEMPLATE =
      List.of(
          new DefaultRule("MIT", LicenseAction.ALLOW, "保留版权与许可证文本"),
          new DefaultRule("Apache-2.0", LicenseAction.ALLOW, "保留 NOTICE 文件与许可证文本，注意专利授权条款"),
          new DefaultRule("BSD-2-Clause", LicenseAction.ALLOW, "保留版权与许可证文本"),
          new DefaultRule("BSD-3-Clause", LicenseAction.ALLOW, "保留版权与许可证文本，不得以作者名义背书"),
          new DefaultRule("ISC", LicenseAction.ALLOW, "保留版权与许可证文本"),
          new DefaultRule("MPL-2.0", LicenseAction.ALLOW, "文件级 copyleft：被修改的 MPL 文件需以 MPL 开源"),
          new DefaultRule(
              "LGPL-2.1-only",
              LicenseAction.REVIEW,
              "弱 copyleft：修改库本身或以静态方式链接时需开源相关部分"),
          new DefaultRule(
              "LGPL-3.0-only",
              LicenseAction.REVIEW,
              "弱 copyleft：修改库本身或以静态方式链接时需开源相关部分，另含专利与安装信息条款"),
          new DefaultRule(
              "GPL-2.0-only",
              LicenseAction.REVIEW,
              "强 copyleft：分发衍生作品须整体以 GPL-2.0 开源并提供源码"),
          new DefaultRule(
              "GPL-3.0-only",
              LicenseAction.REVIEW,
              "强 copyleft：分发衍生作品须整体以 GPL-3.0 开源，另受专利与反 Tivoization 条款约束"),
          new DefaultRule(
              "AGPL-3.0-only",
              LicenseAction.DENY,
              "网络 copyleft：以网络提供服务即触发义务，须向使用者提供完整对应源码"),
          new DefaultRule("SSPL-1.0", LicenseAction.DENY, "要求把用于提供服务的整套软件以 SSPL 开源，含运维工具链"),
          new DefaultRule("BUSL-1.1", LicenseAction.REVIEW, "有商用时间/用途限制，须确认许可到期日与授权范围"),
          new DefaultRule("EPL-2.0", LicenseAction.REVIEW, "弱 copyleft：分发被修改的部分须以 EPL 开源"),
          new DefaultRule("CDDL-1.0", LicenseAction.REVIEW, "文件级 copyleft：修改过的 CDDL 文件需以 CDDL 开源"),
          new DefaultRule(
              LicenseExpression.FALLBACK_LICENSE_ID,
              LicenseAction.REVIEW,
              "未在策略中声明的许可证一律人工审查（默认放行等于静默豁免）"));

  private record DefaultRule(String licenseId, LicenseAction action, String obligation) {}

  /** 策略行。 */
  public record PolicyRow(
      String licenseId, LicenseAction action, String obligation, String note, String updatedBy) {}

  /** 判定行（页面/附录/接口共用的唯一口径）。 */
  public record EvaluationRow(
      Long assetId,
      String name,
      String version,
      String ecosystem,
      String purl,
      String license,
      LicenseAction action,
      String matchedRule,
      String obligation,
      String reason) {}

  // ── 策略配置（仅管理员） ────────────────────────────────────

  /** 列举当前租户的许可证策略。 */
  public List<PolicyRow> listPolicies() {
    AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    return jdbcTemplate.query(
        """
        SELECT license_id, action, obligation, note, updated_by
        FROM license_policy WHERE tenant_id = ?
        ORDER BY (license_id = '*') DESC, license_id ASC
        """,
        LicensePolicyService::mapPolicy,
        tenantId);
  }

  /**
   * 新增或覆盖一条策略。
   *
   * @throws IllegalArgumentException 许可证 ID 为空、动作非法
   */
  @Transactional
  public PolicyRow upsertPolicy(String licenseId, String action, String obligation, String note) {
    var actor = AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    String id = normalizeLicenseId(licenseId);
    LicenseAction parsed = LicenseAction.parse(action);
    if (parsed == null) {
      throw new IllegalArgumentException("动作必须是 ALLOW / DENY / REVIEW 之一: " + action);
    }
    // 为什么强制 DENY 必须有义务说明：没有理由的拒绝用户无法申诉，也无法整改
    if (parsed == LicenseAction.DENY && (obligation == null || obligation.isBlank())) {
      throw new IllegalArgumentException("DENY 必须填写义务/理由，否则拒绝不可解释");
    }
    jdbcTemplate.update(
        """
        INSERT INTO license_policy (tenant_id, license_id, action, obligation, note, updated_by)
        VALUES (?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE action = VALUES(action), obligation = VALUES(obligation),
                                note = VALUES(note), updated_by = VALUES(updated_by)
        """,
        tenantId, id, parsed.name(), blankToNull(obligation), blankToNull(note), actor.username());
    auditService.record(
        actor.username(),
        "LICENSE_POLICY_UPSERT",
        "license_policy",
        id,
        Map.of("action", parsed.name()));
    return new PolicyRow(id, parsed, blankToNull(obligation), blankToNull(note), actor.username());
  }

  /** 删除一条策略。 */
  @Transactional
  public void deletePolicy(String licenseId) {
    var actor = AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    String id = normalizeLicenseId(licenseId);
    int deleted =
        jdbcTemplate.update(
            "DELETE FROM license_policy WHERE tenant_id = ? AND license_id = ?", tenantId, id);
    if (deleted == 0) {
      throw new IllegalArgumentException("策略不存在: " + id);
    }
    auditService.record(
        actor.username(), "LICENSE_POLICY_DELETE", "license_policy", id, Map.of());
  }

  /**
   * 导入默认模板。
   *
   * <p>只补**缺失**的许可证条目，不覆盖用户已配置的规则：模板是起点，不应该是覆盖用户决定的锤子。
   *
   * @return 新增条数
   */
  @Transactional
  public int applyDefaultTemplate() {
    var actor = AdminGuard.requireAdmin();
    Long tenantId = tenantScope.requireTenantId();
    List<String> existing =
        jdbcTemplate.queryForList(
            "SELECT license_id FROM license_policy WHERE tenant_id = ?", String.class, tenantId);
    List<String> existingLower = new ArrayList<>();
    for (String id : existing) {
      existingLower.add(id.toLowerCase(Locale.ROOT));
    }
    int inserted = 0;
    for (DefaultRule rule : DEFAULT_TEMPLATE) {
      if (existingLower.contains(rule.licenseId().toLowerCase(Locale.ROOT))) {
        continue;
      }
      jdbcTemplate.update(
          """
          INSERT INTO license_policy (tenant_id, license_id, action, obligation, updated_by)
          VALUES (?, ?, ?, ?, ?)
          """,
          tenantId, rule.licenseId(), rule.action().name(), rule.obligation(), actor.username());
      inserted++;
    }
    auditService.record(
        actor.username(),
        "LICENSE_POLICY_TEMPLATE",
        "license_policy",
        "-",
        Map.of("inserted", inserted));
    return inserted;
  }

  // ── 判定 ────────────────────────────────────────────────────

  /**
   * 对项目（或整租户）的组件做许可证策略判定。
   *
   * @param projectId 项目 ID；为 {@code null} 表示当前租户全量
   */
  @Transactional(readOnly = true)
  public Map<String, Object> evaluate(Long projectId) {
    Long tenantId = tenantScope.requireTenantId();
    if (projectId != null) {
      assertProjectInTenant(projectId, tenantId);
    }

    List<PolicyRow> policies = loadPolicies(tenantId);
    Map<String, PolicyRow> byId = new LinkedHashMap<>();
    for (PolicyRow policy : policies) {
      byId.put(policy.licenseId().toLowerCase(Locale.ROOT), policy);
    }
    PolicyRow fallback = byId.get(LicenseExpression.FALLBACK_LICENSE_ID);

    Long sessionCustomerId = TenantContext.customerId();
    String projectFilter = sessionCustomerId == null
        ? "tenant_id = ?"
        : "tenant_id = ? AND customer_id = ?";
    List<Object> assetParams = new ArrayList<>();
    String assetSql;
    if (projectId == null) {
      assetSql = "SELECT a.id, a.name, a.version, a.ecosystem, a.purl, a.license "
          + "FROM asset a WHERE a.project_id IN (SELECT id FROM project WHERE " + projectFilter + ") "
          + "ORDER BY a.name ASC";
      assetParams.add(tenantId);
      if (sessionCustomerId != null) {
        assetParams.add(sessionCustomerId);
      }
    } else {
      assetSql = "SELECT a.id, a.name, a.version, a.ecosystem, a.purl, a.license "
          + "FROM asset a WHERE a.project_id = ? AND a.project_id IN "
          + "(SELECT id FROM project WHERE " + projectFilter + ") ORDER BY a.name ASC";
      assetParams.add(projectId);
      assetParams.add(tenantId);
      if (sessionCustomerId != null) {
        assetParams.add(sessionCustomerId);
      }
    }
    List<Map<String, Object>> assets = jdbcTemplate.queryForList(assetSql, assetParams.toArray());

    List<EvaluationRow> rows = new ArrayList<>();
    int undeclared = 0;
    for (Map<String, Object> asset : assets) {
      String license = stringOr(asset.get("license"));
      EvaluationRow row = evaluateOne(asset, license, byId);
      if (LicenseAction.REVIEW == row.action() && license.isBlank()) {
        undeclared++;
      }
      rows.add(row);
    }

    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("total", rows.size());
    summary.put("allow", count(rows, LicenseAction.ALLOW));
    summary.put("review", count(rows, LicenseAction.REVIEW));
    summary.put("deny", count(rows, LicenseAction.DENY));
    summary.put("undeclared", undeclared);
    summary.put("policyCount", policies.size());
    summary.put("hasFallback", fallback != null);

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("projectId", projectId);
    result.put("evaluatedAt", Instant.now().toString());
    result.put("summary", summary);
    result.put("components", rows.stream().map(LicensePolicyService::toMap).toList());
    result.put("notice", buildNotice(policies, fallback, undeclared));
    return result;
  }

  /**
   * 单个组件的判定。
   *
   * <p>顺序：未声明许可证 → REVIEW（不猜）；否则解析表达式（支持 OR/AND/WITH）→ 逐许可证查策略。
   */
  static EvaluationRow evaluateOne(
      Map<String, Object> asset, String license, Map<String, PolicyRow> byId) {
    Long assetId = asset.get("id") == null ? null : ((Number) asset.get("id")).longValue();
    String name = stringOr(asset.get("name"));
    String version = stringOr(asset.get("version"));

    if (license.isBlank()) {
      PolicyRow matched = byId.get(LicenseExpression.FALLBACK_LICENSE_ID);
      return new EvaluationRow(
          assetId,
          name,
          version,
          stringOr(asset.get("ecosystem")),
          stringOr(asset.get("purl")),
          license,
          LicenseAction.REVIEW,
          matched == null ? "" : matched.licenseId(),
          matched == null ? "" : stringOr(matched.obligation()),
          "组件未声明许可证：按需审查处理（不猜许可证，也不当作无许可证）");
    }

    LicenseExpression expression = LicenseExpression.parse(license);
    if (!expression.isValid()) {
      return new EvaluationRow(
          assetId,
          name,
          version,
          stringOr(asset.get("ecosystem")),
          stringOr(asset.get("purl")),
          license,
          LicenseAction.REVIEW,
          "",
          "",
          "许可证表达式无法可靠解析：" + expression.invalidReason() + "，按需审查处理");
    }

    Map<String, Match> matches = new LinkedHashMap<>();
    for (String licenseId : expression.licenseIds()) {
      matches.put(licenseId, match(licenseId, byId));
    }
    LicenseExpression.Decision decision = expression.decide(id -> matches.get(id).action());
    Match deciding = matches.getOrDefault(decision.decidingLicenseId(), matches.values().iterator().next());

    String reason = decision.note();
    if (!deciding.matchedRule().isEmpty()) {
      reason += "；命中规则 " + deciding.matchedRule();
    } else {
      reason += "；无匹配规则且未配置兜底规则 → 需审查";
    }
    return new EvaluationRow(
        assetId,
        name,
        version,
        stringOr(asset.get("ecosystem")),
        stringOr(asset.get("purl")),
        license,
        decision.action(),
        deciding.matchedRule(),
        deciding.obligation(),
        reason);
  }

  /** 单个许可证 ID 的策略匹配：精确 → 废弃简写归一 → 兜底。 */
  static Match match(String licenseId, Map<String, PolicyRow> byId) {
    PolicyRow exact = byId.get(licenseId.toLowerCase(Locale.ROOT));
    if (exact != null) {
      return new Match(exact.action(), exact.licenseId(), stringOr(exact.obligation()));
    }
    String alias = LEGACY_ALIASES.get(licenseId);
    if (alias != null) {
      PolicyRow aliased = byId.get(alias.toLowerCase(Locale.ROOT));
      if (aliased != null) {
        return new Match(
            aliased.action(), aliased.licenseId() + "（由 " + licenseId + " 归一化）", stringOr(aliased.obligation()));
      }
    }
    PolicyRow fallback = byId.get(LicenseExpression.FALLBACK_LICENSE_ID);
    if (fallback != null) {
      return new Match(fallback.action(), fallback.licenseId(), stringOr(fallback.obligation()));
    }
    // 连兜底都没有：只能 REVIEW，绝不能因为"没规则"就放行
    return new Match(LicenseAction.REVIEW, "", "");
  }

  /** 单许可证匹配结果；包级可见以便单测锁口径（不对外暴露）。 */
  record Match(LicenseAction action, String matchedRule, String obligation) {}

  private List<PolicyRow> loadPolicies(Long tenantId) {
    return jdbcTemplate.query(
        """
        SELECT license_id, action, obligation, note, updated_by
        FROM license_policy WHERE tenant_id = ?
        """,
        LicensePolicyService::mapPolicy,
        tenantId);
  }

  /**
   * 生成「许可证义务与结论」附录（HTML，仅管理员）。
   *
   * <p>只读：附录是当前策略下判定的快照，不产生任何状态。
   */
  @Transactional(readOnly = true)
  public Map<String, Object> appendix(Long projectId) {
    var actor = AdminGuard.requireAdmin();
    Map<String, Object> evaluation = evaluate(projectId);
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("fileName", LicenseObligationAppendix.fileName());
    result.put(
        "html",
        LicenseObligationAppendix.render(
            evaluation, projectId == null ? "" : projectName(projectId), actor.username()));
    result.put("summary", evaluation.get("summary"));
    return result;
  }

  private String projectName(Long projectId) {
    List<String> names =
        jdbcTemplate.queryForList("SELECT name FROM project WHERE id = ?", String.class, projectId);
    return names.isEmpty() || names.get(0) == null ? "" : names.get(0);
  }

  static String buildNotice(List<PolicyRow> policies, PolicyRow fallback, int undeclared) {
    List<String> parts = new ArrayList<>();
    if (policies.isEmpty()) {
      parts.add(
          "当前租户尚未配置任何许可证策略，因此所有组件均为「需审查」——这不是通过；"
              + "请先在系统设置中配置策略或导入默认模板");
    } else if (fallback == null) {
      parts.add("未配置兜底规则（*），未命中策略的许可证将一律判为「需审查」");
    }
    if (undeclared > 0) {
      parts.add(undeclared + " 个组件未声明许可证，已按「需审查」处理");
    }
    if (policies.stream().noneMatch(p -> LicenseAction.DENY == p.action())) {
      parts.add("当前策略没有任何 DENY 规则：拒绝类结论只能来自你显式配置的规则");
    }
    return String.join("；", parts);
  }

  private void assertProjectInTenant(Long projectId, Long tenantId) {
    Long sessionCustomerId = TenantContext.customerId();
    Integer count = sessionCustomerId == null
        ? jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
            Integer.class, projectId, tenantId)
        : jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
            Integer.class, projectId, tenantId, sessionCustomerId);
    if (count == null || count == 0) {
      throw new ForbiddenException("项目不属于当前租户/客户，拒绝访问: " + projectId);
    }
  }

  private static int count(List<EvaluationRow> rows, LicenseAction action) {
    return (int) rows.stream().filter(row -> action == row.action()).count();
  }

  private static Map<String, Object> toMap(EvaluationRow row) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("assetId", row.assetId());
    map.put("name", row.name());
    map.put("version", row.version());
    map.put("ecosystem", row.ecosystem());
    map.put("purl", row.purl());
    map.put("license", row.license());
    map.put("action", row.action().name());
    map.put("matchedRule", row.matchedRule());
    map.put("obligation", row.obligation());
    map.put("reason", row.reason());
    return map;
  }

  private static PolicyRow mapPolicy(ResultSet rs, int rowNum) throws SQLException {
    LicenseAction action = LicenseAction.parse(rs.getString("action"));
    return new PolicyRow(
        rs.getString("license_id"),
        action == null ? LicenseAction.REVIEW : action,
        rs.getString("obligation"),
        rs.getString("note"),
        rs.getString("updated_by"));
  }

  /** 许可证 ID 规范化：去空白、空则报错；{@code *} 保留为兜底。 */
  private static String normalizeLicenseId(String licenseId) {
    if (licenseId == null || licenseId.isBlank()) {
      throw new IllegalArgumentException("许可证 ID 不能为空");
    }
    return licenseId.trim();
  }

  private static String stringOr(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  private static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value.trim();
  }
}