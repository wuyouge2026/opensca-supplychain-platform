package com.opensca.api.checklist;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Map;

/**
 * 检查表评估用的「技术事实快照」。
 *
 * <p><b>这是 Java 侧与扫描服务侧之间冻结的契约</b>（设计文档 §D.8 的 IO #1）：
 * 字段名与 {@code opensca_scanner.core.checklist.models.Facts} 一一对应，
 * JSON 键必须是 <b>snake_case</b>（扫描服务用 {@code facts_from_dict} 直接吃下这个 JSON）。
 * 改字段名 = 改契约，必须同时改 Python 侧并跑 {@code test_事实_序列化往返} 与
 * {@code test_事实_未知字段忽略不炸}。
 *
 * <p>三条口径不变量（与 Python 侧同源，见 {@code models.py} 的模块注释）：
 * <ul>
 *   <li><b>「取不到」不等于「查了没有」</b>：手工确认项（{@code externalRegistryOnly} /
 *       {@code hasAlternativeAnalysis} / {@code auditReportPresent} /
 *       {@code configBaselinePresent} / {@code containerRunsAsRoot}）平台查不到，
 *       保持 {@code null}（未确认）；<b>绝不默认 false</b>——默认成 false 等于替被评估方下结论；</li>
 *   <li>计数型字段一律在<b>项目范围</b>内取数，且先校验 {@code project.tenant_id} 归属，
 *       避免串项目（{@code /api/assets} 不过滤项目的历史问题就是这么来的）；</li>
 *   <li>代码类扫描（semgrep / secret）的 {@code component_name} 是文件路径而非组件，
 *       不计入 {@code componentsWithVulns}。</li>
 * </ul>
 *
 * @param findingsBySeverity 各严重级别发现数（键小写：critical/high/medium/low）
 * @param findingTotal 发现总数
 * @param fixVersionAvailable 有修复版本的发现数
 * @param componentsTotal 组件总数（按项目的组件集合口径）
 * @param componentsWithVulns 命中漏洞的组件数（仅组件类发现）
 * @param sbomCount SBOM 份数
 * @param topologyNodes 依赖拓扑节点数
 * @param topologyEdges 依赖拓扑边数
 * @param licenseTotal 参与许可证判定的组件数
 * @param licenseAllow 放行数
 * @param licenseReview 需人工审查数
 * @param licenseDeny 拒绝数
 * @param licenseUndeclared 未声明许可证数
 * @param assetCount 软件资产条数
 * @param sastFindings 静态分析（代码类）发现数
 * @param secretFindings 敏感信息泄露发现数
 * @param scansTotal 该项目扫描总次数
 * @param scansCompleted 该项目已完成扫描次数
 * @param eolComponents 已停止维护/断供的组件（平台查不到，由评估人确认，默认空）
 * @param scanTaskId 本次评估绑定的扫描任务 ID（可空）
 * @param externalRegistryOnly 是否仅从内部资产库引用（{@code null} = 未确认）
 * @param hasAlternativeAnalysis 是否做过替代品/断供分析（{@code null} = 未确认）
 * @param auditReportPresent 是否提供源代码审计报告（{@code null} = 未确认）
 * @param configBaselinePresent 是否提供安全配置基线（{@code null} = 未确认）
 * @param containerRunsAsRoot 容器是否以 root 运行（{@code null} = 未确认）
 */
public record ChecklistFacts(
    @JsonProperty("findings_by_severity") Map<String, Integer> findingsBySeverity,
    @JsonProperty("finding_total") int findingTotal,
    @JsonProperty("fix_version_available") int fixVersionAvailable,
    @JsonProperty("components_total") int componentsTotal,
    @JsonProperty("components_with_vulns") int componentsWithVulns,
    @JsonProperty("sbom_count") int sbomCount,
    @JsonProperty("topology_nodes") int topologyNodes,
    @JsonProperty("topology_edges") int topologyEdges,
    @JsonProperty("license_total") int licenseTotal,
    @JsonProperty("license_allow") int licenseAllow,
    @JsonProperty("license_review") int licenseReview,
    @JsonProperty("license_deny") int licenseDeny,
    @JsonProperty("license_undeclared") int licenseUndeclared,
    @JsonProperty("asset_count") int assetCount,
    @JsonProperty("sast_findings") int sastFindings,
    @JsonProperty("secret_findings") int secretFindings,
    @JsonProperty("scans_total") int scansTotal,
    @JsonProperty("scans_completed") int scansCompleted,
    @JsonProperty("eol_components") List<String> eolComponents,
    @JsonProperty("scan_task_id") Long scanTaskId,
    @JsonProperty("external_registry_only") Boolean externalRegistryOnly,
    @JsonProperty("has_alternative_analysis") Boolean hasAlternativeAnalysis,
    @JsonProperty("audit_report_present") Boolean auditReportPresent,
    @JsonProperty("config_baseline_present") Boolean configBaselinePresent,
    @JsonProperty("container_runs_as_root") Boolean containerRunsAsRoot) {

  /** 中危及以上发现数（critical + high + medium），与 Python 侧 {@code Facts.aboveMedium} 同口径。 */
  public int aboveMedium() {
    return severity("critical") + severity("high") + severity("medium");
  }

  /** 某一严重级别的发现数（缺失按 0）。 */
  public int severity(String level) {
    if (findingsBySeverity == null || level == null) {
      return 0;
    }
    Integer value = findingsBySeverity.get(level.toLowerCase());
    return value == null ? 0 : value;
  }

  /** 是否已有可用的扫描数据（与 Python 侧 {@code _scanned} 同判据）。 */
  public boolean scanned() {
    return scansCompleted > 0 || componentsTotal > 0;
  }
}
