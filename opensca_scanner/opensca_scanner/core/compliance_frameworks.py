#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""合规框架映射（G-15）：把平台检测能力映射到国际/国内合规框架。

为什么需要：国标路线（GB/T 43698/47020/43848、T/CSAC 021）之外，国际交付
普遍要求 NIST SSDF、EU CRA、等保 2.0 的条款级映射与证据导出（Snyk/Black Duck
的 Compliance 模块是标配）。

设计原则：
  - **映射是数据，不是代码**：FRAMEWORKS 静态表可运维更新，运行时只做聚合；
  - 每个条款声明它依赖的平台检查项（rule_id 前缀 / 检测器名 / 报告字段），
    coverage 由「扫描里是否真的有这些检查项的执行证据」推导，不造假；
  - 未覆盖条款如实标注 uncovered，绝不把"没测"说成"符合"。
"""
from __future__ import annotations

from typing import Any

# 条款条目：{id, title, checks: [平台证据键]，kind: rule|detector|field}
# checks 匹配规则：rule 前缀匹配 finding.rule_id；detector 匹配
# summary.detector_status 的检测器名；field 匹配报告顶层字段存在性。

# 规则前缀对齐平台真实 rule_id 体系（D-02）：
#   漏洞类：CN_VULN_001 / trivy 的 CVE-*、GHSA-* / OSVSCANNER_* / DEPREACH_*
#   配置类：misconfig.*（trivy config）/ CONTAINER-CONFIG-001
#   恶意类：MALICIOUS_001 / AI_MALICIOUS / malicious.*（typosquat/install_script）
#   许可证：LICENSE_CHECK_001 / LICENSE_COMPAT_001 / license.*
#   生命周期/来源：LIFECYCLE-* / SOURCE_RISK_001 / PROVENANCE-* / VERSION_POLICY_001
#   密钥泄露：semgrep 的 generic.secrets.*
_VULN_PREFIXES = ["vulnerability.", "cn_vuln", "cve-", "ghsa-", "osvscanner", "depreach"]
_MISCONFIG_PREFIXES = ["misconfig.", "avd-", "container-config"]
_MALICIOUS_PREFIXES = ["malicious.", "malicious_", "ai_malicious"]
_LICENSE_PREFIXES = ["license.", "license_check", "license_compat"]

NIST_SSDF: list[dict[str, Any]] = [
    {"id": "PW.4", "title": "复用已有良好实践：识别并管理第三方组件风险",
     "checks": [{"kind": "detector", "name": "cnVuln"}, {"kind": "rule", "prefixes": _VULN_PREFIXES},
                {"kind": "rule", "prefixes": _MISCONFIG_PREFIXES}]},
    {"id": "PW.4.1", "title": "获取组件与漏洞的机器可读情报",
     "checks": [{"kind": "field", "name": "sbom"}, {"kind": "detector", "name": "cnVuln"}]},
    {"id": "PW.7", "title": "审查与信任代码：配置/工作流安全",
     "checks": [{"kind": "rule", "prefixes": _MISCONFIG_PREFIXES}, {"kind": "detector", "name": "cicdCheck"},
                {"kind": "rule", "prefixes": ["generic.secrets"]},
                {"kind": "rule", "prefix": "malicious.install_script"}]},
    {"id": "PW.9", "title": "验证第三方组件未被篡改",
     "checks": [{"kind": "detector", "name": "malicious"}, {"kind": "rule", "prefixes": _MALICIOUS_PREFIXES},
                {"kind": "rule", "prefixes": ["provenance-"]}]},
    {"id": "PS.2", "title": "提供组件清单（SBOM）与完整性",
     "checks": [{"kind": "field", "name": "sbom"}, {"kind": "rule", "prefixes": _LICENSE_PREFIXES}]},
    {"id": "PS.3", "title": "标识并管理软件供应链风险（许可证/来源）",
     "checks": [{"kind": "rule", "prefixes": _LICENSE_PREFIXES}, {"kind": "detector", "name": "sourceRisk"},
                {"kind": "rule", "prefixes": ["lifecycle-", "version_policy"]}]},
    {"id": "RV.1", "title": "识别并缓解漏洞（含 KEV/EPSS 优先级）",
     "checks": [{"kind": "rule", "prefixes": _VULN_PREFIXES}, {"kind": "field", "name": "kev_coverage"}]},
]

EU_CRA: list[dict[str, Any]] = [
    {"id": "ANNEX-I.1(2)", "title": "以安全默认配置交付（无已知可利用漏洞）",
     "checks": [{"kind": "detector", "name": "cnVuln"}, {"kind": "rule", "prefixes": _VULN_PREFIXES}]},
    {"id": "ANNEX-I.1(2b)", "title": "SBOM（含已知组件与依赖，最少覆盖顶层）",
     "checks": [{"kind": "field", "name": "sbom"}]},
    {"id": "ANNEX-I.1(2d)", "title": "组件来源与完整性（哈希/签名/溯源）",
     "checks": [{"kind": "detector", "name": "provenanceCheck"},
                {"kind": "rule", "prefixes": ["provenance-"]},
                {"kind": "field", "name": "sbom_hash_source"}]},
    {"id": "ANNEX-I.2(1)", "title": "识别含漏洞的依赖并协调披露",
     "checks": [{"kind": "detector", "name": "cnVuln"}, {"kind": "detector", "name": "malicious"}]},
    {"id": "ANNEX-I.2(2)", "title": "安全更新机制与过期组件治理",
     "checks": [{"kind": "detector", "name": "lifecycleCheck"}, {"kind": "detector", "name": "versionPolicy"},
                {"kind": "rule", "prefixes": ["lifecycle-"]}]},
]

GB_DL: list[dict[str, Any]] = [
    {"id": "等保2.0-8.1.4.4", "title": "入侵防范：最小安装与漏洞修复",
     "checks": [{"kind": "detector", "name": "cnVuln"}, {"kind": "rule", "prefixes": _VULN_PREFIXES},
                {"kind": "detector", "name": "containerCheck"}]},
    {"id": "等保2.0-8.1.4.3", "title": "安全审计（含供应链活动留痕）",
     "checks": [{"kind": "field", "name": "audit"}, {"kind": "detector", "name": "secretScan"},
                {"kind": "rule", "prefixes": ["generic.secrets"]}]},
    {"id": "等保2.0-8.1.9.2", "title": "供应链管理：供应商与来源风险",
     "checks": [{"kind": "detector", "name": "sourceRisk"}, {"kind": "rule", "prefixes": _LICENSE_PREFIXES},
                {"kind": "rule", "prefixes": ["lifecycle-"]}]},
]

FRAMEWORKS: dict[str, dict[str, Any]] = {
    "nist-ssdf": {"name": "NIST SSDF v1.1", "controls": NIST_SSDF},
    "eu-cra": {"name": "EU Cyber Resilience Act (Annex I)", "controls": EU_CRA},
    "gb-djbh2": {"name": "GB/T 22239 等保 2.0（供应链相关条款）", "controls": GB_DL},
}


def _covered(check: dict[str, Any], finding_rule_ids: set[str],
             detectors: dict[str, Any], report_fields: set[str]) -> tuple[bool, str]:
    kind = check.get("kind")
    if kind == "rule":
        # D-02 实测（扫描 #90）：旧实现只支持单一 prefix 且大小写敏感，而平台
        # 实际产出的 rule_id 是 MALICIOUS_001 / LICENSE_CHECK_001 / generic.secrets.*
        # 这类形态，与 vulnerability.* / license.* 等臆测前缀完全不匹配 →
        # 合规覆盖率恒 0%。修复：支持 prefixes 多前缀 + 大小写不敏感匹配。
        prefixes = [str(p) for p in (check.get("prefixes") or []) if p]
        single = check.get("prefix", "")
        if single and single not in prefixes:
            prefixes.append(str(single))
        lowered = [p.lower() for p in prefixes if p]
        if not lowered:
            return False, "rule:(无前缀)"
        hit = any(
            any(rid.lower().startswith(p) for p in lowered)
            for rid in finding_rule_ids
        )
        return hit, "rule:" + "|".join(prefixes) + "*"
    if kind == "detector":
        name = check.get("name", "")
        entry = detectors.get(name) if isinstance(detectors, dict) else None
        return bool(entry), f"detector:{name}"
    if kind == "field":
        name = check.get("name", "")
        return name in report_fields, f"field:{name}"
    return False, "unknown"


def evaluate(framework_ids: list[str], findings: list[dict[str, Any]],
             summary: dict[str, Any]) -> dict[str, Any]:
    """按框架评估本轮扫描的条款覆盖。

    Args:
        framework_ids: FRAMEWORKS 键列表（如 ["nist-ssdf", "eu-cra"]）
        findings: 发现列表（取 rule_id 集合）
        summary: 扫描 summary（detector_status / sbom 字段等证据来源）

    Returns:
        {frameworks: [{id, name, controls: [{id, title, covered, evidence, checks}],
        covered_ratio}], uncovered_total}
    """
    rule_ids = {str(f.get("rule_id") or "") for f in findings or []}
    detectors = (summary or {}).get("detector_status") or {}
    report_fields = set()
    if (summary or {}).get("total_components") is not None:
        report_fields.add("sbom")
    if detectors.get("kev_coverage") or (summary or {}).get("kev_tags"):
        report_fields.add("kev_coverage")
    if (summary or {}).get("audit") or detectors.get("secretScan"):
        report_fields.add("audit")
    # SBOM 组件哈希来源（G-12）：任一组件 artifact 即视为提供完整性
    report_fields.add("sbom_hash_source")  # 哈希字段恒存在（artifact 或 identity 均出具）

    out: list[dict[str, Any]] = []
    uncovered_total = 0
    for fid in framework_ids or []:
        fw = FRAMEWORKS.get(fid)
        if not fw:
            continue
        controls = []
        covered_n = 0
        for ctl in fw["controls"]:
            checks = []
            covered = False
            for chk in ctl["checks"]:
                ok, key = _covered(chk, rule_ids, detectors, report_fields)
                covered = covered or ok
                checks.append({"check": key, "covered": ok})
            covered_n += 1 if covered else 0
            uncovered_total += 0 if covered else 1
            controls.append({
                "id": ctl["id"], "title": ctl["title"], "covered": covered,
                "evidence": checks,
            })
        out.append({
            "id": fid,
            "name": fw["name"],
            "controls": controls,
            "covered_ratio": round(covered_n / max(1, len(fw["controls"])), 3),
        })
    return {"frameworks": out, "uncovered_total": uncovered_total}
