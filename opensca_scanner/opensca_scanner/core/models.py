"""Pydantic 数据模型定义。

包含扫描请求、组件、漏洞、评分、报告等核心数据模型。
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """扫描请求参数模型。"""

    project_path: str
    config_path: str | None = None
    output_formats: list[str] = ["html", "json"]
    enable_cn_vuln: bool = True
    enable_malicious_check: bool = True
    enable_source_risk: bool = True
    enable_version_policy: bool = True
    enable_license_check: bool = True


class Component(BaseModel):
    """第三方组件信息。"""

    name: str
    vendor: str = ""
    version: str
    language: str = ""
    paths: list[str] = []
    purl: str = ""
    license_name: str = ""
    license_spdx_id: str = ""
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class Vulnerability(BaseModel):
    """漏洞信息。

    支持 OpenSCA 原生漏洞、国内漏洞库（CNNVD/CNVD）、以及自定义规则发现的漏洞。
    """

    id: str
    cve_id: str = ""
    cnnvd_id: str = ""
    cnvd_id: str = ""
    name: str = ""
    description: str = ""
    suggestion: str = ""
    attack_type: str = ""
    release_date: str = ""
    security_level_id: int = 0
    exploit_level_id: int = 0
    source: str = "opensca"  # "opensca" | "cn_vuln" | "malicious" | "source_risk" | "version_policy" | "license"
    component_name: str = ""
    affected_version: str = ""


class OpenSCAResult(BaseModel):
    """OpenSCA CLI 原始输出解析后的结构化结果。"""

    tool_name: str = ""
    tool_version: str = ""
    scan_time: datetime | None = None
    components: list[Component] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    raw_json: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """规则检测发现项。"""

    rule_id: str
    rule_name: str
    category: str  # "malicious" | "source_risk" | "version_policy" | "license" | "vulnerability"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    description: str
    recommendation: str = ""
    extra_data: dict[str, Any] = Field(default_factory=dict)
    component_name: str = ""
    component_version: str = ""
    status: str = "open"  # 漏洞状态: open | in_review | confirmed | closed | false_positive


class EnhancedComponent(BaseModel):
    """增强后的组件信息，包含匹配的漏洞、规则发现和风险评分。"""

    component: Component
    matched_vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "unknown"
    # G-05：精确版本升级建议（{strategy,current_version,suggested_version,same_major,reason,cves}）。
    # 无匹配漏洞或无法推导时为空 dict —— 消费方按“无建议”处理，不造假建议。
    suggested_fix: dict[str, Any] = Field(default_factory=dict)


class DimensionScores(BaseModel):
    """七维风险分（雷达图各维度**独立**评分，0-100，越高越危险）。

    口径说明（问题清单第 6 项）：
    - 这些维度分是**并列的观测维度，不可相加**，雷达图直接展示原始分；
    - 项目综合分不由维度分加权求和得出，而是按组件口径计算
      （见 ``core/scoring/calculator.py::calculate_project_score``）；
    - ``exploit_difficulty`` 表示"利用优先级"（KEV > EPSS > 严重程度回退），
      此前恒为 0，现在会随情报数据变化；无情报时按 severity 估算，不伪造数据。
    """

    vulnerability_density: float = 0.0
    exploit_difficulty: float = 0.0
    license_risk: float = 0.0
    source_risk: float = 0.0
    version_policy: float = 0.0
    malicious_risk: float = 0.0
    deprecated: float = 0.0


class Report(BaseModel):
    """完整评估报告。"""

    project_name: str
    scan_time: datetime
    engine_version: str = "1.0.0"
    total_components: int = 0
    vulnerable_components: int = 0
    overall_score: float = 0.0
    overall_level: str = "unknown"
    # G-16：评价结论（pass|warn|block，含阈值与依据）—— CI 门禁/验收单据直接消费
    verdict: dict[str, Any] = Field(default_factory=dict)
    # G-15：合规框架条款覆盖映射（nist-ssdf / eu-cra / gb-djbh2）
    compliance_mapping: dict[str, Any] = Field(default_factory=dict)
    dimension_scores: DimensionScores = Field(default_factory=DimensionScores)
    enhanced_components: list[EnhancedComponent] = Field(default_factory=list)
    all_findings: list[Finding] = Field(default_factory=list)
    sbom_entries: list[dict[str, Any]] = Field(default_factory=list)
    tool_name: str = ""
    tool_version: str = ""
    executive_summary: dict[str, Any] | None = Field(
        default=None,
        description="执行摘要，包含 summary/top_risks/recommendations",
    )
    compliance_results: list[dict[str, Any]] | None = Field(
        default=None,
        description="等保合规检查结果",
    )
    detector_status: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "各检测器的启用/可用状态与命中数（AI 恶意包、恶意包黑名单等）："
            "未启用/不可用带 reason 与探针证据，hits 为本次命中数。"
            "为什么要它：未启用、不可用、已启用但零命中在界面上都是「0 条」，必须能区分，"
            "否则用户会把「没查」读成「没问题」。"
        ),
    )
    engine_coverage: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            "引擎阶段运行覆盖（复测有效性门禁，P0-3）：每项 "
            "{stage, ran, findings, error}。ran=False 时 error 给出未运行原因"
            "（未启用/引擎不可用/前置条件不满足/扫描或合并异常）。"
            "为什么需要：复测只凭「新扫描是否再现该 finding」判定了已修复，"
            "若产出基线 finding 的引擎本次根本没跑，finding 消失会被误判成已修复。"
        ),
    )
