"""FastAPI 请求/响应 Schema 定义。"""

from typing import Any

from pydantic import BaseModel, Field, field_validator

from opensca_scanner.core.engine_selection import validate_enabled_engines


class ProjectMetadata(BaseModel):
    """评估项目元数据。"""

    project_id: str = ""
    project_name: str = ""
    customer_name: str = ""
    owner: str = ""
    tags: list[str] = Field(default_factory=list)
    description: str = ""


class ScanRequest(BaseModel):
    """扫描请求。"""

    project_path: str
    formats: list[str] = Field(default_factory=lambda: ["json"])
    output_dir: str = "./output"
    cli_path: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    project_id: str = ""
    project_name: str = ""
    customer_name: str = ""
    owner: str = ""
    tags: list[str] = Field(default_factory=list)
    enable_cn_vuln: bool = True
    enable_malicious: bool = True
    enable_source_risk: bool = True
    enable_version_policy: bool = True
    enable_license_check: bool = True
    trivy_path: str = ""
    trivy_scan_type: str = "fs"
    semgrep_path: str = ""
    semgrep_config: str = "auto"
    depreach_path: str = ""
    osvscanner_path: str = ""
    jelly_path: str = ""
    jelly_vulns_path: str = ""
    enable_ai: bool = False
    ai_model_path: str = ""
    ai_threshold: float = 0.8
    enable_llm: bool = False
    llm_api_key: str = ""
    llm_endpoint: str = "https://api.deepseek.com/v1/chat/completions"
    sbom_sign_key: str = ""
    custom_rules_path: str = ""
    cn_vuln_db: str = ""
    report_template: str = "default"
    # 数据外发防护（2026-12-16）：默认开启路径匿名化——默认 LLM endpoint 是外部
    # 服务，客户源码路径/文件名不得默认外发；显式传 False 可关闭（接受外发风险）。
    anonymize_paths: bool = True
    audit_log: str = ""
    dedup_strategy: str = "standard"
    enable_summary: bool = False
    enable_compliance: bool = False
    enable_container_check: bool = False
    enable_lifecycle_check: bool = False
    enable_activity_check: bool = False
    dast_url: str = ""
    dast_path: str = ""
    enable_iast: bool = False
    iast_path: str = ""
    iast_report_path: str = ""
    enable_fuzzing: bool = False
    fuzzing_path: str = ""
    fuzzing_corpus_path: str = ""
    enable_secret_scan: bool = False
    enable_provenance_check: bool = False
    enable_code_clone: bool = False
    fingerprint_db_path: str = ""
    enable_cicd_check: bool = False
    zizmor_path: str = ""
    # VEX 文档（G-09/R-08a）：JSON 字符串或文件路径；留空不做 VEX 消费
    vex_document: str = ""
    # IaC/镜像配置扫描（trivy config）；默认关闭，需 --trivy-path 配合
    enable_misconfig_check: bool = False
    # 扫描引擎可勾选（2026-12-14）：缺省 None = 所有引擎按现有逻辑跑（零行为变化，
    # 老调用方无需改）；非空列表 = 只跑列表内的引擎；[] 与未知引擎名在解析请求时拒绝。
    enabled_engines: list[str] | None = None

    @field_validator("enabled_engines")
    @classmethod
    def _validate_enabled_engines(cls, value: list[str] | None) -> list[str] | None:
        """校验并规范化引擎勾选（未知名/空数组 → 请求校验错误，文案列合法值）。"""
        return validate_enabled_engines(value)


class ScanResponse(BaseModel):
    """扫描提交响应。"""

    scan_id: str
    status: str
    message: str = ""
    detail: str = ""
    queue_position: int = 0


class ScanResultResponse(BaseModel):
    """扫描结果。"""

    scan_id: str
    status: str
    tenant_id: str = ""
    workspace_id: str = ""
    project_id: str = ""
    project_path: str = ""
    project_name: str = ""
    overall_score: float = 0.0
    overall_level: str = ""
    total_components: int = 0
    total_findings: int = 0
    report_paths: list[str] = Field(default_factory=list)
    error: str | None = None
    queued_at: str = ""
    started_at: str = ""
    completed_at: str = ""
    retry_count: int = 0
    parent_scan_id: str = ""


class HealthResponse(BaseModel):
    """健康检查响应。"""
    status: str = "ok"
    version: str = ""


# ─────────────────────────────────────────────
# 等保合规相关 Schema
# ─────────────────────────────────────────────

class ComplianceBaselineItem(BaseModel):
    """行业合规基线（仅元信息，不含控制项）。"""

    id: str
    name: str
    description: str = ""


class ComplianceControlItem(BaseModel):
    """等保控制项。"""

    id: str
    name: str
    description: str = ""
    evaluation_items: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    status: str = "未覆盖"  # 符合/部分符合/不符合/未覆盖
    severity: str = "中危"


class ComplianceCheckResponse(BaseModel):
    """等保合规检查响应。"""

    project_name: str = ""
    scan_id: str = ""
    controls: list[ComplianceControlItem] = Field(default_factory=list)
    compliant_count: int = 0
    partial_count: int = 0
    non_compliant_count: int = 0
    uncovered_count: int = 0
    total_count: int = 0
    overall_status: str = "未检查"


class ComplianceCheckFindingsRequest(BaseModel):
    """按调用方传入的 finding 列表执行合规检查（不读扫描服务内存结果库）。

    findings 为扫描器产出的原始 Finding 字典（JSONRenderer 形状或结果存储形状均可）。
    """

    findings: list[dict[str, Any]] = Field(default_factory=list)
    baseline: str = ""
    project_name: str = ""
    scan_id: str = ""


class FindingStatusUpdate(BaseModel):
    """风险发现状态更新请求。"""

    status: str
    comment: str = ""


class FindingReviewRequest(BaseModel):
    """人工复核记录请求。"""

    reviewer: str = ""
    decision: str = "confirmed"
    status: str = ""
    comment: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class FindingSignRequest(BaseModel):
    """电子签名请求。"""

    signer_name: str
    signer_password: str
    decision: str = "confirmed"
    status: str = ""
    comment: str = ""


class BulkFindingStatusUpdate(BaseModel):
    """批量风险状态更新请求。"""

    finding_ids: list[str] = Field(default_factory=list)
    status: str
    comment: str = ""


class TenantUpsertRequest(BaseModel):
    """租户建档/更新请求。"""

    tenant_id: str = ""
    name: str
    description: str = ""
    status: str = "active"
    metadata: dict[str, Any] = Field(default_factory=dict)


class WorkspaceUpsertRequest(BaseModel):
    """工作区建档/更新请求。"""

    workspace_id: str = ""
    tenant_id: str = ""
    name: str
    description: str = ""
    status: str = "active"
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProjectUpsertRequest(BaseModel):
    """项目建档/更新请求。"""

    project_id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    project_name: str
    customer_name: str = ""
    owner: str = ""
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    status: str = "active"
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProjectResponse(BaseModel):
    """评估项目响应。"""

    project_id: str
    tenant_id: str = ""
    workspace_id: str = ""
    project_name: str
    customer_name: str = ""
    owner: str = ""
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    status: str = "active"
    total_scans: int = 0
    total_assets: int = 0
    total_findings: int = 0
    last_scan_at: str = ""
    latest_score: float = 0.0
    latest_level: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""


class AssetUpsertRequest(BaseModel):
    """资产/组件建档请求。"""

    id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    name: str
    version: str = ""
    ecosystem: str = ""
    project: str = ""
    project_id: str = ""
    supplier_id: str = ""
    purl: str = ""
    license: str = ""
    license_spdx_id: str = ""
    score: float = 0.0
    level: str = "unknown"
    vulns: int = 0
    critical: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class SupplierUpsertRequest(BaseModel):
    """供应商建档/更新请求。"""

    supplier_id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    name: str
    contact: str = ""
    email: str = ""
    phone: str = ""
    qualification_status: str = "未评估"
    risk_level: str = "unknown"
    blacklist: bool = False
    components: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SBOMUploadRequest(BaseModel):
    """SBOM 上传归档请求。"""

    tenant_id: str = ""
    workspace_id: str = ""
    project_name: str
    project_id: str = ""
    scan_id: str = ""
    format: str = "cyclonedx"
    version: str = "1.5"
    source: str = "upload"
    sbom_data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProjectMemberRequest(BaseModel):
    """项目成员授权请求。"""

    username: str
    role: str = "viewer"
    permissions: list[str] = Field(default_factory=list)


class FindingRetestRequest(BaseModel):
    """风险复测记录请求。"""

    tester: str = ""
    result: str = "passed"
    status: str = "已复测"
    comment: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
