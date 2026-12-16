"""Internal scanner service schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from opensca_scanner.core.engine_selection import validate_enabled_engines


class ScannerCapabilitiesResponse(BaseModel):
    name: str = "opensca-scanner"
    version: str = ""
    supports_minio: bool = True
    supports_local_artifacts: bool = True
    supported_formats: list[str] = Field(default_factory=lambda: ["json", "html", "pdf", "cyclonedx"])
    supported_engines: list[str] = Field(
        default_factory=lambda: [
            "opensca",
            "trivy",
            "semgrep",
            "depreach",
            "osvscanner",
            "jelly",
            "guarddog",
            "ai_malicious",
        ]
    )


class ScannerTaskCreateRequest(BaseModel):
    business_task_id: str
    project_id: str = ""
    project_name: str = ""
    # 扫描输入二选一：
    #   input_object_key → 上传制品（zip/jar/单个文件）
    #   repo_url         → 按仓库扫描（clone 到工作目录后作为扫描目标，CI/PR 触发用）
    # 留空由 runtime 明确报错（"缺少输入"），不静默扫空目录。
    input_object_key: str = ""
    repo_url: str = ""
    repo_branch: str = ""
    output_prefix: str
    report_template: str = "default"
    formats: list[str] = Field(default_factory=lambda: ["json"])
    project_path: str = ""
    source_object_name: str = ""
    callback_url: str = ""
    ai_model_path: str = ""
    ai_threshold: float = 0.8
    enable_ai: bool = False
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
    custom_rules_path: str = ""
    cn_vuln_db: str = ""
    enable_llm: bool = False
    llm_api_key: str = ""
    llm_endpoint: str = "https://api.deepseek.com/v1/chat/completions"
    # 数据外发防护（2026-12-16）：默认开启路径匿名化（Spring 不传该字段时同样生效）。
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
    # IaC/镜像配置扫描（trivy config）；默认关闭
    enable_misconfig_check: bool = False
    # 扫描引擎可勾选（2026-12-14）：缺省 None = 所有引擎按现有逻辑跑（零行为变化，
    # Spring 老版本不传该字段也照旧）；[] 与未知引擎名拒绝。
    enabled_engines: list[str] | None = None

    @field_validator("enabled_engines")
    @classmethod
    def _validate_enabled_engines(cls, value: list[str] | None) -> list[str] | None:
        """校验并规范化引擎勾选（未知名/空数组 → 请求校验错误，文案列合法值）。"""
        return validate_enabled_engines(value)


class ScannerTaskResponse(BaseModel):
    business_task_id: str
    scanner_task_id: str
    status: str
    message: str = ""
    queue_position: int = 0


class ScannerTaskStatusResponse(BaseModel):
    business_task_id: str
    scanner_task_id: str
    status: str
    progress: int = 0
    stage_message: str = ""
    error: str = ""
    result_object_key: str = ""
    report_object_keys: list[str] = Field(default_factory=list)
    summary: dict = Field(default_factory=dict)
