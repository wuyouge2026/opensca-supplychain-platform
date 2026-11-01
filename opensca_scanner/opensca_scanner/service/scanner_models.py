"""Internal scanner service schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScannerCapabilitiesResponse(BaseModel):
    name: str = "opensca-scanner"
    version: str = ""
    supports_minio: bool = True
    supports_local_artifacts: bool = True
    # 运行时引擎可用性：页面用它在“状态”列上做运行时推导，避免手写 ready 与实际走 mock 对不上。
    # 元素形如 {name, path, present, real, sizeBytes}（real=false 表示占位 shim / 非真实二进制）。
    engines: list[dict] = Field(default_factory=list)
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
    # 二选一的输入来源：MinIO 制品 key（平台上传）或代码仓库（CI/PR 触发）。
    # 为什么允许“按仓库扫描”：CI 触发时平台没有上传制品，但扫描结果必须回流到平台，
    # 才能进风险中心/报告/门禁，并让“升级 PR → 自动复测”闭环成立（见 docs/decisions 决定 6）。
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
    anonymize_paths: bool = False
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
    # G-14：IaC/镜像配置合规（trivy config）开关
    enable_misconfig_check: bool = False
    # G-17：扫描范围（all | direct_only）与生态白名单
    scan_scope: str = "all"
    scope_ecosystems: list[str] = Field(default_factory=list)
    # R-08a：VEX 文档（CycloneDX-VEX/OpenVEX JSON 内联字符串）——发现自动 triage
    vex_document: str = ""
    # R-07：ScanCode CLI 路径（许可证深度：版权声明/非标识别；缺省走 SCANNER_SCANCODE_PATH）
    scancode_path: str = ""
    zizmor_path: str = ""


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
    error: str = ""
    result_object_key: str = ""
    report_object_keys: list[str] = Field(default_factory=list)
    summary: dict = Field(default_factory=dict)
