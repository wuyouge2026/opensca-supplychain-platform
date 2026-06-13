"""FastAPI 请求/响应 Schema 定义。"""

from pydantic import BaseModel


class ScanRequest(BaseModel):
    """扫描请求。"""
    project_path: str
    formats: list[str] = ["json"]
    output_dir: str = "./output"
    cli_path: str = ""
    enable_cn_vuln: bool = True
    enable_malicious: bool = True
    enable_source_risk: bool = True
    enable_version_policy: bool = True
    enable_license_check: bool = True
    enable_ai: bool = False
    ai_model_path: str = ""
    ai_threshold: float = 0.8
    custom_rules_path: str = ""
    cn_vuln_db: str = ""


class ScanResponse(BaseModel):
    """扫描提交响应。"""
    scan_id: str
    status: str
    message: str = ""
    detail: str = ""


class ScanResultResponse(BaseModel):
    """扫描结果。"""
    scan_id: str
    status: str
    project_name: str = ""
    overall_score: float = 0.0
    overall_level: str = ""
    total_components: int = 0
    total_findings: int = 0
    report_paths: list[str] = []
    error: str | None = None


class HealthResponse(BaseModel):
    """健康检查响应。"""
    status: str = "ok"
    version: str = ""
