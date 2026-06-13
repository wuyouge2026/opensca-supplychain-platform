"""FastAPI 应用入口。

提供 RESTful API 接口：
- GET  /health       — 健康检查
- POST /scan         — 提交扫描任务
- GET  /scan/{scan_id} — 查询扫描结果
"""

import json
import logging
import os
import threading
import uuid
from datetime import datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.service.auth import require_auth
from opensca_scanner.service.schemas import (
    HealthResponse,
    ScanRequest,
    ScanResponse,
    ScanResultResponse,
)

logger = logging.getLogger(__name__)

# 持久化文件路径
_SCAN_RESULTS_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "scan_results.json"
)

# 内存存储 + 线程安全锁
_scan_results: dict[str, dict[str, Any]] = {}
_scan_lock = threading.Lock()


def _load_results() -> dict[str, dict[str, Any]]:
    """从 JSON 文件加载历史扫描结果。

    Returns:
        扫描结果字典，文件不存在则返回空字典
    """
    if os.path.isfile(_SCAN_RESULTS_FILE):
        try:
            with open(_SCAN_RESULTS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            logger.warning(f"加载扫描结果文件失败: {e}")
    return {}


def _save_results() -> None:
    """将扫描结果持久化到 JSON 文件。"""
    try:
        with _scan_lock:
            # 只保留最近 100 条记录，避免文件过大
            data = dict(list(_scan_results.items())[-100:])
        with open(_SCAN_RESULTS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except (IOError, OSError) as e:
        logger.warning(f"保存扫描结果文件失败: {e}")


# 启动时加载历史结果
_scan_results = _load_results()

app = FastAPI(
    title="OpenSCA Scanner API",
    description="供应链安全评估引擎 REST API",
    version="2.0.0",
)


def _run_scan_task(
    scan_id: str,
    req: ScanRequest,
) -> None:
    """在后台线程中执行扫描。

    Args:
        scan_id: 扫描任务 ID
        req: 扫描请求参数
    """
    try:
        with _scan_lock:
            _scan_results[scan_id]["status"] = "running"

        engine = ScanEngine(
            cli_path=req.cli_path,
            mock=not bool(req.cli_path),
            db_demo_path="",
            config_path="",
            enable_cn_vuln=req.enable_cn_vuln,
            enable_malicious=req.enable_malicious,
            enable_source_risk=req.enable_source_risk,
            enable_version_policy=req.enable_version_policy,
            enable_license_check=req.enable_license_check,
            enable_ai=req.enable_ai,
            ai_model_path=req.ai_model_path,
            ai_threshold=req.ai_threshold,
            custom_rules_path=req.custom_rules_path,
            cn_vuln_db=req.cn_vuln_db,
        )

        report = engine.run(req.project_path, req.formats, req.output_dir)

        # 构建结果摘要
        with _scan_lock:
            _scan_results[scan_id].update({
                "status": "completed",
                "project_name": report.project_name,
                "overall_score": report.overall_score,
                "overall_level": report.overall_level,
                "total_components": report.total_components,
                "total_findings": len(report.all_findings),
                "report_paths": [
                    os.path.join(req.output_dir, f)
                    for f in os.listdir(req.output_dir)
                    if os.path.isfile(os.path.join(req.output_dir, f))
                ] if os.path.isdir(req.output_dir) else [],
                "completed_at": datetime.now().isoformat(),
            })
        _save_results()
    except Exception as e:
        logger.error(f"扫描失败 [{scan_id}]: {e}", exc_info=True)
        with _scan_lock:
            _scan_results[scan_id].update({
                "status": "failed",
                "error": str(e),
            })
        _save_results()


@app.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """健康检查端点（无需认证）。"""
    from opensca_scanner import __version__
    return HealthResponse(
        status="ok",
        version=__version__,
    )


# ─────────────────────────────────────────────
# 用户认证端点
# ─────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    token: str
    username: str
    role: str
    message: str


USER_DB = {
    "admin": {"password": "admin123", "role": "admin", "name": "管理员"},
    "user": {"password": "user123", "role": "user", "name": "普通用户"},
}


@app.post("/auth/login", response_model=LoginResponse)
def login(req: LoginRequest) -> LoginResponse:
    """用户登录，返回 JWT token。"""
    from opensca_scanner.service.auth import authenticate

    token = authenticate(req.username, req.password)
    if not token:
        raise HTTPException(
            status_code=401,
            detail="用户名或密码错误",
        )

    user = USER_DB.get(req.username, {})
    return LoginResponse(
        token=token,
        username=req.username,
        role=user.get("role", "user"),
        message="登录成功",
    )


@app.get("/auth/me")
def get_current_user_info(
    user: dict = Depends(require_auth),
) -> dict:
    """获取当前用户信息（需认证）。"""
    return {"username": user["username"], "role": user["role"], "name": user["name"]}


# ─────────────────────────────────────────────
# 扫描任务端点
# ─────────────────────────────────────────────


@app.post("/scan", response_model=ScanResponse)
def submit_scan(req: ScanRequest) -> ScanResponse:
    """提交扫描任务。

    异步执行扫描，返回 scan_id 用于后续查询结果。
    """
    scan_id = uuid.uuid4().hex[:12]
    with _scan_lock:
        _scan_results[scan_id] = {
            "scan_id": scan_id,
            "status": "pending",
            "created_at": datetime.now().isoformat(),
        }
    _save_results()

    # 后台线程执行扫描
    thread = threading.Thread(
        target=_run_scan_task,
        args=(scan_id, req),
        daemon=True,
    )
    thread.start()

    return ScanResponse(
        scan_id=scan_id,
        status="accepted",
        message=f"扫描任务已提交，scan_id: {scan_id}",
    )


@app.get("/scan/{scan_id}", response_model=ScanResultResponse)
def get_scan_result(scan_id: str) -> ScanResultResponse:
    """查询扫描结果。

    Args:
        scan_id: 扫描任务 ID

    Returns:
        扫描结果（进行中/已完成/失败）
    """
    with _scan_lock:
        result = _scan_results.get(scan_id)
    if not result:
        raise HTTPException(
            status_code=404,
            detail=f"扫描任务不存在: {scan_id}",
        )

    return ScanResultResponse(
        scan_id=result.get("scan_id", scan_id),
        status=result.get("status", "unknown"),
        project_name=result.get("project_name", ""),
        overall_score=result.get("overall_score", 0.0),
        overall_level=result.get("overall_level", ""),
        total_components=result.get("total_components", 0),
        total_findings=result.get("total_findings", 0),
        report_paths=result.get("report_paths", []),
        error=result.get("error"),
    )


@app.get("/scan", response_model=list[ScanResultResponse])
def list_scans() -> list[ScanResultResponse]:
    """列出所有扫描任务。"""
    return [
        ScanResultResponse(
            scan_id=info.get("scan_id", sid),
            status=info.get("status", "unknown"),
            project_name=info.get("project_name", ""),
        )
        for sid, info in _scan_results.items()
    ]
