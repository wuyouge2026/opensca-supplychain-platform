"""FastAPI 应用入口。

提供 RESTful API 接口：
- GET  /health           — 健康检查
- POST /auth/login       — 用户登录
- GET  /auth/me          — 获取当前用户信息
- POST /scan             — 提交扫描任务
- GET  /scan             — 列出所有扫描任务
- GET  /scan/{scan_id}   — 查询扫描结果
"""

import json
import logging
import os
import queue
import threading
import uuid
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime
from io import BytesIO
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from opensca_scanner import setup_logging
from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.models import Finding, Report
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.scan_guard import (
    UnsafeInputError,
    safe_audit_log_path,
    validate_scan_request_paths,
)
from opensca_scanner.service import scan_status
from opensca_scanner.service.auth import (
    _USERS,
    get_current_user,
    has_permission,
    hash_password,
    is_admin,
    is_auth_required,
    require_auth,
    require_internal_token,
)
from opensca_scanner.service.binary import router as binary_router
from opensca_scanner.service.crypto import router as crypto_router
from opensca_scanner.service.db import ScanStorage, create_storage
from opensca_scanner.service.firmware import router as firmware_router
from opensca_scanner.service.license import router as license_router
from opensca_scanner.service.registry import router as registry_router
from opensca_scanner.service.routers.ai import router as ai_router
from opensca_scanner.service.routers.auth import create_auth_router
from opensca_scanner.service.routers.enterprise import router as enterprise_router

# 仓库防火墙（组件准入评估）与 SBOM/VEX 导入：此前只定义未挂载，对外完全不可达。
from opensca_scanner.service.routers.firewall import router as firewall_router
from opensca_scanner.service.routers.fix import router as fix_router
from opensca_scanner.service.routers.impact import router as impact_router
from opensca_scanner.service.routers.intel import router as intel_router
from opensca_scanner.service.routers.internal_ai import router as internal_ai_router
from opensca_scanner.service.routers.internal_checklist import router as internal_checklist_router
from opensca_scanner.service.routers.internal_composite import router as internal_composite_router
from opensca_scanner.service.routers.internal_copilot import router as internal_copilot_router
from opensca_scanner.service.routers.internal_customer import router as internal_customer_router
from opensca_scanner.service.routers.internal_graph import router as internal_graph_router
from opensca_scanner.service.routers.internal_models import router as internal_models_router
from opensca_scanner.service.routers.internal_remediation import (
    router as internal_remediation_router,
)
from opensca_scanner.service.routers.internal_report_render import (
    router as internal_report_render_router,
)
from opensca_scanner.service.routers.rulehub import router as rulehub_router
from opensca_scanner.service.routers.runtime_deps import router as runtime_deps_router
from opensca_scanner.service.routers.sbom_vex import router as sbom_vex_router
from opensca_scanner.service.routers.scanner import router as scanner_router
from opensca_scanner.service.routers.webhooks import router as webhook_router
from opensca_scanner.service.schemas import (
    AssetUpsertRequest,
    BulkFindingStatusUpdate,
    ComplianceBaselineItem,
    ComplianceCheckFindingsRequest,
    ComplianceCheckResponse,
    ComplianceControlItem,
    FindingRetestRequest,
    FindingReviewRequest,
    FindingSignRequest,
    FindingStatusUpdate,
    HealthResponse,
    ProjectMemberRequest,
    ProjectResponse,
    ProjectUpsertRequest,
    SBOMUploadRequest,
    ScanRequest,
    ScanResponse,
    ScanResultResponse,
    SupplierUpsertRequest,
    TenantUpsertRequest,
    WorkspaceUpsertRequest,
)

logger = logging.getLogger(__name__)

# 创建存储后端（自动选择 PostgreSQL 或 JSON 文件）
# 集中化日志配置必须在本模块做任何实际工作之前生效：根日志器没有 handler 时，Python 只输出
# WARNING 及以上，模块级 logger.info(...) 会被静默丢弃（此前 API 服务的应用日志完全不可见，
# 只剩 uvicorn 访问日志；见审计报告 §11.31 F-15）。CLI 入口一直有调用，本入口曾漏掉。
setup_logging()

_storage: ScanStorage = create_storage()

# 线程安全锁
_scan_lock = threading.Lock()
_scan_queue: "queue.Queue[tuple[str, ScanRequest]]" = queue.Queue()
_queued_scan_ids: set[str] = set()
_queue_state_lock = threading.Lock()
_queue_restored = False
_worker_started = False
_worker_lock = threading.Lock()
_ENABLE_MOCK_DATA = (
    os.environ.get("OPENSCA_ENABLE_MOCK_DATA")
    or os.environ.get("OPESCA_ENABLE_MOCK_DATA", "false")
).lower() in {"1", "true", "yes", "on"}


@asynccontextmanager
async def _lifespan(_: FastAPI):
    _ensure_worker()
    yield


app = FastAPI(
    title="OpenSCA Scanner API",
    description="供应链安全评估引擎 REST API",
    version="2.0.0",
    lifespan=_lifespan,
)


@app.exception_handler(RequestValidationError)
async def _engine_selection_validation_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """把 ``enabled_engines`` 的校验失败转成契约要求的 400。

    为什么不能只靠 Pydantic 默认行为：FastAPI 对请求体校验失败统一返回 422，而
    契约（docs/superpowers/specs/2026-12-14-per-engine-selection-design.md）要求
    未知引擎名/空数组是 **400**——前端与调用方按 4xx 文案展示，422 会被当成"服务器
    处理不了"。这里只接管 ``enabled_engines`` 这一个字段，其余校验错误仍走默认
    422，避免顺带改变其它接口的状态码语义。
    """
    for error in exc.errors():
        location = {str(part) for part in error.get("loc", ())}
        if "enabled_engines" in location:
            message = str(error.get("msg", "")).removeprefix("Value error, ")
            return JSONResponse(status_code=400, content={"detail": message})
    return await request_validation_exception_handler(request, exc)

# 所有 API 路由统一加 /api 前缀
_api_router = APIRouter(prefix="/api")
_api_router.include_router(create_auth_router())
_api_router.include_router(ai_router)
_api_router.include_router(impact_router)
_api_router.include_router(fix_router)
_api_router.include_router(intel_router)
_api_router.include_router(webhook_router)
_api_router.include_router(registry_router)
_api_router.include_router(crypto_router)
_api_router.include_router(firmware_router)
_api_router.include_router(binary_router)
_api_router.include_router(license_router)
_api_router.include_router(enterprise_router)
_api_router.include_router(runtime_deps_router)
_api_router.include_router(scanner_router)
# 规则库/特征库中心（RuleHub）对接：状态查询与手动触发更新
_api_router.include_router(rulehub_router)
# 服务间内部端点（仅持内部凭据的 Java 后端调用）
_api_router.include_router(internal_ai_router)
# 模型管理（数据集/微调作业/模型产物）：同样仅服务间凭据可达
_api_router.include_router(internal_models_router)
# AI Copilot 对话（LLM 网关）：同样仅服务间凭据可达
_api_router.include_router(internal_copilot_router)
# 供应链拓扑（依赖图）：同样仅服务间凭据可达
_api_router.include_router(internal_graph_router)
# AI 修复建议草稿（LLM 网关）：同样仅服务间凭据可达
_api_router.include_router(internal_remediation_router)

# 检查表口径（模板解析/自动回填/合成/渲染）：同样仅服务间凭据可达
_api_router.include_router(internal_checklist_router)
_api_router.include_router(internal_composite_router)
_api_router.include_router(internal_customer_router)
# 标准报告（由 report.json 渲染 html/json/pdf）：同样仅服务间凭据可达
_api_router.include_router(internal_report_render_router)
# 组件准入（仓库防火墙）与第三方 SBOM/VEX 导入：同样仅服务间凭据可达
_api_router.include_router(firewall_router)
_api_router.include_router(sbom_vex_router)


def _now() -> str:
    return datetime.now().isoformat()


def _auth_when_enabled(
    user: dict[str, Any] | None = Depends(get_current_user),
) -> dict[str, Any] | None:
    if is_auth_required() and user is None:
        raise HTTPException(
            status_code=401,
            detail="需要登录认证",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def _admin_user(user: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    if not is_admin(user) and not has_permission(user, "admin:write"):
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return user


def _can_use_mock_data() -> bool:
    return _ENABLE_MOCK_DATA and not is_auth_required()


def _stored_password(password: str) -> str:
    if password.startswith(("pbkdf2_sha256$", "sha256$")):
        return password
    return hash_password(password)


def _scope_defaults(user: dict[str, Any] | None) -> dict[str, str]:
    workspace_ids = (user or {}).get("workspace_ids", []) or []
    return {
        "tenant_id": (user or {}).get("tenant_id", "") or "",
        "workspace_id": workspace_ids[0] if len(workspace_ids) == 1 else "",
    }


def _apply_scope_defaults(data: dict[str, Any], user: dict[str, Any] | None) -> dict[str, Any]:
    scoped = dict(data)
    defaults = _scope_defaults(user)
    scoped.setdefault("tenant_id", "")
    scoped.setdefault("workspace_id", "")
    if not scoped.get("tenant_id"):
        scoped["tenant_id"] = defaults["tenant_id"]
    if not scoped.get("workspace_id"):
        scoped["workspace_id"] = defaults["workspace_id"]
    return scoped


def _user_project_ids(user: dict[str, Any] | None) -> set[str]:
    explicit = set((user or {}).get("project_ids", []) or [])
    username = (user or {}).get("username", "")
    if username:
        for member in _storage.list_project_members():
            if member.get("username") == username:
                explicit.add(member.get("project_id", ""))
    explicit.discard("")
    return explicit


def _can_access_scope(
    item: dict[str, Any],
    user: dict[str, Any] | None,
    *,
    write: bool = False,
) -> bool:
    # 认证关闭模式（联调/受控内网）不做用户维度判定；认证开启后一律 fail-closed
    if not is_auth_required():
        return True
    if not user:
        return False
    if is_admin(user):
        return True

    user_tenant = (user or {}).get("tenant_id", "") or ""
    item_tenant = item.get("tenant_id", "") or ""
    # 缺失即拒绝：用户未绑定租户，或数据未标注租户，都不放行
    if not user_tenant or not item_tenant or item_tenant != user_tenant:
        return False

    item_workspace = item.get("workspace_id", "") or ""
    if item_workspace:
        workspace_ids = set((user or {}).get("workspace_ids", []) or [])
        if not workspace_ids or item_workspace not in workspace_ids:
            return False

    item_project = item.get("project_id", "") or ""
    if item_project:
        project_ids = _user_project_ids(user)
        if not project_ids or item_project not in project_ids:
            return False
    elif write:
        # 写操作必须能定位到明确的项目归属
        return False
    return True


def _ensure_scope_access(
    item: dict[str, Any],
    user: dict[str, Any] | None,
    *,
    write: bool = False,
    detail: str = "权限不足",
) -> None:
    if not _can_access_scope(item, user, write=write):
        raise HTTPException(status_code=403, detail=detail)


def _filter_scope(
    items: list[dict[str, Any]],
    user: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    return [item for item in items if _can_access_scope(item, user)]


def _project_scope(project_id: str = "", project_name: str = "") -> dict[str, str]:
    if project_id:
        saved = _storage.get_project(project_id)
        if saved:
            return {
                "tenant_id": saved.get("tenant_id", ""),
                "workspace_id": saved.get("workspace_id", ""),
                "project_id": saved.get("project_id", project_id),
            }
    for project in _storage.list_projects():
        if project.get("project_name") == project_name:
            return {
                "tenant_id": project.get("tenant_id", ""),
                "workspace_id": project.get("workspace_id", ""),
                "project_id": project.get("project_id", ""),
            }
    return {"tenant_id": "", "workspace_id": "", "project_id": project_id}


def _normalize_project_name(req: ScanRequest, fallback: str = "") -> str:
    if req.project_name:
        return req.project_name
    if fallback:
        return fallback
    return os.path.basename(os.path.normpath(req.project_path)) or "project"


def _scan_request_data(req: ScanRequest) -> dict[str, Any]:
    return req.model_dump()


def _request_from_scan_record(scan_id: str, record: dict[str, Any]) -> ScanRequest | None:
    request_data = record.get("request_data", {})
    if isinstance(request_data, str):
        try:
            request_data = json.loads(request_data)
        except json.JSONDecodeError:
            request_data = {}
    data = dict(request_data) if isinstance(request_data, dict) else {}
    for field in ScanRequest.model_fields:
        if field in data and data[field] not in (None, ""):
            continue
        if record.get(field) not in (None, ""):
            data[field] = record[field]
    if not data.get("project_path"):
        _storage.update(
            scan_id,
            {
                "status": "failed",
                "error": "任务恢复失败：缺少 project_path",
                "completed_at": _now(),
            },
        )
        _storage.add_audit_event(
            {
                "scan_id": scan_id,
                "action": "scan_restore_failed",
                "error": "missing project_path",
                "created_at": _now(),
            }
        )
        return None
    try:
        return ScanRequest(**data)
    except Exception as exc:
        _storage.update(
            scan_id,
            {
                "status": "failed",
                "error": f"任务恢复失败：{exc}",
                "completed_at": _now(),
            },
        )
        _storage.add_audit_event(
            {
                "scan_id": scan_id,
                "action": "scan_restore_failed",
                "error": str(exc),
                "created_at": _now(),
            }
        )
        return None


def _is_scan_queued(scan_id: str) -> bool:
    with _queue_state_lock:
        return scan_id in _queued_scan_ids


def _enqueue_scan(scan_id: str, req: ScanRequest) -> int:
    with _queue_state_lock:
        if scan_id in _queued_scan_ids:
            return max(_scan_queue.qsize(), 1)
        _queued_scan_ids.add(scan_id)
        queue_position = _scan_queue.qsize() + 1
        _scan_queue.put((scan_id, req))
        return queue_position


def _restore_pending_scans() -> int:
    global _queue_restored
    if _queue_restored:
        return 0

    restored = 0
    for scan_id, record in _storage.list_all().items():
        if scan_id.startswith("_"):
            continue
        if record.get("status") not in {"pending", "running"}:
            continue
        if _is_scan_queued(scan_id):
            continue
        req = _request_from_scan_record(scan_id, record)
        if req is None:
            continue
        _storage.update(
            scan_id,
            {
                "status": "pending",
                "queued_at": record.get("queued_at") or _now(),
                "error": "",
            },
        )
        _enqueue_scan(scan_id, req)
        restored += 1
        _storage.add_audit_event(
            {
                "scan_id": scan_id,
                "tenant_id": record.get("tenant_id", ""),
                "workspace_id": record.get("workspace_id", ""),
                "project_id": record.get("project_id", ""),
                "action": "scan_requeued_after_restart",
                "project_name": record.get("project_name", ""),
                "created_at": _now(),
            }
        )
    _queue_restored = True
    if restored:
        logger.info("已恢复待执行扫描任务 %s 个", restored)
    return restored


def _ensure_worker() -> None:
    global _worker_started
    with _worker_lock:
        _restore_pending_scans()
        if _worker_started:
            return
        worker = threading.Thread(
            target=_scan_worker_loop,
            name="opensca-scan-worker",
            daemon=True,
        )
        worker.start()
        _worker_started = True


def _scan_worker_loop() -> None:
    while True:
        scan_id, req = _scan_queue.get()
        with _queue_state_lock:
            _queued_scan_ids.discard(scan_id)
        try:
            current = _storage.get(scan_id)
            if current and current.get("status") == "cancelled":
                _storage.add_audit_event(
                    {
                        "scan_id": scan_id,
                        "action": "scan_cancelled_before_run",
                        "project_name": current.get("project_name", ""),
                        "created_at": _now(),
                    }
                )
            else:
                _run_scan_task(scan_id, req)
        finally:
            _scan_queue.task_done()


def _severity_cn(severity: str) -> str:
    mapping = {
        "critical": "极危",
        "high": "高危",
        "medium": "中危",
        "low": "低危",
        "info": "低危",
    }
    return mapping.get((severity or "").lower(), severity or "低危")


def _status_cn(status: str) -> str:
    mapping = {
        "open": "待确认",
        "in_review": "待确认",
        "confirmed": "已确认",
        "remediating": "整改中",
        "retested": "已复测",
        "closed": "已关闭",
        "accepted": "接受风险",
        "false_positive": "误报",
    }
    return mapping.get(status, status or "待确认")


def _finding_type(category: str) -> str:
    mapping = {
        "vulnerability": "CVE",
        "malicious": "恶意包",
        "license": "许可证违规",
        "license_compatibility": "许可证违规",
        "deprecated": "已弃用",
        "lifecycle": "已弃用",
        "code_quality": "SAST",
        "source_risk": "来源风险",
    }
    return mapping.get(category, category or "风险")


def _finding_cvss(finding: Finding) -> float:
    extra = finding.extra_data or {}
    for key in ("cvss", "cvss_score", "score"):
        val = extra.get(key)
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            try:
                return float(val)
            except ValueError:
                pass
    defaults = {"critical": 9.8, "high": 7.5, "medium": 5.2, "low": 3.1, "info": 1.0}
    return defaults.get(finding.severity.lower(), 0.0)


def _report_to_assets(report: Report, scan_id: str) -> list[dict[str, Any]]:
    assets: list[dict[str, Any]] = []
    for idx, ec in enumerate(report.enhanced_components, start=1):
        comp = ec.component
        critical = sum(
            1 for f in ec.findings
            if f.severity.lower() in {"critical", "high"}
        )
        assets.append(
            {
                "id": f"{scan_id}:asset:{idx}",
                "name": comp.name,
                "version": comp.version,
                "ecosystem": comp.language or "其他",
                "projects": 1,
                "project": report.project_name,
                "vulns": len(ec.findings),
                "critical": critical,
                "score": round(ec.risk_score, 2),
                "level": ec.risk_level,
                "license": comp.license_spdx_id or comp.license_name,
                "license_spdx_id": comp.license_spdx_id,
                "purl": comp.purl,
                "paths": comp.paths,
                "last_scan_id": scan_id,
            }
        )
    return assets


def _report_to_findings(report: Report, scan_id: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, finding in enumerate(report.all_findings, start=1):
        extra = finding.extra_data or {}
        cve_id = (
            extra.get("cve_id")
            or extra.get("cve")
            or extra.get("vuln_id")
            or finding.rule_id
        )
        item_id = f"{scan_id}:{idx}"
        findings.append(
            {
                "id": item_id,
                "scan_id": scan_id,
                "cveId": cve_id,
                "title": finding.description or finding.rule_name,
                "severity": _severity_cn(finding.severity),
                "severity_raw": finding.severity,
                "cvss": _finding_cvss(finding),
                "component": finding.component_name,
                "component_version": finding.component_version,
                "project": report.project_name,
                "status": _status_cn(finding.status),
                "type": _finding_type(finding.category),
                "category": finding.category,
                "rule_id": finding.rule_id,
                "rule_name": finding.rule_name,
                "affectedVersion": extra.get("affected_version", ""),
                "fixedVersion": extra.get("fixed_version", ""),
                "recommendation": finding.recommendation,
                "extra_data": extra,
                "status_history": [],
            }
        )
    return findings


def _persist_report_evidence(scan_id: str, req: ScanRequest, report: Report) -> None:
    renderer = JSONRenderer()
    result_data = renderer.render_to_dict(report)
    result_data["project_context"] = {
        "tenant_id": req.tenant_id,
        "workspace_id": req.workspace_id,
        "project_id": req.project_id,
        "project_name": _normalize_project_name(req, report.project_name),
        "customer_name": req.customer_name,
        "owner": req.owner,
        "tags": req.tags,
    }
    _storage.set_result(scan_id, result_data)
    assets = _report_to_assets(report, scan_id)
    for asset in assets:
        asset["tenant_id"] = req.tenant_id
        asset["workspace_id"] = req.workspace_id
        asset["project_id"] = req.project_id
    findings = _report_to_findings(report, scan_id)
    for finding in findings:
        finding["tenant_id"] = req.tenant_id
        finding["workspace_id"] = req.workspace_id
        finding["project_id"] = req.project_id
    _storage.upsert_assets(scan_id, assets)
    _storage.set_findings(scan_id, findings)
    if report.sbom_entries:
        _storage.set_sbom_record(
            {
                "id": f"{scan_id}:generated",
                "tenant_id": req.tenant_id,
                "workspace_id": req.workspace_id,
                "project_id": req.project_id,
                "project_name": _normalize_project_name(req, report.project_name),
                "scan_id": scan_id,
                "format": "cyclonedx",
                "version": "1.5",
                "source": "scan",
                "sbom_data": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": report.sbom_entries,
                },
                "metadata": {
                    "total_components": len(report.sbom_entries),
                    "signed": bool(result_data.get("signature")),
                },
            }
        )
    _storage.add_audit_event(
        {
            "scan_id": scan_id,
            "tenant_id": req.tenant_id,
            "workspace_id": req.workspace_id,
            "project_id": req.project_id,
            "action": "scan_completed",
            "project_name": report.project_name,
            "total_components": report.total_components,
            "total_findings": len(report.all_findings),
            "overall_score": report.overall_score,
            "overall_level": report.overall_level,
            "created_at": _now(),
        }
    )


def _finding_dict_to_object(data: dict[str, Any]) -> Finding:
    return Finding(
        rule_id=data.get("rule_id") or data.get("cveId") or "",
        rule_name=data.get("rule_name", data.get("title", "")),
        category=data.get("category", data.get("type", "vulnerability")),
        severity=data.get("severity_raw") or data.get("severity") or "medium",
        description=data.get("title", ""),
        recommendation=data.get("recommendation", ""),
        extra_data=data.get("extra_data") or {},
        component_name=data.get("component", ""),
        component_version=data.get("component_version", ""),
        status=data.get("status", "open"),
    )


def _component_count_from_sbom(sbom_data: dict[str, Any]) -> int:
    components = sbom_data.get("components", [])
    return len(components) if isinstance(components, list) else 0


def _dependency_count_from_sbom(sbom_data: dict[str, Any]) -> int:
    dependencies = sbom_data.get("dependencies", [])
    if isinstance(dependencies, list):
        return len(dependencies)
    return 0


def _first_project_name(record: dict[str, Any]) -> str:
    return record.get("project_name") or record.get("project") or ""


def _make_progress_reporter(scan_id: str):
    """构造写入存储的进度回调（问题清单第 7 项）。

    为什么需要：两条扫描链路里只有 ``/internal/scanner`` 有 progress 0-100，
    主链路 ``/api/scan`` 完全没有进度字段，同一个引擎在两处表现不一致。这里把
    引擎的阶段回调落进任务记录，让 ``GET /api/scan/{id}`` 与内部链路口径一致。

    节流：只在百分比变化时写库（阶段回调可能被高频调用）；任何失败都只记 debug，
    进度上报不得影响扫描本身。

    Args:
        scan_id: 扫描任务 ID

    Returns:
        ``(percent, message) -> None`` 回调
    """
    last = {"percent": -1}

    def report(percent: int, message: str) -> None:
        try:
            value = max(0, min(100, int(percent)))
        except (TypeError, ValueError):
            return
        if value == last["percent"]:
            return
        last["percent"] = value
        try:
            with _scan_lock:
                _storage.update(scan_id, {"progress": value, "stage": str(message)})
        except Exception as exc:  # noqa: BLE001 - 进度失败不影响扫描
            logger.debug("进度上报失败 scan_id=%s: %s", scan_id, exc)

    return report


def _run_scan_task(
    scan_id: str,
    req: ScanRequest,
) -> None:
    """在后台线程中执行扫描。

    Args:
        scan_id: 扫描任务 ID
        req: 扫描请求参数

    Raises:
        UnsafeInputError: 工具/输入路径不满足安全约束（由外层 except 记为扫描失败）。
    """
    try:
        # 防御纵深：入队时已校验过，执行前再校一次（存量任务/直接调用路径）
        validate_scan_request_paths(req)
        with _scan_lock:
            _storage.update(scan_id, {
                "status": scan_status.RUNNING,
                "started_at": _now(),
                "progress": scan_status.PROGRESS_START,
                "stage": "starting",
            })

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
            trivy_path=req.trivy_path,
            trivy_scan_type=req.trivy_scan_type,
            semgrep_path=req.semgrep_path,
            semgrep_config=req.semgrep_config,
            depreach_path=req.depreach_path,
            osvscanner_path=req.osvscanner_path,
            jelly_path=req.jelly_path,
            jelly_vulns_path=req.jelly_vulns_path,
            enable_ai=req.enable_ai,
            ai_model_path=req.ai_model_path,
            ai_threshold=req.ai_threshold,
            enable_llm=req.enable_llm,
            llm_api_key=req.llm_api_key,
            llm_endpoint=req.llm_endpoint or "https://api.deepseek.com/v1/chat/completions",
            sbom_sign_key=req.sbom_sign_key,
            custom_rules_path=req.custom_rules_path,
            cn_vuln_db=req.cn_vuln_db,
            report_template=req.report_template,
            anonymize_paths=req.anonymize_paths,
            audit_log=safe_audit_log_path(req.audit_log, req.output_dir),
            dedup_strategy=req.dedup_strategy,
            enable_summary=req.enable_summary,
            enable_compliance=req.enable_compliance,
            enable_container_check=req.enable_container_check,
            enable_lifecycle_check=req.enable_lifecycle_check,
            enable_activity_check=req.enable_activity_check,
            dast_url=req.dast_url,
            dast_path=req.dast_path,
            enable_iast=req.enable_iast,
            iast_path=req.iast_path,
            iast_report_path=req.iast_report_path,
            enable_fuzzing=req.enable_fuzzing,
            fuzzing_path=req.fuzzing_path,
            fuzzing_corpus_path=req.fuzzing_corpus_path,
            enable_secret_scan=req.enable_secret_scan,
            enable_provenance_check=req.enable_provenance_check,
            enable_code_clone=req.enable_code_clone,
            fingerprint_db_path=req.fingerprint_db_path,
            enable_cicd_check=req.enable_cicd_check,
            zizmor_path=req.zizmor_path,
            vex_document=req.vex_document,
            enable_misconfig_check=req.enable_misconfig_check,
            # 引擎勾选透传：None（未传）→ ScanEngine 保持"全部引擎按现有逻辑跑"
            enabled_engines=req.enabled_engines,
        )

        report = engine.run(
            req.project_path,
            req.formats,
            req.output_dir,
            progress_callback=_make_progress_reporter(scan_id),
        )
        if req.project_name:
            report.project_name = req.project_name
        _persist_report_evidence(scan_id, req, report)

        # 构建结果摘要
        report_paths = []
        if os.path.isdir(req.output_dir):
            report_paths = [
                os.path.join(req.output_dir, f)
                for f in os.listdir(req.output_dir)
                if os.path.isfile(os.path.join(req.output_dir, f))
            ]

        with _scan_lock:
            # 取消竞态（问题清单第 3 项）：cancel 端点只置状态、不强杀运行中的
            # 线程，若此处无条件写 completed 就会把用户的取消覆盖掉。故在锁内以
            # 存储为唯一事实源复核：已被取消则保留 cancelled，并把本次已产出的
            # 结果附加留存（产物是真的，不该丢；但状态不能骗人）。
            cancelled_during_run = (
                scan_status.normalize((_storage.get(scan_id) or {}).get("status"))
                == scan_status.CANCELLED
            )
            payload = {
                "project_id": req.project_id,
                "project_name": report.project_name,
                "customer_name": req.customer_name,
                "owner": req.owner,
                "tags": req.tags,
                "overall_score": report.overall_score,
                "overall_level": report.overall_level,
                "total_components": report.total_components,
                "total_findings": len(report.all_findings),
                "report_paths": report_paths,
            }
            if cancelled_during_run:
                payload["status"] = scan_status.CANCELLED
                payload["cancelled_at"] = _now()
                payload["cancelled_during_run"] = True
            else:
                payload["status"] = scan_status.COMPLETED
                payload["completed_at"] = _now()
                # 两条链路同一进度契约：终态补到 100
                payload["progress"] = scan_status.PROGRESS_DONE
                payload["stage"] = "completed"
            _storage.update(scan_id, payload)
        if cancelled_during_run:
            logger.info(
                f"扫描已取消 [{scan_id}]: 运行中收到取消，保留已产出结果，状态维持 cancelled"
            )
            _storage.add_audit_event(
                {
                    "scan_id": scan_id,
                    "tenant_id": req.tenant_id,
                    "workspace_id": req.workspace_id,
                    "project_id": req.project_id,
                    "action": "scan_cancelled_during_run",
                    "project_name": _normalize_project_name(req),
                    "created_at": _now(),
                }
            )
            return
        logger.info(
            f"扫描完成 [{scan_id}]: {report.project_name}, "
            f"评分={report.overall_score:.1f}, "
            f"组件={report.total_components}, "
            f"发现={len(report.all_findings)}"
        )
    except Exception as e:
        logger.error(f"扫描失败 [{scan_id}]: {e}", exc_info=True)
        with _scan_lock:
            # 取消优先：已取消的任务即便随后报错也不改回 failed，
            # 否则取消会被第二次覆盖（与 completed 同一类竞态）。
            cancelled = (
                scan_status.normalize((_storage.get(scan_id) or {}).get("status"))
                == scan_status.CANCELLED
            )
            failure = {"error": str(e)}
            if cancelled:
                failure["status"] = scan_status.CANCELLED
                failure["cancelled_at"] = _now()
            else:
                failure["status"] = scan_status.FAILED
                failure["stage"] = "failed"
            _storage.update(scan_id, failure)
        _storage.add_audit_event(
            {
                "scan_id": scan_id,
                "action": "scan_failed",
                "project_name": _normalize_project_name(req),
                "error": str(e),
                "created_at": _now(),
            }
        )


# ─────────────────────────────────────────────
# 健康检查
# ─────────────────────────────────────────────


@_api_router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """健康检查端点（无需认证）。"""
    from opensca_scanner import __version__
    return HealthResponse(
        status="ok",
        version=__version__,
    )


# ─────────────────────────────────────────────
# 扫描任务端点
# ─────────────────────────────────────────────


@_api_router.post("/scan", response_model=ScanResponse)
def submit_scan(
    req: ScanRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ScanResponse:
    """提交扫描任务。

    异步执行扫描，返回 scan_id 用于后续查询结果。

    Raises:
        HTTPException: 400 —— 请求中的工具/输入路径不满足安全约束。
    """
    try:
        validate_scan_request_paths(req)
    except UnsafeInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scoped = _apply_scope_defaults(req.model_dump(), user)
    if not scoped.get("project_id"):
        scoped["project_id"] = uuid.uuid4().hex[:12]
    _ensure_scope_access(scoped, user, write=True, detail="无权在该项目范围提交扫描")
    req = ScanRequest(**scoped)
    scan_id = uuid.uuid4().hex[:12]
    queued_at = _now()
    _storage.set(scan_id, {
        "scan_id": scan_id,
        "tenant_id": req.tenant_id,
        "workspace_id": req.workspace_id,
        "project_id": req.project_id or scan_id,
        "project_name": _normalize_project_name(req),
        "customer_name": req.customer_name,
        "owner": req.owner or ((user or {}).get("username", "")),
        "tags": req.tags,
        "status": "pending",
        "project_path": req.project_path,
        "created_at": queued_at,
        "queued_at": queued_at,
        "retry_count": 0,
        "request_data": _scan_request_data(req),
    })
    _storage.add_audit_event(
        {
            "scan_id": scan_id,
            "tenant_id": req.tenant_id,
            "workspace_id": req.workspace_id,
            "project_id": req.project_id,
            "action": "scan_queued",
            "project_name": _normalize_project_name(req),
            "project_path": req.project_path,
            "created_at": queued_at,
        }
    )

    queue_position = _enqueue_scan(scan_id, req)
    _ensure_worker()

    return ScanResponse(
        scan_id=scan_id,
        status="accepted",
        message=f"扫描任务已提交，scan_id: {scan_id}",
        queue_position=queue_position,
    )


@_api_router.get("/scan/{scan_id}", response_model=ScanResultResponse)
def get_scan_result(
    scan_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ScanResultResponse:
    """查询扫描结果。

    Args:
        scan_id: 扫描任务 ID

    Returns:
        扫描结果（进行中/已完成/失败）
    """
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(
            status_code=404,
            detail=f"扫描任务不存在: {scan_id}",
        )
    _ensure_scope_access(result, user, detail="无权访问该扫描任务")

    return ScanResultResponse(
        scan_id=result.get("scan_id", scan_id),
        status=result.get("status", "unknown"),
        tenant_id=result.get("tenant_id", ""),
        workspace_id=result.get("workspace_id", ""),
        project_id=result.get("project_id", ""),
        project_path=result.get("project_path", ""),
        project_name=result.get("project_name", ""),
        overall_score=result.get("overall_score", 0.0),
        overall_level=result.get("overall_level", ""),
        total_components=result.get("total_components", 0),
        total_findings=result.get("total_findings", 0),
        report_paths=result.get("report_paths", []),
        error=result.get("error"),
        queued_at=result.get("queued_at", ""),
        started_at=result.get("started_at", ""),
        completed_at=result.get("completed_at", ""),
        retry_count=result.get("retry_count", 0),
        parent_scan_id=result.get("parent_scan_id", ""),
    )


@_api_router.get("/scan", response_model=list[ScanResultResponse])
def list_scans(
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[ScanResultResponse]:
    """列出所有扫描任务。"""
    all_results = {
        sid: info
        for sid, info in _storage.list_all().items()
        if sid.startswith("_") or _can_access_scope(info, user)
    }
    return [
        ScanResultResponse(
            scan_id=info.get("scan_id", sid),
            status=info.get("status", "unknown"),
            tenant_id=info.get("tenant_id", ""),
            workspace_id=info.get("workspace_id", ""),
            project_id=info.get("project_id", ""),
            project_path=info.get("project_path", ""),
            project_name=info.get("project_name", ""),
            overall_score=info.get("overall_score", 0.0),
            overall_level=info.get("overall_level", ""),
            total_components=info.get("total_components", 0),
            total_findings=info.get("total_findings", 0),
            report_paths=info.get("report_paths", []),
            error=info.get("error"),
            queued_at=info.get("queued_at", ""),
            started_at=info.get("started_at", ""),
            completed_at=info.get("completed_at", ""),
            retry_count=info.get("retry_count", 0),
            parent_scan_id=info.get("parent_scan_id", ""),
        )
        for sid, info in all_results.items()
        if not sid.startswith("_")
    ]


@_api_router.get("/tenants")
def list_tenants(
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取租户列表。普通用户仅能看到自己所在租户。"""
    tenants = _storage.list_tenants()
    if is_admin(user) or not is_auth_required():
        return tenants
    tenant_id = (user or {}).get("tenant_id", "")
    return [tenant for tenant in tenants if tenant.get("tenant_id") == tenant_id]


@_api_router.post("/tenants")
def upsert_tenant(
    req: TenantUpsertRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """创建或更新租户。"""
    if is_auth_required() and not has_permission(user, "tenant:write"):
        raise HTTPException(status_code=403, detail="需要租户管理权限")
    tenant = _storage.upsert_tenant(req.model_dump())
    _storage.add_audit_event(
        {
            "tenant_id": tenant.get("tenant_id", ""),
            "action": "tenant_upserted",
            "created_at": _now(),
        }
    )
    return {"status": "ok", "tenant": tenant}


@_api_router.get("/workspaces")
def list_workspaces(
    tenant_id: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取工作区列表。"""
    workspaces = _storage.list_workspaces()
    if tenant_id:
        workspaces = [w for w in workspaces if w.get("tenant_id") == tenant_id]
    return _filter_scope(workspaces, user)


@_api_router.post("/workspaces")
def upsert_workspace(
    req: WorkspaceUpsertRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """创建或更新工作区。"""
    data = _apply_scope_defaults(req.model_dump(), user)
    if is_auth_required() and not has_permission(user, "workspace:write"):
        _ensure_scope_access(data, user, write=True, detail="无权维护该工作区")
    workspace = _storage.upsert_workspace(data)
    _storage.add_audit_event(
        {
            "tenant_id": workspace.get("tenant_id", ""),
            "workspace_id": workspace.get("workspace_id", ""),
            "action": "workspace_upserted",
            "created_at": _now(),
        }
    )
    return {"status": "ok", "workspace": workspace}


@_api_router.post("/scan/{scan_id}/cancel")
def cancel_scan(
    scan_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """取消仍在排队中的扫描任务。运行中的任务暂不强杀，只标记取消请求。"""
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"扫描任务不存在: {scan_id}")
    _ensure_scope_access(result, user, write=True, detail="无权取消该扫描任务")
    if scan_status.is_terminal(result.get("status")):
        return {
            "status": scan_status.normalize(result.get("status")),
            "message": "任务已结束，无法取消",
        }
    # 运行中的任务无法强杀（扫描在 worker 线程内同步执行），只能标记取消意图；
    # worker 结束时会以这里的状态为准，保留 cancelled 而不覆盖为 completed。
    was_running = scan_status.is_running(result.get("status"))
    _storage.update(
        scan_id,
        {
            "status": "cancelled",
            "cancelled_at": _now(),
            "cancel_requested_by": (user or {}).get("username", ""),
            "cancel_scope": "running" if was_running else "queued",
        },
    )
    _storage.add_audit_event(
        {
            "scan_id": scan_id,
            "tenant_id": result.get("tenant_id", ""),
            "workspace_id": result.get("workspace_id", ""),
            "project_id": result.get("project_id", ""),
            "action": "scan_cancelled",
            "project_name": result.get("project_name", ""),
            "created_at": _now(),
        }
    )
    return {
        "status": "cancelled",
        "scan_id": scan_id,
        "scope": "running" if was_running else "queued",
        "message": (
            "已标记取消；任务正在运行，将于本次扫描结束时停止并保留已产出结果"
            if was_running
            else "已从队列中取消"
        ),
    }


@_api_router.post("/scan/{scan_id}/retry", response_model=ScanResponse)
def retry_scan(
    scan_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ScanResponse:
    """基于历史任务创建一次重试任务。"""
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"扫描任务不存在: {scan_id}")
    _ensure_scope_access(result, user, write=True, detail="无权重试该扫描任务")
    project_path = result.get("project_path", "")
    if not project_path:
        raise HTTPException(status_code=400, detail="历史任务缺少 project_path，无法重试")

    retry_req = ScanRequest(
        project_path=project_path,
        tenant_id=result.get("tenant_id", ""),
        workspace_id=result.get("workspace_id", ""),
        project_id=result.get("project_id", ""),
        project_name=result.get("project_name", ""),
        customer_name=result.get("customer_name", ""),
        owner=result.get("owner", ""),
        tags=result.get("tags", []),
        formats=["json", "html"],
        output_dir=os.path.join("./output", f"retry_{scan_id}"),
    )
    new_scan_id = uuid.uuid4().hex[:12]
    queued_at = _now()
    _storage.set(
        new_scan_id,
        {
            "scan_id": new_scan_id,
            "tenant_id": retry_req.tenant_id,
            "workspace_id": retry_req.workspace_id,
            "project_id": retry_req.project_id or new_scan_id,
            "project_name": retry_req.project_name,
            "customer_name": retry_req.customer_name,
            "owner": retry_req.owner,
            "tags": retry_req.tags,
            "status": "pending",
            "project_path": retry_req.project_path,
            "created_at": queued_at,
            "queued_at": queued_at,
            "retry_count": result.get("retry_count", 0) + 1,
            "parent_scan_id": scan_id,
            "request_data": _scan_request_data(retry_req),
        },
    )
    queue_position = _enqueue_scan(new_scan_id, retry_req)
    _ensure_worker()
    return ScanResponse(
        scan_id=new_scan_id,
        status="accepted",
        message=f"重试任务已提交，scan_id: {new_scan_id}",
        queue_position=queue_position,
    )


@_api_router.get("/projects", response_model=list[ProjectResponse])
def list_projects(
    tenant_id: str = "",
    workspace_id: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[ProjectResponse]:
    """按项目聚合扫描、资产和风险数据。"""
    scans = {
        sid: info
        for sid, info in _storage.list_all().items()
        if sid.startswith("_") or _can_access_scope(info, user)
    }
    if tenant_id:
        scans = {
            sid: info for sid, info in scans.items()
            if info.get("tenant_id", "") == tenant_id or sid.startswith("_")
        }
    if workspace_id:
        scans = {
            sid: info for sid, info in scans.items()
            if info.get("workspace_id", "") == workspace_id or sid.startswith("_")
        }
    assets = _filter_scope(_storage.list_assets(), user)
    findings = _filter_scope(_storage.list_findings(), user)
    projects: dict[str, dict[str, Any]] = {}

    saved_projects = _filter_scope(_storage.list_projects(), user)
    if tenant_id:
        saved_projects = [p for p in saved_projects if p.get("tenant_id", "") == tenant_id]
    if workspace_id:
        saved_projects = [
            p for p in saved_projects
            if p.get("workspace_id", "") == workspace_id
        ]
    for saved in saved_projects:
        project_id = saved.get("project_id") or saved.get("project_name", "")
        if not project_id:
            continue
        projects[project_id] = {
            "project_id": project_id,
            "tenant_id": saved.get("tenant_id", ""),
            "workspace_id": saved.get("workspace_id", ""),
            "project_name": saved.get("project_name", project_id),
            "customer_name": saved.get("customer_name", ""),
            "owner": saved.get("owner", ""),
            "tags": saved.get("tags", []),
            "description": saved.get("description", ""),
            "status": saved.get("status", "active"),
            "total_scans": 0,
            "total_assets": 0,
            "total_findings": 0,
            "last_scan_at": "",
            "latest_score": 0.0,
            "latest_level": "",
            "metadata": saved.get("metadata", {}),
            "created_at": saved.get("created_at", ""),
            "updated_at": saved.get("updated_at", ""),
        }

    for sid, info in scans.items():
        if sid.startswith("_"):
            continue
        project_id = info.get("project_id") or sid
        project_name = info.get("project_name") or project_id
        item = projects.setdefault(
            project_id,
            {
                "project_id": project_id,
                "tenant_id": info.get("tenant_id", ""),
                "workspace_id": info.get("workspace_id", ""),
                "project_name": project_name,
                "customer_name": info.get("customer_name", ""),
                "owner": info.get("owner", ""),
                "tags": info.get("tags", []),
                "description": "",
                "status": "active",
                "total_scans": 0,
                "total_assets": 0,
                "total_findings": 0,
                "last_scan_at": "",
                "latest_score": 0.0,
                "latest_level": "",
                "metadata": {},
                "created_at": info.get("created_at", ""),
                "updated_at": info.get("completed_at") or info.get("created_at", ""),
            },
        )
        item["total_scans"] += 1
        item["tenant_id"] = item.get("tenant_id") or info.get("tenant_id", "")
        item["workspace_id"] = item.get("workspace_id") or info.get("workspace_id", "")
        item["customer_name"] = item.get("customer_name") or info.get("customer_name", "")
        item["owner"] = item.get("owner") or info.get("owner", "")
        if not item.get("tags") and info.get("tags"):
            item["tags"] = info.get("tags", [])
        completed_at = info.get("completed_at") or info.get("created_at", "")
        if completed_at >= item.get("last_scan_at", ""):
            item["last_scan_at"] = completed_at
            item["latest_score"] = info.get("overall_score", 0.0)
            item["latest_level"] = info.get("overall_level", "")
            item["updated_at"] = completed_at

    for asset in assets:
        project_name = asset.get("project", "")
        project_id = asset.get("project_id", "")
        for item in projects.values():
            if item["project_name"] == project_name or item["project_id"] == project_id:
                item["total_assets"] += 1

    for finding in findings:
        project_name = finding.get("project", "")
        project_id = finding.get("project_id", "")
        for item in projects.values():
            if item["project_name"] == project_name or item["project_id"] == project_id:
                item["total_findings"] += 1

    return [
        ProjectResponse(**item)
        for item in sorted(
            projects.values(),
            key=lambda p: p.get("updated_at") or p.get("last_scan_at") or "",
            reverse=True,
        )
    ]


@_api_router.post("/projects", response_model=ProjectResponse)
def upsert_project(
    req: ProjectUpsertRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ProjectResponse:
    """创建或更新评估项目档案。"""
    data = _apply_scope_defaults(req.model_dump(), user)
    if not data.get("project_id"):
        data["project_id"] = uuid.uuid4().hex[:12]
    if is_auth_required() and not has_permission(user, "project:write"):
        _ensure_scope_access(data, user, write=True, detail="无权维护该项目")
    saved = _storage.upsert_project(data)
    _storage.add_audit_event(
        {
            "action": "project_upserted",
            "tenant_id": saved.get("tenant_id", ""),
            "workspace_id": saved.get("workspace_id", ""),
            "project_name": saved.get("project_name", ""),
            "project_id": saved.get("project_id", ""),
            "created_at": _now(),
        }
    )
    return ProjectResponse(**{
        "project_id": saved.get("project_id", ""),
        "tenant_id": saved.get("tenant_id", ""),
        "workspace_id": saved.get("workspace_id", ""),
        "project_name": saved.get("project_name", ""),
        "customer_name": saved.get("customer_name", ""),
        "owner": saved.get("owner", ""),
        "tags": saved.get("tags", []),
        "description": saved.get("description", ""),
        "status": saved.get("status", "active"),
        "metadata": saved.get("metadata", {}),
        "created_at": saved.get("created_at", ""),
        "updated_at": saved.get("updated_at", ""),
    })


@_api_router.get("/projects/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ProjectResponse:
    """获取项目档案与聚合状态。"""
    for project in list_projects(user=user):
        if project.project_id == project_id or project.project_name == project_id:
            return project
    raise HTTPException(status_code=404, detail=f"项目不存在: {project_id}")


@_api_router.delete("/projects/{project_id}")
def delete_project(
    project_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """删除手工维护的项目档案，不删除历史扫描证据。"""
    project = _storage.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail=f"项目不存在: {project_id}")
    _ensure_scope_access(project, user, write=True, detail="无权删除该项目")
    _storage.delete_project(project_id)
    _storage.add_audit_event(
        {
            "action": "project_deleted",
            "tenant_id": project.get("tenant_id", ""),
            "workspace_id": project.get("workspace_id", ""),
            "project_name": project_id,
            "project_id": project_id,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "project_id": project_id}


@_api_router.get("/projects/{project_id}/members")
def list_project_members(
    project_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取项目成员授权列表。"""
    project = _storage.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail=f"项目不存在: {project_id}")
    _ensure_scope_access(project, user, detail="无权访问该项目成员")
    return _storage.list_project_members(project.get("project_id", project_id))


@_api_router.post("/projects/{project_id}/members")
def set_project_member(
    project_id: str,
    req: ProjectMemberRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """新增或更新项目成员授权。"""
    project = _storage.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail=f"项目不存在: {project_id}")
    if is_auth_required() and not has_permission(user, "project:member:write"):
        _ensure_scope_access(project, user, write=True, detail="无权维护该项目成员")
    member = _storage.set_project_member(project.get("project_id", project_id), req.model_dump())
    _storage.add_audit_event(
        {
            "action": "project_member_upserted",
            "tenant_id": project.get("tenant_id", ""),
            "workspace_id": project.get("workspace_id", ""),
            "project_id": project.get("project_id", project_id),
            "project_name": project.get("project_name", ""),
            "username": req.username,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "member": member}


def _write_zip_json(zf: zipfile.ZipFile, name: str, data: Any) -> None:
    zf.writestr(
        name,
        json.dumps(data, ensure_ascii=False, indent=2, default=str),
    )


@_api_router.get("/projects/{project_id}/evidence/export")
def export_project_evidence(
    project_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> Response:
    """导出项目交付证据包 ZIP。"""
    project = _storage.get_project(project_id)
    if not project:
        for candidate in _storage.list_projects():
            if candidate.get("project_name") == project_id:
                project = candidate
                break
    if not project:
        raise HTTPException(status_code=404, detail=f"项目不存在: {project_id}")
    _ensure_scope_access(project, user, detail="无权导出该项目证据包")

    pid = project.get("project_id", project_id)
    pname = project.get("project_name", project_id)
    scans = [
        scan for sid, scan in _storage.list_all().items()
        if not sid.startswith("_")
        and _can_access_scope(scan, user)
        and (
            scan.get("project_id") == pid
            or scan.get("project_name") == pname
        )
    ]
    scan_ids = {scan.get("scan_id", "") for scan in scans}
    results = {
        scan_id: _storage.get_result(scan_id)
        for scan_id in scan_ids
        if scan_id
    }
    assets = [
        asset for asset in _filter_scope(_storage.list_assets(), user)
        if asset.get("project_id") == pid
        or asset.get("project") == pname
        or pname in asset.get("project_names", [])
    ]
    findings = [
        finding for finding in _filter_scope(_storage.list_findings(), user)
        if finding.get("project_id") == pid
        or finding.get("project") == pname
        or finding.get("scan_id") in scan_ids
    ]
    sboms = [
        record for record in _filter_scope(_storage.list_sbom_records(), user)
        if record.get("project_id") == pid
        or record.get("project_name") == pname
        or record.get("scan_id") in scan_ids
    ]
    audit = [
        event for event in _filter_scope(_storage.list_audit_events(), user)
        if event.get("project_id") == pid
        or event.get("project_name") == pname
        or event.get("scan_id") in scan_ids
    ]
    report_paths = sorted({
        path for scan in scans
        for path in (scan.get("report_paths", []) or [])
        if path
    })

    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_json(zf, "project.json", project)
        _write_zip_json(zf, "scans.json", scans)
        _write_zip_json(zf, "scan_results.json", results)
        _write_zip_json(zf, "assets.json", assets)
        _write_zip_json(zf, "findings.json", findings)
        _write_zip_json(zf, "sbom_records.json", sboms)
        _write_zip_json(zf, "audit.json", audit)
        _write_zip_json(zf, "report_paths.json", report_paths)
        for path in report_paths:
            if os.path.isfile(path):
                arcname = f"reports/{os.path.basename(path)}"
                zf.write(path, arcname)
    buffer.seek(0)
    filename = f"{pid}_evidence.zip"
    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ─────────────────────────────────────────────
# 等保合规检查端点（Task 4）
# ─────────────────────────────────────────────

# 基线 JSON 用英文严重度，旧 YAML 映射也是英文；对外统一输出中文标签。
_COMPLIANCE_SEVERITY_LABELS = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
}

# 对外统一输出中文严重度标签；已转换过的中文标签原样保留。
_COMPLIANCE_SEVERITY_VALUES = set(_COMPLIANCE_SEVERITY_LABELS.values())


def _compliance_severity_label(value: str) -> str:
    """把基线 JSON 的英文严重度或已转换的中文标签统一成中文标签。"""
    if value in _COMPLIANCE_SEVERITY_LABELS:
        return _COMPLIANCE_SEVERITY_LABELS[value]
    if value in _COMPLIANCE_SEVERITY_VALUES:
        return value
    return "中危"


def _compliance_checker():
    """构造合规检查器（延迟导入，避免服务启动时加载核心依赖）。"""
    from opensca_scanner.core.compliance.checker import ComplianceChecker

    return ComplianceChecker()


# 历史别名 → 当前基线 id。
# `ComplianceChecker` 早期用 `dbll` / `financial` 指代等保与金融基线（值都指向同一个
# JSON），后来 JSON 里的规范 id 变成 `dbll_v2` / `financial_2024`。老调用方仍在传别名，
# 直接按"未知基线"拒绝会让他们从可用变成 400——这里做一次解析，别名继续可用。
# 别名**不**出现在 `list_baselines()`：界面只该看到规范 id。
_BASELINE_ALIASES: dict[str, str] = {
    "dbll": "dbll_v2",
    "financial": "financial_2024",
}


def _resolve_baseline(checker, baseline: str) -> str:
    """把基线 id（含历史别名）解析成规范 id；未知值 400 并列出可用 id。

    为什么要显式拒绝：`ComplianceChecker.check()` 对未知基线会静默回退到默认基线
    （dengbao_general），若不校验，用户传错 id 会拿到一份「看起来正常」但不属于该基线的控制项。
    """
    if not baseline:
        return ""
    legal_ids = [b["id"] for b in checker.list_baselines()]
    resolved = _BASELINE_ALIASES.get(baseline, baseline)
    if resolved not in legal_ids:
        raise HTTPException(
            status_code=400,
            detail=(
                f"未知的合规基线: {baseline}；可用基线: "
                f"{', '.join(legal_ids) if legal_ids else '（无）'}"
            ),
        )
    return resolved


@_api_router.get("/compliance/baselines", response_model=list[ComplianceBaselineItem])
def list_compliance_baselines(
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[ComplianceBaselineItem]:
    """获取可选的行业合规基线列表（id / 名称 / 描述）。"""
    return [
        ComplianceBaselineItem(**baseline)
        for baseline in _compliance_checker().list_baselines()
    ]


@_api_router.get("/compliance/controls", response_model=list[ComplianceControlItem])
def list_compliance_controls(
    baseline: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[ComplianceControlItem]:
    """获取合规控制项定义列表。

    Args:
        baseline: 可选基线 id（见 ``GET /compliance/baselines``）。缺省时使用默认基线
            ``dengbao_general``（等保 2.0 通用要求），响应与历史版本一致。

    Raises:
        HTTPException: 基线 id 未知时返回 400 并列出可用 id。
    """
    checker = _compliance_checker()
    # 缺省与显式 dengbao_general 走同一条取数路径，保证响应逐字节一致。
    resolved = _resolve_baseline(checker, baseline) or checker.baseline_id
    controls = checker.check([], baseline_id=resolved)
    return [
        ComplianceControlItem(
            id=item["id"],
            name=item["name"],
            description=item.get("description", ""),
            evaluation_items=item.get("evaluation_items", []),
            status="未覆盖",
            severity=_compliance_severity_label(
                item.get("severity", "medium")
            ),
        )
        for item in controls
    ]


@_api_router.get("/compliance/check/{scan_id}", response_model=ComplianceCheckResponse)
def check_compliance(
    scan_id: str,
    baseline: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ComplianceCheckResponse:
    """根据扫描结果执行合规检查。

    Args:
        scan_id: 扫描任务 ID
        baseline: 可选基线 id；缺省时使用默认基线 ``dengbao_general``（等保 2.0 通用要求）

    Returns:
        合规检查结果
    """
    # 获取扫描结果
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(
            status_code=404,
            detail=f"扫描任务不存在: {scan_id}",
        )

    if result.get("status") != "completed":
        return ComplianceCheckResponse(
            project_name=result.get("project_name", ""),
            scan_id=scan_id,
            overall_status=f"扫描未完成 (状态: {result.get('status', 'unknown')})",
        )

    stored_findings = [
        _finding_dict_to_object(f)
        for f in _storage.list_findings()
        if f.get("scan_id") == scan_id
    ]

    return _build_compliance_check_response(
        stored_findings,
        baseline=baseline,
        project_name=result.get("project_name", ""),
        scan_id=scan_id,
    )


# POST /compliance/check-findings 的单次请求 findings 上限。
# 为什么有上限：载荷来自外部调用方，超大批量会放大 CPU/内存（每个 finding 都会进入
# 每条控制项的匹配循环）。10000 条与 Spring 侧从 finding 表读取的上限一致，覆盖正常
# 项目全量历史发现，同时拒绝明显滥用；超限返回可读 400。
_MAX_COMPLIANCE_CHECK_FINDINGS = 10_000


def _build_compliance_check_response(
    findings: list[Finding],
    *,
    baseline: str,
    project_name: str,
    scan_id: str,
) -> ComplianceCheckResponse:
    """按基线执行合规检查并组装响应（GET/POST 两个入口共用，保证响应一致）。"""
    # 执行合规检查（显式基线先校验，避免静默回退到默认基线）
    checker = _compliance_checker()
    resolved = _resolve_baseline(checker, baseline) or checker.baseline_id
    controls = checker.check(findings, baseline_id=resolved)
    # 与 /controls 一致：对外统一输出中文严重度标签。
    controls = [
        {**c, "severity": _compliance_severity_label(c.get("severity", "medium"))}
        for c in controls
    ]

    # 统计
    compliant = sum(1 for c in controls if c["status"] == "符合")
    partial = sum(1 for c in controls if c["status"] == "部分符合")
    non_compliant = sum(1 for c in controls if c["status"] == "不符合")
    uncovered = sum(1 for c in controls if c["status"] == "未覆盖")

    # 确定整体状态
    if non_compliant > 0:
        overall_status = "不符合"
    elif partial > 0:
        overall_status = "部分符合"
    elif compliant > 0:
        overall_status = "符合"
    else:
        overall_status = "未覆盖"

    return ComplianceCheckResponse(
        project_name=project_name,
        scan_id=scan_id,
        controls=[ComplianceControlItem(**c) for c in controls],
        compliant_count=compliant,
        partial_count=partial,
        non_compliant_count=non_compliant,
        uncovered_count=uncovered,
        total_count=len(controls),
        overall_status=overall_status,
    )


@_api_router.post(
    "/compliance/check-findings", response_model=ComplianceCheckResponse
)
def check_compliance_findings(
    req: ComplianceCheckFindingsRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> ComplianceCheckResponse:
    """按调用方传入的 finding 列表执行合规检查。

    为什么需要：扫描服务的内存结果库 ``_storage`` 不是持久的，历史扫描会查不到。
    Spring 从自己的持久化 ``finding`` 表构建本请求体，即可对历史扫描重新判定。

    Args:
        req: findings（原始 Finding 字典列表）、可选 baseline、project_name、scan_id

    Returns:
        与 ``GET /compliance/check/{scan_id}`` 相同形状的合规检查结果

    Raises:
        HTTPException: findings 数量超过上限（400）或基线 id 未知（400）。
    """
    if len(req.findings) > _MAX_COMPLIANCE_CHECK_FINDINGS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"findings 数量超过上限: {len(req.findings)} > "
                f"{_MAX_COMPLIANCE_CHECK_FINDINGS}"
            ),
        )
    findings = [_finding_dict_to_object(f) for f in req.findings]
    return _build_compliance_check_response(
        findings,
        baseline=req.baseline,
        project_name=req.project_name,
        scan_id=req.scan_id,
    )


# ─────────────────────────────────────────────
# 资产清单端点（Task 1）
# ─────────────────────────────────────────────


@_api_router.get("/assets")
def list_assets(
    project: str = "",
    supplier_id: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取所有资产清单（从已完成扫描中聚合）。"""
    assets = _filter_scope(_storage.list_assets(), user)
    if project:
        assets = [
            a for a in assets
            if a.get("project") == project or project in a.get("project_names", [])
        ]
    if supplier_id:
        assets = [a for a in assets if a.get("supplier_id") == supplier_id]
    if not assets and _can_use_mock_data():
        assets = _get_mock_assets()
    return assets


@_api_router.get("/assets/{component_id}")
def get_asset_detail(
    component_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """获取资产详情。"""
    for asset in _storage.list_assets():
        if str(asset.get("id")) == component_id:
            _ensure_scope_access(asset, user, detail="无权访问该资产")
            return asset
    if _can_use_mock_data():
        for asset in _get_mock_assets():
            if str(asset.get("id")) == component_id:
                return asset
    raise HTTPException(status_code=404, detail=f"组件不存在: {component_id}")


@_api_router.post("/assets")
def upsert_asset(
    req: AssetUpsertRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """创建或更新资产/组件档案。"""
    data = _apply_scope_defaults(req.model_dump(), user)
    project_scope = _project_scope(data.get("project_id", ""), data.get("project", ""))
    for key in ("tenant_id", "workspace_id", "project_id"):
        if not data.get(key) and project_scope.get(key):
            data[key] = project_scope[key]
    _ensure_scope_access(data, user, write=True, detail="无权维护该资产")
    asset = _storage.upsert_asset(data)
    _storage.add_audit_event(
        {
            "action": "asset_upserted",
            "tenant_id": asset.get("tenant_id", ""),
            "workspace_id": asset.get("workspace_id", ""),
            "project_id": asset.get("project_id", ""),
            "project_name": asset.get("project", req.project),
            "asset_id": asset.get("id", ""),
            "component": asset.get("name", req.name),
            "created_at": _now(),
        }
    )
    return {"status": "ok", "asset": asset}


@_api_router.delete("/assets/{component_id}")
def delete_asset(
    component_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """删除手工维护的资产档案。扫描归档资产不会被此接口批量删除。"""
    for asset in _storage.list_assets():
        if str(asset.get("id")) == str(component_id):
            _ensure_scope_access(asset, user, write=True, detail="无权删除该资产")
            break
    deleted = _storage.delete_asset(component_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"资产不存在或不可删除: {component_id}")
    _storage.add_audit_event(
        {
            "action": "asset_deleted",
            "asset_id": component_id,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "asset_id": component_id}


@_api_router.get("/suppliers")
def list_suppliers(
    tenant_id: str = "",
    workspace_id: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取供应商档案列表。"""
    suppliers = _filter_scope(_storage.list_suppliers(), user)
    if tenant_id:
        suppliers = [s for s in suppliers if s.get("tenant_id", "") == tenant_id]
    if workspace_id:
        suppliers = [s for s in suppliers if s.get("workspace_id", "") == workspace_id]
    return suppliers


@_api_router.post("/suppliers")
def upsert_supplier(
    req: SupplierUpsertRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """创建或更新供应商档案。"""
    data = _apply_scope_defaults(req.model_dump(), user)
    _ensure_scope_access(data, user, write=True, detail="无权维护该供应商")
    supplier = _storage.upsert_supplier(data)
    _storage.add_audit_event(
        {
            "action": "supplier_upserted",
            "tenant_id": supplier.get("tenant_id", ""),
            "workspace_id": supplier.get("workspace_id", ""),
            "project_name": "",
            "supplier_id": supplier.get("supplier_id", ""),
            "supplier_name": supplier.get("name", ""),
            "created_at": _now(),
        }
    )
    return {"status": "ok", "supplier": supplier}


@_api_router.delete("/suppliers/{supplier_id}")
def delete_supplier(
    supplier_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """删除供应商档案。"""
    for supplier in _storage.list_suppliers():
        if supplier.get("supplier_id") == supplier_id:
            _ensure_scope_access(supplier, user, write=True, detail="无权删除该供应商")
            break
    deleted = _storage.delete_supplier(supplier_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"供应商不存在: {supplier_id}")
    _storage.add_audit_event(
        {
            "action": "supplier_deleted",
            "supplier_id": supplier_id,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "supplier_id": supplier_id}


def _get_mock_assets() -> list[dict]:
    """返回模拟资产数据（用于前端开发）。"""
    if not _can_use_mock_data():
        return []
    return [
        {"id": "1", "name": "lodash", "version": "4.17.21", "ecosystem": "npm", "projects": 3, "vulns": 5, "critical": 2, "score": 92, "license": "MIT"},
        {"id": "2", "name": "axios", "version": "0.27.2", "ecosystem": "npm", "projects": 2, "vulns": 4, "critical": 1, "score": 85, "license": "MIT"},
        {"id": "3", "name": "jackson-databind", "version": "2.13.4", "ecosystem": "Java", "projects": 4, "vulns": 6, "critical": 3, "score": 78, "license": "Apache 2.0"},
        {"id": "4", "name": "spring-core", "version": "5.3.24", "ecosystem": "Java", "projects": 3, "vulns": 3, "critical": 1, "score": 72, "license": "Apache 2.0"},
        {"id": "5", "name": "requests", "version": "2.28.1", "ecosystem": "Python", "projects": 2, "vulns": 2, "critical": 0, "score": 65, "license": "Apache 2.0"},
        {"id": "6", "name": "golang.org/x/net", "version": "0.5.0", "ecosystem": "Go", "projects": 2, "vulns": 3, "critical": 1, "score": 70, "license": "BSD"},
        {"id": "7", "name": "express", "version": "4.18.2", "ecosystem": "npm", "projects": 3, "vulns": 2, "critical": 0, "score": 88, "license": "MIT"},
        {"id": "8", "name": "boto3", "version": "1.26.0", "ecosystem": "Python", "projects": 1, "vulns": 1, "critical": 0, "score": 55, "license": "Apache 2.0"},
        {"id": "9", "name": "react", "version": "18.2.0", "ecosystem": "npm", "projects": 2, "vulns": 0, "critical": 0, "score": 15, "license": "MIT"},
        {"id": "10", "name": "log4j-core", "version": "2.20.0", "ecosystem": "Java", "projects": 3, "vulns": 8, "critical": 4, "score": 95, "license": "Apache 2.0"},
    ]


# ─────────────────────────────────────────────
# SBOM 端点（Task 1）
# ─────────────────────────────────────────────


@_api_router.get("/sbom")
def list_sbom_projects(
    project: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取 SBOM 项目列表。"""
    records = _filter_scope(_storage.list_sbom_records(), user)
    if project:
        records = [
            r for r in records
            if r.get("project_name") == project or r.get("project_id") == project
        ]
    if records:
        projects = []
        for record in records:
            sbom_data = record.get("sbom_data", {}) or {}
            metadata = record.get("metadata", {}) or {}
            projects.append(
                {
                    "id": record.get("id", ""),
                    "tenant_id": record.get("tenant_id", ""),
                    "workspace_id": record.get("workspace_id", ""),
                    "project": record.get("project_name", ""),
                    "project_id": record.get("project_id", ""),
                    "version": record.get("version", "1.5"),
                    "format": record.get("format", "cyclonedx"),
                    "generated": record.get("created_at", ""),
                    "components": metadata.get(
                        "total_components",
                        _component_count_from_sbom(sbom_data),
                    ),
                    "dependencies": metadata.get(
                        "dependencies",
                        _dependency_count_from_sbom(sbom_data),
                    ),
                    "level": metadata.get("level", metadata.get("risk_level", "unknown")),
                    "scan_id": record.get("scan_id", ""),
                    "source": record.get("source", "upload"),
                }
            )
        return projects

    projects = []
    for sid, info in _storage.list_all().items():
        if sid.startswith("_") or info.get("status") != "completed":
            continue
        if not _can_access_scope(info, user):
            continue
        result = _storage.get_result(sid) or {}
        projects.append(
            {
                "project": info.get("project_name", ""),
                "version": result.get("engine", {}).get("version", ""),
                "generated": info.get("completed_at", info.get("created_at", "")),
                "components": info.get("total_components", 0),
                "level": info.get("overall_level", ""),
                "scan_id": sid,
            }
        )
    if projects:
        return projects
    return [
        {"project": "spring-boot-app", "version": "v1.2.0", "generated": "2026-06-13 14:30", "components": 156, "level": "medium"},
        {"project": "react-frontend", "version": "v2.0.1", "generated": "2026-06-13 13:20", "components": 89, "level": "low"},
        {"project": "node-api-service", "version": "v3.1.0", "generated": "2026-06-13 11:45", "components": 234, "level": "critical"},
        {"project": "python-ml-pipeline", "version": "v1.0.0", "generated": "2026-06-12 16:10", "components": 67, "level": "medium"},
        {"project": "go-micro-service", "version": "v0.9.5", "generated": "2026-06-12 10:00", "components": 45, "level": "safe"},
    ]


@_api_router.post("/sbom")
def upload_sbom(
    req: SBOMUploadRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """上传并归档 CycloneDX 等 SBOM JSON 数据。"""
    sbom_data = req.sbom_data
    if not isinstance(sbom_data, dict) or not sbom_data:
        raise HTTPException(status_code=400, detail="sbom_data 不能为空")
    data = _apply_scope_defaults(req.model_dump(), user)
    project_scope = _project_scope(data.get("project_id", ""), data.get("project_name", ""))
    for key in ("tenant_id", "workspace_id", "project_id"):
        if not data.get(key) and project_scope.get(key):
            data[key] = project_scope[key]
    _ensure_scope_access(data, user, write=True, detail="无权归档该项目 SBOM")
    record = _storage.set_sbom_record(
        {
            "tenant_id": data.get("tenant_id", ""),
            "workspace_id": data.get("workspace_id", ""),
            "project_id": data.get("project_id", ""),
            "project_name": data.get("project_name", ""),
            "scan_id": data.get("scan_id", ""),
            "format": data.get("format", "cyclonedx"),
            "version": data.get("version", "1.5"),
            "source": data.get("source", "upload"),
            "sbom_data": sbom_data,
            "metadata": {
                **data.get("metadata", {}),
                "total_components": data.get("metadata", {}).get(
                    "total_components",
                    _component_count_from_sbom(sbom_data),
                ),
                "dependencies": data.get("metadata", {}).get(
                    "dependencies",
                    _dependency_count_from_sbom(sbom_data),
                ),
            },
        }
    )
    _storage.add_audit_event(
        {
            "scan_id": data.get("scan_id", ""),
            "tenant_id": data.get("tenant_id", ""),
            "workspace_id": data.get("workspace_id", ""),
            "action": "sbom_uploaded",
            "project_name": data.get("project_name", ""),
            "project_id": data.get("project_id", ""),
            "sbom_id": record.get("id", ""),
            "total_components": record.get("metadata", {}).get("total_components", 0),
            "created_at": _now(),
        }
    )
    return {"status": "ok", "sbom": record}


def _component_identity(component: dict[str, Any]) -> str:
    purl = component.get("purl", "")
    if purl:
        base_purl = purl.rsplit("@", 1)[0] if "@" in purl else purl
        return f"purl:{base_purl}"
    name = component.get("name", "")
    group = component.get("group", "") or component.get("vendor", "")
    return f"name:{group}/{name}"


def _component_license(component: dict[str, Any]) -> str:
    if component.get("license"):
        return str(component.get("license"))
    if component.get("license_spdx_id"):
        return str(component.get("license_spdx_id"))
    licenses = component.get("licenses")
    if isinstance(licenses, list) and licenses:
        first = licenses[0] if isinstance(licenses[0], dict) else {}
        lic = first.get("license", {}) if isinstance(first, dict) else {}
        if isinstance(lic, dict):
            return lic.get("id") or lic.get("name") or ""
    return component.get("license_name", "")


def _find_sbom_record(ref: str, user: dict[str, Any] | None) -> dict[str, Any]:
    for record in _storage.list_sbom_records():
        if (
            str(record.get("id")) == ref
            or str(record.get("scan_id")) == ref
            or record.get("project_id") == ref
            or record.get("project_name") == ref
        ):
            _ensure_scope_access(record, user, detail="无权访问该 SBOM")
            return record
    raise HTTPException(status_code=404, detail=f"SBOM 不存在: {ref}")


@_api_router.get("/sbom/compare")
def compare_sbom(
    base: str,
    target: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """比较两个 SBOM 归档的组件差异。"""
    base_record = _find_sbom_record(base, user)
    target_record = _find_sbom_record(target, user)
    base_components = base_record.get("sbom_data", {}).get("components", []) or []
    target_components = target_record.get("sbom_data", {}).get("components", []) or []
    base_map = {
        _component_identity(c): c
        for c in base_components
        if isinstance(c, dict)
    }
    target_map = {
        _component_identity(c): c
        for c in target_components
        if isinstance(c, dict)
    }
    added = [target_map[k] for k in sorted(set(target_map) - set(base_map))]
    removed = [base_map[k] for k in sorted(set(base_map) - set(target_map))]
    changed = []
    license_changed = []
    for key in sorted(set(base_map) & set(target_map)):
        old = base_map[key]
        new = target_map[key]
        old_license = _component_license(old)
        new_license = _component_license(new)
        if old.get("version") != new.get("version"):
            changed.append(
                {
                    "identity": key,
                    "name": new.get("name", old.get("name", "")),
                    "from_version": old.get("version", ""),
                    "to_version": new.get("version", ""),
                    "purl": new.get("purl", old.get("purl", "")),
                }
            )
        if old_license != new_license:
            license_changed.append(
                {
                    "identity": key,
                    "name": new.get("name", old.get("name", "")),
                    "from_license": old_license,
                    "to_license": new_license,
                    "purl": new.get("purl", old.get("purl", "")),
                }
            )
    return {
        "base": {
            "id": base_record.get("id", ""),
            "project": base_record.get("project_name", ""),
            "scan_id": base_record.get("scan_id", ""),
        },
        "target": {
            "id": target_record.get("id", ""),
            "project": target_record.get("project_name", ""),
            "scan_id": target_record.get("scan_id", ""),
        },
        "counts": {
            "base_components": len(base_components),
            "target_components": len(target_components),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "license_changed": len(license_changed),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
        "license_changed": license_changed,
    }


@_api_router.get("/sbom/{project_name}")
def get_sbom_detail(
    project_name: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """获取项目的 SBOM 详情（含组件列表和依赖树）。"""
    for record in _storage.list_sbom_records():
        if (
            record.get("project_name") == project_name
            or record.get("project_id") == project_name
            or str(record.get("id")) == project_name
            or str(record.get("scan_id")) == project_name
        ):
            _ensure_scope_access(record, user, detail="无权访问该 SBOM")
            sbom_data = record.get("sbom_data", {}) or {}
            components = sbom_data.get("components", [])
            dependencies = sbom_data.get("dependencies", [])
            metadata = record.get("metadata", {}) or {}
            return {
                "id": record.get("id", ""),
                "tenant_id": record.get("tenant_id", ""),
                "workspace_id": record.get("workspace_id", ""),
                "project": record.get("project_name", project_name),
                "project_id": record.get("project_id", ""),
                "format": record.get("format", "cyclonedx"),
                "version": record.get("version", "1.5"),
                "generated": record.get("created_at", ""),
                "components": len(components) if isinstance(components, list) else 0,
                "dependencies": len(dependencies) if isinstance(dependencies, list) else 0,
                "hashes": any(
                    bool(c.get("hashes"))
                    for c in components
                    if isinstance(c, dict)
                ) if isinstance(components, list) else False,
                "signed": bool(metadata.get("signed") or sbom_data.get("signature")),
                "ecosystems": sorted({
                    c.get("type", "") or c.get("language", "") or c.get("ecosystem", "")
                    for c in components
                    if isinstance(c, dict) and (
                        c.get("type") or c.get("language") or c.get("ecosystem")
                    )
                }) if isinstance(components, list) else [],
                "top_components": [
                    {
                        "name": c.get("name", ""),
                        "version": c.get("version", ""),
                        "purl": c.get("purl", ""),
                        "license": (
                            c.get("license")
                            or c.get("license_spdx_id")
                            or c.get("license_name", "")
                        ),
                        "hashes": "SHA-256" if c.get("hashes") else "",
                    }
                    for c in (components[:20] if isinstance(components, list) else [])
                    if isinstance(c, dict)
                ],
                "scan_id": record.get("scan_id", ""),
                "source": record.get("source", "upload"),
                "metadata": metadata,
            }
    for sid, info in _storage.list_all().items():
        if sid.startswith("_"):
            continue
        if info.get("project_name") != project_name and sid != project_name:
            continue
        _ensure_scope_access(info, user, detail="无权访问该 SBOM")
        result = _storage.get_result(sid) or {}
        sbom = result.get("sbom", [])
        return {
            "project": info.get("project_name", project_name),
            "format": "CycloneDX 1.5",
            "generated": info.get("completed_at", info.get("created_at", "")),
            "components": len(sbom) or info.get("total_components", 0),
            "dependencies": len(sbom),
            "hashes": True,
            "signed": bool(result.get("signature")),
            "ecosystems": sorted({
                c.get("language", "") or c.get("ecosystem", "")
                for c in result.get("components", [])
                if c.get("language") or c.get("ecosystem")
            }),
            "top_components": [
                {
                    "name": c.get("name", ""),
                    "version": c.get("version", ""),
                    "purl": c.get("purl", ""),
                    "license": c.get("license_spdx_id") or c.get("license_name", ""),
                    "hashes": "SHA-256" if c.get("hashes") else "",
                }
                for c in (result.get("components", [])[:20] or sbom[:20])
            ],
            "scan_id": sid,
        }
    if not _can_use_mock_data():
        raise HTTPException(status_code=404, detail=f"SBOM 不存在: {project_name}")

    # 返回模拟 SBOM 详情
    component_count = {"spring-boot-app": 156, "react-frontend": 89, "node-api-service": 234, "python-ml-pipeline": 67, "go-micro-service": 45}
    count = component_count.get(project_name, 50)
    return {
        "project": project_name,
        "format": "CycloneDX 1.5",
        "generated": "2026-06-13 14:30",
        "components": count,
        "dependencies": count + 10,
        "hashes": True,
        "signed": True,
        "ecosystems": ["npm", "Python", "Java", "Go", "Rust"][:max(1, count // 50)],
        "top_components": [
            {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "license": "MIT", "hashes": "SHA-256"},
            {"name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2", "license": "MIT", "hashes": "SHA-256"},
            {"name": "axios", "version": "0.27.2", "purl": "pkg:npm/axios@0.27.2", "license": "MIT", "hashes": "SHA-256"},
        ],
    }


# ─────────────────────────────────────────────
# 风险发现端点（Task 2）
# ─────────────────────────────────────────────


def _get_mock_findings() -> list[dict]:
    """返回模拟风险发现数据。"""
    severities = ["极危", "高危", "中危", "低危"]
    statuses = ["待处理", "处理中", "已修复", "已忽略"]
    types = ["CVE", "恶意包", "许可证违规", "已弃用"]
    projects = ["spring-boot-app", "react-frontend", "node-api-service", "python-ml-pipeline", "go-micro-service"]
    titles = [
        "Apache Log4j 远程代码执行漏洞", "Spring Framework 表达式注入",
        "lodash 原型污染漏洞", "axios SSRF 漏洞",
        "Python urllib3 请求伪造", "Jackson 反序列化漏洞",
        "OpenSSL 缓冲区溢出", "Express 中间件绕过",
        "Golang net/http 请求走私", "React 跨站脚本漏洞",
    ]
    components = ["lodash", "axios", "jackson-databind", "spring-core", "openssl", "log4j-core", "requests", "express", "golang.org/x/net", "serde"]
    cvss_map = {"极危": 9.8, "高危": 7.5, "中危": 5.2, "低危": 3.1}
    return [
        {
            "id": i + 1,
            "cveId": f"CVE-2024-{1000 + i:04d}",
            "title": titles[i % 10],
            "severity": severities[i % 4],
            "cvss": cvss_map[severities[i % 4]],
            "component": components[i % 10],
            "project": projects[i % 5],
            "status": statuses[i % 4],
            "type": types[i % 4],
            "affectedVersion": ["<=4.17.20", "<=0.27.2", "<=2.13.4", "<=5.3.24", "<=1.1.1t", "<=2.20.0", "<=2.28.1", "<=4.18.2", "<=0.5.0", "<=1.0.160"][i % 10],
            "fixedVersion": ["4.17.21", "0.28.0", "2.15.0", "5.3.25", "1.1.1u", "2.21.0", "2.28.2", "4.18.3", "0.6.0", "1.0.161"][i % 10],
        }
        for i in range(20)
    ]


@_api_router.get("/findings")
def list_findings(
    severity: str = "",
    status: str = "",
    project: str = "",
    component: str = "",
    search: str = "",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取风险发现列表（带筛选参数）。"""
    stored = _filter_scope(_storage.list_findings(), user)
    findings = stored or (_get_mock_findings() if _can_use_mock_data() else [])
    if severity:
        findings = [f for f in findings if f["severity"] == severity]
    if status:
        findings = [f for f in findings if f["status"] == status]
    if project:
        findings = [f for f in findings if f["project"] == project]
    if component:
        findings = [f for f in findings if component.lower() in f["component"].lower()]
    if search:
        findings = [f for f in findings if search.lower() in f["title"].lower() or search.lower() in f["cveId"].lower()]
    return findings


@_api_router.get("/findings/{finding_id}")
def get_finding_detail(
    finding_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """获取发现详情。"""
    stored = _filter_scope(_storage.list_findings(), user)
    findings = stored or (_get_mock_findings() if _can_use_mock_data() else [])
    for f in findings:
        if str(f.get("id")) == str(finding_id) or str(f.get("cveId")) == str(finding_id):
            return f
    raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")


def _get_scoped_finding(finding_id: str, user: dict[str, Any] | None) -> dict[str, Any]:
    for finding in _storage.list_findings():
        if (
            str(finding.get("id")) == str(finding_id)
            or str(finding.get("cveId")) == str(finding_id)
        ):
            _ensure_scope_access(finding, user, write=True, detail="无权维护该风险发现")
            return finding
    raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")


@_api_router.put("/findings/{finding_id}/status")
def update_finding_status(
    finding_id: str,
    req: FindingStatusUpdate,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """更新风险发现状态，支撑确认、整改、复测和关闭流程。"""
    allowed = {
        "待确认",
        "已确认",
        "整改中",
        "已复测",
        "已关闭",
        "接受风险",
        "误报",
        "待处理",
        "处理中",
        "已修复",
        "已忽略",
    }
    if req.status not in allowed:
        raise HTTPException(status_code=400, detail=f"不支持的状态: {req.status}")
    _get_scoped_finding(finding_id, user)
    updated = _storage.update_finding_status(
        finding_id,
        req.status,
        req.comment,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")
    _storage.add_audit_event(
        {
            "scan_id": updated.get("scan_id", ""),
            "tenant_id": updated.get("tenant_id", ""),
            "workspace_id": updated.get("workspace_id", ""),
            "project_id": updated.get("project_id", ""),
            "action": "finding_status_updated",
            "project_name": updated.get("project", ""),
            "finding_id": finding_id,
            "status": req.status,
            "comment": req.comment,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "finding": updated}


@_api_router.put("/findings/status")
def bulk_update_finding_status(
    req: BulkFindingStatusUpdate,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """批量更新风险发现状态，用于复核工作台批量操作。"""
    if not req.finding_ids:
        raise HTTPException(status_code=400, detail="finding_ids 不能为空")
    updated = []
    missing = []
    for finding_id in req.finding_ids:
        _get_scoped_finding(finding_id, user)
        item = _storage.update_finding_status(finding_id, req.status, req.comment)
        if item:
            updated.append(item)
        else:
            missing.append(finding_id)
    _storage.add_audit_event(
        {
            "action": "finding_status_bulk_updated",
            "finding_ids": req.finding_ids,
            "status": req.status,
            "comment": req.comment,
            "updated_count": len(updated),
            "missing": missing,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "updated": updated, "missing": missing}


@_api_router.post("/findings/{finding_id}/review")
def add_finding_review(
    finding_id: str,
    req: FindingReviewRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """新增人工复核记录，支持误报、接受风险、确认整改等评估动作。"""
    reviewer = req.reviewer or ((user or {}).get("username", "")) or "anonymous"
    status = req.status
    decision_status_map = {
        "confirmed": "已确认",
        "false_positive": "误报",
        "accepted": "接受风险",
        "remediating": "整改中",
        "retested": "已复测",
        "closed": "已关闭",
    }
    if not status:
        status = decision_status_map.get(req.decision, "")
    finding = _get_scoped_finding(finding_id, user)
    review = {
        "reviewer": reviewer,
        "decision": req.decision,
        "status": status,
        "comment": req.comment,
        "evidence": req.evidence,
    }
    updated = _storage.add_finding_review(finding_id, review)
    if not updated:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")
    _storage.add_audit_event(
        {
            "scan_id": updated.get("scan_id", ""),
            "tenant_id": updated.get("tenant_id", finding.get("tenant_id", "")),
            "workspace_id": updated.get("workspace_id", finding.get("workspace_id", "")),
            "project_id": updated.get("project_id", finding.get("project_id", "")),
            "action": "finding_review_added",
            "project_name": updated.get("project", ""),
            "finding_id": finding_id,
            "reviewer": reviewer,
            "decision": req.decision,
            "status": status,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "finding": updated}


@_api_router.post("/findings/{finding_id}/review-sign")
def sign_finding_review(
    finding_id: str,
    req: FindingSignRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """电子签名复核记录。

    支持姓名 + 密码验证的电子签名，签名记录写入审计日志。
    签名验证规则：
    - signer_password 与用户密码匹配（或等于 "SIGN_CONFIRM" 作快速确认）
    - 签名记录包含 signer_name + signed_at
    """
    if not req.signer_name.strip():
        raise HTTPException(status_code=400, detail="签名者姓名不能为空")

    # 验证签名密码：不再接受固定确认词 SIGN_CONFIRM（等同口令后门）；
    # 开启认证时签名者必须为当前登录用户，禁止代签。
    username = req.signer_name.strip()
    if user is not None:
        current_username = str(user.get("username") or "")
        if current_username and username != current_username:
            raise HTTPException(status_code=403, detail="签名者必须为当前登录用户")
        username = current_username or username
    password_ok = False
    try:
        from opensca_scanner.service.auth import _USERS, _verify_password
        record = _USERS.get(username)
        if record and _verify_password(
            req.signer_password or "", str(record.get("password") or "")
        ):
            password_ok = True
    except Exception as exc:
        logger.debug("VEX 签名用户表加载失败（按验证失败处理）: %s", exc)

    if not password_ok:
        raise HTTPException(status_code=403, detail="签名密码验证失败")

    # 获取 finding
    finding = _get_scoped_finding(finding_id, user)
    if not finding:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")

    # 构建签名记录
    signed_at = _now()
    signature = {
        "signer_name": req.signer_name,
        "signed_at": signed_at,
        "decision": req.decision,
        "status": req.status or req.decision,
        "comment": req.comment,
    }

    # 写入审计日志
    _storage.add_audit_event({
        "scan_id": finding.get("scan_id", ""),
        "tenant_id": finding.get("tenant_id", ""),
        "workspace_id": finding.get("workspace_id", ""),
        "project_id": finding.get("project_id", ""),
        "finding_id": finding_id,
        "action": "finding_signed",
        "signer_name": req.signer_name,
        "decision": req.decision,
        "signed_at": signed_at,
        "created_at": _now(),
    })

    return {
        "status": "ok",
        "finding_id": finding_id,
        "signature": signature,
        "message": f"电子签名完成，签署人: {req.signer_name}",
    }


@_api_router.post("/findings/{finding_id}/retest")
def add_finding_retest(
    finding_id: str,
    req: FindingRetestRequest,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """新增风险复测记录，并可同步更新发现状态。"""
    finding = _get_scoped_finding(finding_id, user)
    tester = req.tester or ((user or {}).get("username", "")) or "anonymous"
    retest = {
        "tester": tester,
        "result": req.result,
        "status": req.status,
        "comment": req.comment,
        "evidence": req.evidence,
    }
    updated = _storage.add_finding_retest(finding_id, retest)
    if not updated:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")
    _storage.add_audit_event(
        {
            "scan_id": updated.get("scan_id", finding.get("scan_id", "")),
            "tenant_id": updated.get("tenant_id", finding.get("tenant_id", "")),
            "workspace_id": updated.get("workspace_id", finding.get("workspace_id", "")),
            "project_id": updated.get("project_id", finding.get("project_id", "")),
            "action": "finding_retest_added",
            "project_name": updated.get("project", finding.get("project", "")),
            "finding_id": finding_id,
            "tester": tester,
            "result": req.result,
            "status": req.status,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "finding": updated}


# ─────────────────────────────────────────────
# 策略配置端点（Task 2）
# ─────────────────────────────────────────────


# 内存策略存储（生产环境应持久化到数据库）
_scoring_policy = {
    "weights": {
        "vulnerability_density": 30,
        "exploit_difficulty": 20,
        "license_risk": 10,
        "source_risk": 15,
        "version_policy": 10,
        "malicious_risk": 15,
    },
    "thresholds": {
        "block_score": 40,  # 低于此分数阻断
        "warn_score": 60,   # 低于此分数警告
        "critical_vulns_block": 1,  # 极危漏洞数 >= 此值阻断
        "high_vulns_warn": 3,       # 高危漏洞数 >= 此值警告
    },
    "gates": {
        "block_malicious": True,
        "block_critical_license": True,
        "block_cvss_9plus": True,
    },
    "policies": [
        {"name": "默认安全策略", "riskThreshold": 60, "blockMalicious": True, "blockLicense": False, "blockHighVulns": 3, "status": "启用"},
        {"name": "严格策略", "riskThreshold": 40, "blockMalicious": True, "blockLicense": True, "blockHighVulns": 1, "status": "启用"},
        {"name": "宽松策略", "riskThreshold": 80, "blockMalicious": False, "blockLicense": False, "blockHighVulns": 5, "status": "禁用"},
    ],
}


@_api_router.get("/policy")
def get_policy(
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """获取当前策略配置。"""
    return _load_named_config("scoring_policy", _scoring_policy)


@_api_router.put("/policy/weights")
def update_policy_weights(
    weights: dict,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """更新评分权重配置。"""
    policy = _load_named_config("scoring_policy", _scoring_policy)
    policy.setdefault("weights", {}).update(weights)
    # 归一化总和为 100
    total = sum(policy["weights"].values())
    if total > 0 and total != 100:
        for k in policy["weights"]:
            policy["weights"][k] = round(policy["weights"][k] / total * 100)
    _save_named_config("scoring_policy", policy, user, "policy_weights_updated")
    return {"status": "ok", "weights": policy["weights"]}


@_api_router.put("/policy/thresholds")
def update_policy_thresholds(
    thresholds: dict,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """更新策略阈值配置。"""
    policy = _load_named_config("scoring_policy", _scoring_policy)
    policy.setdefault("thresholds", {}).update(thresholds)
    _save_named_config("scoring_policy", policy, user, "policy_thresholds_updated")
    return {"status": "ok", "thresholds": policy["thresholds"]}


@_api_router.put("/policy/gates")
def update_policy_gates(
    gates: dict,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> dict:
    """更新策略闸门配置。"""
    policy = _load_named_config("scoring_policy", _scoring_policy)
    policy.setdefault("gates", {}).update(gates)
    _save_named_config("scoring_policy", policy, user, "policy_gates_updated")
    return {"status": "ok", "gates": policy["gates"]}


# ─────────────────────────────────────────────
# 报告中心端点（Task 2）
# ─────────────────────────────────────────────


@_api_router.get("/reports")
def list_reports(
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
) -> list[dict]:
    """获取报告列表。"""
    all_results = _storage.list_all()
    reports = []
    for sid, info in all_results.items():
        if info.get("status") == "completed" and _can_access_scope(info, user):
            reports.append({
                "scan_id": sid,
                "tenant_id": info.get("tenant_id", ""),
                "workspace_id": info.get("workspace_id", ""),
                "project_id": info.get("project_id", ""),
                "name": f"{info.get('project_name', 'unknown')} 安全报告",
                "generated": info.get("completed_at", info.get("created_at", "")),
                "format": "HTML",
                "status": "已完成",
                "score": info.get("overall_score", 0),
                "level": info.get("overall_level", ""),
                "components": info.get("total_components", 0),
                "findings": info.get("total_findings", 0),
            })

    if not reports and _can_use_mock_data():
        # 回退 mock 数据
        reports = [
            {"name": "spring-boot-app 安全报告", "generated": "2026-06-13 14:30", "format": "HTML", "status": "已完成", "score": 72, "level": "medium", "components": 156, "findings": 23},
            {"name": "react-frontend SBOM 报告", "generated": "2026-06-13 13:20", "format": "JSON", "status": "已完成", "score": 85, "level": "low", "components": 89, "findings": 12},
            {"name": "node-api-service 安全报告", "generated": "2026-06-13 11:45", "format": "PDF", "status": "已完成", "score": 45, "level": "critical", "components": 234, "findings": 67},
            {"name": "python-ml-pipeline 审计报告", "generated": "2026-06-12 10:00", "format": "PDF", "status": "已完成", "score": 65, "level": "medium", "components": 67, "findings": 15},
        ]
    return sorted(reports, key=lambda r: r.get("generated", ""), reverse=True)


@_api_router.get("/reports/{scan_id}/download")
def download_report(
    scan_id: str,
    format: str = "html",
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
):
    """下载指定格式的报告。"""
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"报告不存在: {scan_id}")
    _ensure_scope_access(result, user, detail="无权下载该报告")
    report_paths = result.get("report_paths", [])
    for path in report_paths:
        if path.endswith(f".{format.lower()}") or path.endswith(f"_{format}.{format}"):
            import os as _os

            from fastapi.responses import FileResponse
            if _os.path.isfile(path):
                return FileResponse(path, filename=_os.path.basename(path))
    raise HTTPException(status_code=404, detail=f"找不到 {format} 格式的报告")


# ─────────────────────────────────────────────
# 扫描日志端点
# ─────────────────────────────────────────────


@_api_router.get("/scan/{scan_id}/log")
def scan_log(
    scan_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
):
    """获取扫描日志。"""
    result = _storage.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"扫描任务不存在: {scan_id}")
    _ensure_scope_access(result, user, detail="无权访问该扫描日志")
    events = [
        event for event in _filter_scope(_storage.list_audit_events(), user)
        if event.get("scan_id") == scan_id
    ]
    if events:
        return {"scan_id": scan_id, "logs": events}
    return {"scan_id": scan_id, "logs": [
        {"time": "14:30:00", "level": "info", "message": "扫描任务初始化"},
        {"time": "14:35:00", "level": "info", "message": "扫描完成"},
    ]}


# ─────────────────────────────────────────────
# 用户管理端点
# ─────────────────────────────────────────────


@_api_router.get("/users")
def list_users(user: dict[str, Any] = Depends(_admin_user)):
    """获取用户列表。"""
    return [{"username": k, "role": v.get("role", "user"), "name": v.get("name", k)} for k, v in _USERS.items()]


@_api_router.get("/users/{username}")
def get_user(username: str, user: dict[str, Any] = Depends(_admin_user)):
    """获取用户详情。"""
    user = _USERS.get(username)
    if not user:
        raise HTTPException(status_code=404, detail=f"用户不存在: {username}")
    return {"username": username, "role": user.get("role", "user"), "name": user.get("name", username)}


@_api_router.post("/users")
def create_user(data: dict, user: dict[str, Any] = Depends(_admin_user)):
    """创建用户。"""
    username = data.get("username", "")
    if not username:
        raise HTTPException(status_code=400, detail="用户名不能为空")
    if username in _USERS:
        raise HTTPException(status_code=409, detail=f"用户已存在: {username}")
    password = data.get("password", "")
    if not password:
        raise HTTPException(status_code=400, detail="密码不能为空")
    _USERS[username] = {
        "password": _stored_password(password),
        "role": data.get("role", "user"),
        "name": data.get("name", username),
        "tenant_id": data.get("tenant_id", ""),
        "workspace_ids": data.get("workspace_ids", []),
        "project_ids": data.get("project_ids", []),
        "permissions": data.get("permissions", []),
    }
    return {"username": username, "status": "created"}


@_api_router.put("/users/{username}")
def update_user(
    username: str,
    data: dict,
    user: dict[str, Any] = Depends(_admin_user),
):
    """更新用户。"""
    if username not in _USERS:
        raise HTTPException(status_code=404, detail=f"用户不存在: {username}")
    for key in ("password", "role", "name", "tenant_id", "workspace_ids", "project_ids", "permissions"):
        if key in data:
            _USERS[username][key] = (
                _stored_password(data[key]) if key == "password" else data[key]
            )
    return {"username": username, "status": "updated"}


@_api_router.delete("/users/{username}")
def delete_user(username: str, user: dict[str, Any] = Depends(_admin_user)):
    """删除用户。"""
    if username not in _USERS:
        raise HTTPException(status_code=404, detail=f"用户不存在: {username}")
    if username == user.get("username"):
        raise HTTPException(status_code=400, detail="不能删除当前登录用户")
    _USERS.pop(username)
    return {"status": "deleted"}


@_api_router.put("/users/{username}/role")
def update_user_role(
    username: str,
    data: dict,
    user: dict[str, Any] = Depends(_admin_user),
):
    """更新用户角色。"""
    if username not in _USERS:
        raise HTTPException(status_code=404, detail=f"用户不存在: {username}")
    _USERS[username]["role"] = data.get("role", "user")
    return {"username": username, "role": _USERS[username]["role"]}


# ─────────────────────────────────────────────
# 风险状态管理端点
# ─────────────────────────────────────────────


@_api_router.post("/findings/{finding_id}/accept")
def accept_risk(
    finding_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
):
    """接受风险。"""
    _get_scoped_finding(finding_id, user)
    updated = _storage.update_finding_status(finding_id, "接受风险", "快捷操作：接受风险")
    if not updated:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")
    _storage.add_audit_event(
        {
            "scan_id": updated.get("scan_id", ""),
            "tenant_id": updated.get("tenant_id", ""),
            "workspace_id": updated.get("workspace_id", ""),
            "project_id": updated.get("project_id", ""),
            "action": "finding_accepted",
            "finding_id": finding_id,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "finding": updated}


@_api_router.post("/findings/{finding_id}/false-positive")
def mark_false_positive(
    finding_id: str,
    user: dict[str, Any] | None = Depends(_auth_when_enabled),
):
    """标记为误报。"""
    _get_scoped_finding(finding_id, user)
    updated = _storage.update_finding_status(finding_id, "误报", "快捷操作：标记误报")
    if not updated:
        raise HTTPException(status_code=404, detail=f"发现不存在: {finding_id}")
    _storage.add_audit_event(
        {
            "scan_id": updated.get("scan_id", ""),
            "tenant_id": updated.get("tenant_id", ""),
            "workspace_id": updated.get("workspace_id", ""),
            "project_id": updated.get("project_id", ""),
            "action": "finding_marked_false_positive",
            "finding_id": finding_id,
            "created_at": _now(),
        }
    )
    return {"status": "ok", "finding": updated}


# ─────────────────────────────────────────────
# 系统配置端点
# ─────────────────────────────────────────────


_SYSTEM_CONFIG: dict = {
    "jwtExpiry": 24,
    "scanTimeout": 300,
    "auditEnabled": True,
    "autoSbom": True,
    "logLevel": "INFO",
    "maxConcurrentScans": 3,
}


def _load_named_config(key: str, default: dict[str, Any]) -> dict[str, Any]:
    saved = _storage.get_config(key)
    if saved and isinstance(saved.get("value"), dict):
        merged = dict(default)
        merged.update(saved["value"])
        return merged
    return dict(default)


def _save_named_config(
    key: str,
    value: dict[str, Any],
    user: dict[str, Any] | None,
    action: str,
) -> dict[str, Any]:
    saved = _storage.set_config(key, value)
    _storage.add_audit_event(
        {
            "action": action,
            "metadata": {"config_key": key, "updated_by": (user or {}).get("username", "")},
            "created_at": _now(),
        }
    )
    return saved


@_api_router.get("/system/config")
def get_system_config(user: dict[str, Any] = Depends(_admin_user)):
    return _load_named_config("system_config", _SYSTEM_CONFIG)


@_api_router.get("/internal/system/config", dependencies=[Depends(require_internal_token)])
def get_internal_system_config():
    """服务间只读系统配置（Java 后端凭内部共享凭据调用）。

    为什么需要：Java 侧在扫描派发/ Copilot 状态等普通用户路径上需要读取生效配置，
    但它代理调用 /api/system/config 时携带的是用户主角色（如 USER），会被 _admin_user
    拒绝（403），导致非管理员无法扫描/用 Copilot。该端点仅接受内部凭据（fail-closed），
    与 /api/internal/** 同一信任边界；管理员的读写仍走 /api/system/config。
    """
    return _load_named_config("system_config", _SYSTEM_CONFIG)


@_api_router.put("/system/config")
def update_system_config(data: dict, user: dict[str, Any] = Depends(_admin_user)):
    current = _load_named_config("system_config", _SYSTEM_CONFIG)
    current.update(data)
    saved = _save_named_config("system_config", current, user, "system_config_updated")
    return {"status": "ok", "config": saved["value"], "updated_at": saved.get("updated_at", "")}


@_api_router.get("/system/health")
def get_system_health(user: dict[str, Any] | None = Depends(_auth_when_enabled)):
    import platform
    return {"status": "healthy", "pythonVersion": platform.python_version(), "uptime": "N/A"}


app.include_router(_api_router)
