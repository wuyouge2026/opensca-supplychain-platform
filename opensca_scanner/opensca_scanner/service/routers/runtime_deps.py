"""运行时依赖追踪路由。

支持通过 API 导入运行时动态加载的组件列表，
标记为 source=runtime 并入资产库。
"""

import logging
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class RuntimeComponent(BaseModel):
    """运行时组件信息。"""
    name: str
    version: str = ""
    purl: str = ""
    license: str = ""
    evidence: str = ""


class RuntimeDepsRequest(BaseModel):
    """运行时依赖导入请求。"""
    project_name: str = ""
    project_id: str = ""
    runtime_components: list[RuntimeComponent] = Field(default_factory=list)


# ── FastAPI 路由（延迟导入避免测试时缺失 fastapi） ──

try:
    from fastapi import APIRouter, Depends, HTTPException

    from opensca_scanner.service.auth import is_auth_required, require_auth

    router = APIRouter(prefix="/runtime-deps", tags=["运行时追踪"])

    @router.post("")
    def import_runtime_deps(
        req: RuntimeDepsRequest,
        user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
    ) -> dict[str, Any]:
        """导入运行时依赖列表。"""
        if not req.runtime_components:
            raise HTTPException(status_code=400, detail="运行时组件列表为空")

        if not req.project_name and not req.project_id:
            raise HTTPException(status_code=400, detail="请提供 project_name 或 project_id")

        try:
            from opensca_scanner.service.fastapi_app import _storage
            storage = _storage
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"存储服务不可用: {e}") from e

        imported = []
        for comp in req.runtime_components:
            asset_id = f"runtime_{comp.name}_{comp.version or 'unknown'}"
            asset = {
                "id": asset_id, "name": comp.name, "version": comp.version or "",
                "source": "runtime", "purl": comp.purl or "", "license": comp.license or "",
                "evidence": comp.evidence or "", "project_name": req.project_name,
                "project_id": req.project_id, "imported_at": datetime.now().isoformat(),
                "risk_level": "unknown",
            }
            storage.upsert_assets(asset_id, [asset])
            imported.append(asset)

        try:
            storage.add_audit_event({
                "event_type": "runtime_deps_import",
                "project_name": req.project_name, "project_id": req.project_id,
                "component_count": len(imported),
                "user": user.get("username", "unknown") if user else "anonymous",
                "timestamp": datetime.now().isoformat(),
            })
        except Exception as exc:
            # 审计写入失败不影响导入结果，但不能静默吞掉（AGENTS.md：至少记日志）
            logger.warning("运行时依赖导入的审计事件写入失败：%s", exc)

        return {
            "status": "accepted",
            "project_name": req.project_name,
            "project_id": req.project_id,
            "components_imported": len(imported),
            "components": [{"name": a["name"], "version": a["version"], "source": "runtime", "asset_id": a["id"]} for a in imported],
        }

except ImportError:
    router = None
    logger.debug("FastAPI 未安装，运行时依赖路由未注册")
