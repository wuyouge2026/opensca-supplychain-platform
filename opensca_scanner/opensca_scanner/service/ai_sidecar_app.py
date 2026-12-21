"""opensca-ai sidecar 应用入口（Phase 3c：未迁移能力与配置缺口补齐）。

职责：
  - 承接 Go 主服务反代的 AI / 修复建议 / Copilot / 模型管理路由：
      * /api/internal/ai/**        （AI 误报分析、AI 修复建议草稿、LLM 网关）
      * /api/internal/copilot/**   （Copilot 对话）
      * /api/internal/models/**    （数据集 / 训练作业 / 模型产物管理）
      * /api/internal/depreach/**  （DepReach 可解释可达性分析，供 Go 扫描阶段调用）
  - GET /api/health 公开健康检查（compose healthcheck 使用）。

与 opensca-doc 的拆分口径一致：本 sidecar 不加载扫描引擎 / 业务路由 / RuleHub，
但保留 AI 推理与 DepReach 运行依赖（opensca-ai 镜像）。

切流决策仍保持「全局 AI/LLM 关闭」（system_config: ai_enabled=false / llm_enabled=false）：
sidecar 就绪不等于放开 AI，未配置模型/LLM 时相关端点按既有语义 fail-closed（明确报错/503）。
"""

from __future__ import annotations

from fastapi import FastAPI

from opensca_scanner import __version__
from opensca_scanner.service.routers.internal_ai import router as internal_ai_router
from opensca_scanner.service.routers.internal_ai_scan import router as internal_ai_scan_router
from opensca_scanner.service.routers.internal_copilot import router as internal_copilot_router
from opensca_scanner.service.routers.internal_depreach import router as internal_depreach_router
from opensca_scanner.service.routers.internal_models import router as internal_models_router
from opensca_scanner.service.routers.internal_remediation import router as internal_remediation_router

app = FastAPI(title="OpenSCA AI Sidecar", version=__version__)


@app.get("/api/health")
def health() -> dict[str, str]:
    """健康检查（compose healthcheck 使用；不要求内部凭据）。"""
    return {"status": "ok", "service": "opensca-ai", "version": __version__}


for _router in (
    internal_ai_router,
    internal_ai_scan_router,
    internal_remediation_router,
    internal_copilot_router,
    internal_models_router,
    internal_depreach_router,
):
    app.include_router(_router, prefix="/api")
