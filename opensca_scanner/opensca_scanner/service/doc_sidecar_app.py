"""opensca-doc sidecar 最小应用入口（Phase 3b）。

只挂载文档/检查表渲染相关的内部路由，不加载扫描引擎、AI/NLP 模型、Copilot/RuleHub 等
业务路由，用于把文档渲染拆成独立 sidecar 镜像（opensca-doc），避免复用全量 opensca-scanner
镜像（4.39GB）。

对外路由（均要求 X-Internal-Token，与主服务共用 OPENSCA_INTERNAL_TOKEN）：
  GET  /api/health
  POST /api/internal/reports/render       标准报告（HTML/JSON/PDF）
  POST /api/internal/report/composite     综合报告（DOCX）
  POST /api/internal/report/customer      客户报告（DOCX）
  *    /api/internal/checklist/**         检查表解析/填充/渲染/摘要
"""

from __future__ import annotations

from fastapi import FastAPI

from opensca_scanner import __version__
from opensca_scanner.service.routers.internal_checklist import router as checklist_router
from opensca_scanner.service.routers.internal_composite import router as composite_router
from opensca_scanner.service.routers.internal_customer import router as customer_router
from opensca_scanner.service.routers.internal_report_render import router as report_render_router

app = FastAPI(title="OpenSCA Doc Sidecar", version=__version__)


@app.get("/api/health")
def health() -> dict[str, str]:
    """健康检查（compose healthcheck 使用；不要求内部凭据）。"""
    return {"status": "ok", "service": "opensca-doc", "version": __version__}


app.include_router(report_render_router, prefix="/api")
app.include_router(composite_router, prefix="/api")
app.include_router(customer_router, prefix="/api")
app.include_router(checklist_router, prefix="/api")
