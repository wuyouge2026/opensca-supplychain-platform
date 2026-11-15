"""路由挂载回归测试（对应问题清单第 2 项）。

为什么需要：`routers/firewall.py` 与 `routers/sbom_vex.py` 曾只定义、从不
`include_router`，功能对外完全不可达，而全套测试都直接 import 处理函数、
不经 HTTP 路径，因此没有任何用例能发现这个缺陷。本文件只做一件事：
**从应用对象出发断言这些端点真的能被路由到**。

同时守住前缀契约：`_api_router` 自带 `/api`，子 router 再带 `/api` 会拼成
`/api/api/...`（历史上 firewall/sbom_vex 就写成了那样，即使挂载也不可达）。
"""

import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from opensca_scanner.service import fastapi_app
from opensca_scanner.service.db import FileStorage

# 内部端点统一要求服务间凭据，且未配置时 fail-closed 返回 503；
# 这里只为让请求走到业务逻辑，与路由是否存在无关。
INTERNAL_TOKEN = "pytest-internal-token"
INTERNAL_HEADERS = {"X-Internal-Token": INTERNAL_TOKEN}


@pytest.fixture()
def client(monkeypatch):
    """隔离存储与内部凭据的测试客户端。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", INTERNAL_TOKEN)
    tmpdir = tempfile.TemporaryDirectory()
    fastapi_app._storage = FileStorage(str(Path(tmpdir.name) / "scan_results.json"))
    try:
        yield TestClient(fastapi_app.app)
    finally:
        tmpdir.cleanup()


class TestInternalRoutersAreMounted:
    """内部端点必须真正挂载（404 即代表回归）。"""

    def test_firewall_evaluate_reachable(self, client):
        resp = client.post(
            "/api/internal/firewall/evaluate",
            json={"ecosystem": "npm", "name": "lodash", "version": "4.17.21"},
            headers=INTERNAL_HEADERS,
        )
        assert resp.status_code != 404, "仓库防火墙端点未挂载"
        assert resp.status_code == 200
        assert "decisions" in resp.json()

    def test_sbom_import_reachable(self, client):
        resp = client.post(
            "/api/internal/sbom/import",
            json={"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []},
            headers=INTERNAL_HEADERS,
        )
        assert resp.status_code != 404, "SBOM 导入端点未挂载"
        assert resp.status_code == 200

    def test_vex_parse_reachable(self, client):
        resp = client.post(
            "/api/internal/vex/parse",
            json={"bomFormat": "CycloneDX", "vulnerabilities": []},
            headers=INTERNAL_HEADERS,
        )
        assert resp.status_code != 404, "VEX 解析端点未挂载"
        assert resp.status_code == 200

    def test_internal_endpoints_still_require_token(self, client):
        """挂载不得绕过鉴权：无凭据必须是 401，而不是 200/404。"""
        resp = client.post(
            "/api/internal/firewall/evaluate",
            json={"ecosystem": "npm", "name": "lodash", "version": "4.17.21"},
        )
        assert resp.status_code == 401


class TestNoDoubleApiPrefix:
    """前缀契约：最终暴露路径不得出现 /api/api。"""

    def test_openapi_has_no_double_api_prefix(self):
        paths = list(fastapi_app.app.openapi().get("paths", {}).keys())
        assert paths, "OpenAPI 路径为空，应用未正确装配"
        doubled = [p for p in paths if p.startswith("/api/api") or "/api/api/" in p]
        assert not doubled, f"存在重复 /api 前缀的路由: {doubled}"

    def test_key_internal_paths_are_under_api_internal(self):
        paths = set(fastapi_app.app.openapi().get("paths", {}).keys())
        for expected in (
            "/api/internal/firewall/evaluate",
            "/api/internal/sbom/import",
            "/api/internal/vex/parse",
        ):
            assert expected in paths, f"缺少路由: {expected}（现有内部路由前缀是否被改错？）"
