"""R-09 防火墙端点测试（evaluate 直接调用；proxy mock 上游）。"""

import json

import pytest
from fastapi import HTTPException

from opensca_scanner.service.routers import firewall as fw


class TestEvaluateEndpoint:
    def test_deny_malicious(self, tmp_path, monkeypatch):
        platform = tmp_path / "platform"
        platform.mkdir()
        (platform / "malicious_packages.json").write_text(
            '[{"name":"evilpkg","product":"evilpkg","type":"backdoor","language":"npm",'
            '"target":"","description":"x","severity":"critical","source":"npm",'
            '"reference":"https://example.com"}]',
            encoding="utf-8",
        )
        monkeypatch.setattr(fw, "_libpack", lambda: str(tmp_path))
        out = fw.evaluate({"components": [
            {"name": "evilpkg", "version": "1.0", "ecosystem": "npm"},
            {"name": "clean-lib", "version": "2.0", "ecosystem": "npm"},
        ]})
        assert out["policy_source"]
        denied = [d for d in out["decisions"] if d["decision"] == "deny"]
        assert len(denied) == 1 and denied[0]["name"] == "evilpkg"

    def test_bad_body_400(self):
        with pytest.raises(HTTPException) as ei:
            fw.evaluate({"components": "not-a-list"})
        assert ei.value.status_code == 400


class TestProxyGuard:
    def test_deny_returns_403_shape(self, monkeypatch, tmp_path):
        platform = tmp_path / "platform"
        platform.mkdir()
        (platform / "malicious_packages.json").write_text(
            '[{"name":"evilpkg","product":"evilpkg","type":"backdoor","language":"npm",'
            '"target":"","description":"x","severity":"critical","source":"npm",'
            '"reference":"https://example.com"}]',
            encoding="utf-8",
        )
        monkeypatch.setattr(fw, "_libpack", lambda: str(tmp_path))

        upstream = {"versions": {"1.0.0": {}, "2.0.0": {}}}
        monkeypatch.setattr(
            fw, "_UPSTREAM", {"npm": "https://registry.npmjs.org"})
        import urllib.request

        def fake_urlopen(req, timeout=None):
            class R:
                def read(self):
                    return json.dumps(upstream).encode()
            import io
            r = io.BytesIO(json.dumps(upstream).encode())
            r.read = lambda: json.dumps(upstream).encode()
            return r
        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

        out = fw.proxy_guard("npm", "evilpkg")
        assert out["decision"] == "deny"
        assert len(out["denied_versions"]) == 2

    def test_unsupported_ecosystem_400(self):
        with pytest.raises(HTTPException) as ei:
            fw.proxy_guard("maven", "log4j-core")
        assert ei.value.status_code == 400
