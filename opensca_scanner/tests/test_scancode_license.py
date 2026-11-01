"""R-07 ScanCode 许可证深度引擎单元测试（subprocess 全 mock）。"""

import json
import subprocess
from pathlib import Path

from opensca_scanner.core.engines.scancode_license import ScancodeLicenseEngine


def _result(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr=stderr)
from opensca_scanner.core.models import Component, EnhancedComponent


class TestAvailability:
    def test_missing_path_false(self):
        assert ScancodeLicenseEngine("").is_available() is False

    def test_bad_binary_false(self, tmp_path, monkeypatch):
        tool = tmp_path / "scancode"
        tool.write_text("broken")
        def fake_run(cmd, **kwargs):
            raise OSError("not executable")
        monkeypatch.setattr("subprocess.run", fake_run)
        assert ScancodeLicenseEngine(str(tool)).is_available() is False


class TestScanLicenses:
    """夹具形状 = scancode 32.5 输出格式 4.1.0 实测（license_detections/matches/copyrights.copyright）。"""

    def _patch_run(self, monkeypatch, doc, capture=None):
        def fake_run(cmd, **kwargs):
            if capture is not None:
                capture.append(cmd)
            if "--version" in cmd:
                return _result(0)
            return _result(0, stdout=json.dumps(doc) + "\nScanning done.\nSummary: ...")
        monkeypatch.setattr("subprocess.run", fake_run)

    def test_parses_files(self, monkeypatch, tmp_path):
        fixture_dir = "fixture"
        doc = {"files": [
            {"type": "directory", "path": fixture_dir},
            {"type": "file", "path": f"{fixture_dir}/lib/mit.py",
             "license_detections": [{"matches": [
                 {"license_expression": "mit", "license_expression_spdx": "MIT"}]}],
             "copyrights": [{"copyright": "Copyright (c) 2026 Foo"}]},
            {"type": "file", "path": f"{fixture_dir}/lib/custom.py",
             "license_detections": [{"matches": [
                 {"license_expression": "proprietary-license",
                  "license_expression_spdx": "LicenseRef-scancode-proprietary-license"}]}],
             "copyrights": []},
        ]}
        captured: list = []
        self._patch_run(monkeypatch, doc, capture=captured)
        tool = tmp_path / "scancode"
        tool.write_text("#!/bin/sh\nexit 0\n")
        engine = ScancodeLicenseEngine(scancode_path=str(tool))
        assert engine.is_available() is True
        out = engine.scan_licenses(str(tmp_path / fixture_dir))
        assert len(out) == 2
        mit = next(fr for fr in out if fr["path"].endswith("mit.py"))
        # 路径归一化：去掉扫描目录名前缀
        assert not mit["path"].startswith(fixture_dir)
        assert mit["licenses"] == ["mit"]
        assert mit["license_spdx"] == ["MIT"]
        assert mit["copyrights"] == ["Copyright (c) 2026 Foo"]
        custom = next(fr for fr in out if fr["path"].endswith("custom.py"))
        assert custom["license_spdx"] == ["LicenseRef-scancode-proprietary-license"]

    def test_timeout_returns_empty(self, monkeypatch, tmp_path):
        import subprocess as sp
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return sp.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
            raise sp.TimeoutExpired(cmd, 300)
        monkeypatch.setattr("subprocess.run", fake_run)
        engine = ScancodeLicenseEngine(scancode_path=str(tmp_path / "scancode"))
        assert engine.scan_licenses(str(tmp_path)) == []


class TestEnrich:
    def test_enriches_only_empty_license_components(self):
        engine = ScancodeLicenseEngine("scancode")
        comp_empty = Component(name="liba", version="1.0", paths=["proj/liba/a.py"])
        comp_has = Component(name="libb", version="1.0", license_spdx_id="GPL-2.0-only",
                             paths=["proj/libb/b.py"])
        ecs = [EnhancedComponent(component=comp_empty), EnhancedComponent(component=comp_has)]
        file_results = [
            {"path": "proj/liba/a.py", "licenses": ["mit"], "license_spdx": ["MIT"],
             "copyrights": ["(c) Foo"]},
            {"path": "proj/libb/b.py", "licenses": ["unknown-x"],
             "license_spdx": ["LicenseRef-scancode-unknown-x"], "copyrights": ["(c) Bar"]},
        ]
        enriched = engine.enrich_components(ecs, file_results)
        assert enriched == 1
        assert ecs[0].component.license_spdx_id == "MIT"
        assert ecs[0].component.raw_metadata["copyrights"] == ["(c) Foo"]
        # 既有结论不覆盖
        assert ecs[1].component.license_spdx_id == "GPL-2.0-only"

    def test_no_hit_no_enrich(self):
        engine = ScancodeLicenseEngine("scancode")
        comp = Component(name="libx", version="1.0", paths=["proj/x/x.py"])
        ecs = [EnhancedComponent(component=comp)]
        assert engine.enrich_components(ecs, []) == 0
        assert ecs[0].component.license_spdx_id == ""


def subprocess_result(code, stdout="", stderr=""):
    import subprocess
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr=stderr)
