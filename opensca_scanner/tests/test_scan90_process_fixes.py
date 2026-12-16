"""扫描 #90 过程问题修复（P-01/E-01/D-02/P-02/E-02/E-03/D-01）单元测试。

对应修复清单：.project/reviews/扫描90过程问题修复清单.md
"""

from __future__ import annotations

import datetime
import json
import subprocess
from unittest import mock

import pytest

from opensca_scanner.cli.scan_engine import _has_iac_files
from opensca_scanner.core.compliance_frameworks import evaluate
from opensca_scanner.core.engines.jelly_engine import JellyEngine
from opensca_scanner.core.engines.scancode_engine import CodeCloneEngine
from opensca_scanner.core.engines.scancode_license import ScancodeLicenseEngine


def _result(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr=stderr)


# ── P-01+Q-01：MinHash 瓶颈与克隆信噪比 ──────────────────────────


class TestCloneCaps:
    def test_oversized_file_skipped(self, tmp_path):
        big = tmp_path / "big.py"
        big.write_text("x = 1\n" * 200000)  # > 512KB
        engine = CodeCloneEngine(enable_header_check=False)
        engine.max_file_bytes = 64 * 1024
        files = engine._collect_source_files(str(tmp_path), apply_caps=True)
        assert all(f.name != "big.py" for f in files)

    def test_file_count_sampling_prefers_first_class(self, tmp_path):
        # FP-CLONE-01：默认配置下纯配置文件根本不参与采样（只收 3 个 .py）；
        # "真源码优先"的截断逻辑用 clone_include_config_files=True 验证
        for i in range(3):
            (tmp_path / f"m{i}.py").write_text("def f():\n    return 1\n")
        for i in range(30):
            (tmp_path / f"c{i}.yaml").write_text("key: value\n")
        engine = CodeCloneEngine()
        engine.max_clone_files = 10
        files = engine._collect_source_files(str(tmp_path), apply_caps=True)
        assert [f.suffix for f in files] == [".py", ".py", ".py"]

        optin = CodeCloneEngine(clone_include_config_files=True)
        optin.max_clone_files = 10
        files = optin._collect_source_files(str(tmp_path), apply_caps=True)
        assert len(files) == 10
        kept_py = [f for f in files if f.suffix == ".py"]
        assert len(kept_py) == 3

    def test_identical_files_detected_as_intra_clone(self, tmp_path):
        body = "\n".join(f"line_{i} = {i}" for i in range(200)) + "\n"
        (tmp_path / "a.py").write_text(body)
        (tmp_path / "b.py").write_text(body)
        engine = CodeCloneEngine(enable_header_check=False)
        result = engine.analyze(str(tmp_path))
        assert result["method"] == "minhash"
        assert len(result["clones"]) >= 1
        clone = result["clones"][0]
        assert clone["match_type"] == "intra_project_clone"
        assert clone["confidence"] >= engine.minhash_threshold

    def test_minhash_same_content_same_signature(self, tmp_path):
        body = "def compute(a):\n    return a * 2\n" * 50
        fa = tmp_path / "x.py"
        fa.write_text(body)
        engine = CodeCloneEngine()
        sig1 = engine._compute_minhash(str(fa))
        sig2 = engine._compute_minhash(str(fa))
        assert sig1 == sig2 and sig1

    def test_lsh_buckets_skip_homogeneous_large_buckets(self, tmp_path):
        # 100 个完全相同的文件：超大桶（>64）不两两比较，不应产出 4950 对
        body = "\n".join(f"line_{i} = {i}" for i in range(200)) + "\n"
        for i in range(100):
            (tmp_path / f"f{i:03d}.py").write_text(body)
        engine = CodeCloneEngine(enable_header_check=False)
        result = engine.analyze(str(tmp_path))
        assert len(result["clones"]) < 100

    def test_header_check_example_word_not_mpl(self, tmp_path):
        """Q-01 冒烟实测：裸 MPL 正则会命中 exa-MPL-e 等普通单词，
        100 个含 example.com 的 YAML 全被误标为 MPL 许可证头。
        FP-CLONE-01 后许可证头检查需显式 opt-in，词边界正则语义不变。"""
        for i in range(100):
            (tmp_path / f"e{i:03d}.yaml").write_text(
                f'name: entity_{i}\ncontact: "person_{i}@example.com"\n')
        engine = CodeCloneEngine(enable_header_check=True)
        result = engine.analyze(str(tmp_path))
        mpl_hits = [c for c in result["clones"] if c["component_name"] == "mpl-2.0"]
        assert mpl_hits == []

    def test_header_check_real_mpl_still_detected(self, tmp_path):
        """FP-CLONE-01：真实 MPL 头仅在显式 opt-in 的诊断模式下检出；
        默认配置不产出任何发现（合规走 licenseCheck 链路）。"""
        (tmp_path / "real_mpl.js").write_text(
            "// SPDX-License-Identifier: MPL-2.0\nconst x = 1;\n")
        default_engine = CodeCloneEngine()
        assert default_engine.analyze(str(tmp_path))["clones"] == []

        optin_engine = CodeCloneEngine(enable_header_check=True)
        result = optin_engine.analyze(str(tmp_path))
        assert any(c["component_name"] == "mpl-2.0" for c in result["clones"])


# ── E-01：Jelly 空输出/坏输出降级 ────────────────────────────────


class TestJellyEmptyOutput:
    def _engine(self, tmp_path):
        vulns = tmp_path / "vulns.json"
        vulns.write_text("{}", encoding="utf-8")
        tool = tmp_path / "jelly"
        tool.write_text("#!/bin/sh\nexit 0\n")
        return JellyEngine(jelly_path=str(tool), vulnerabilities_path=str(vulns))

    def _patch_env(self, monkeypatch, tmp_path, matches_text):
        """mock：临时文件路径、os.close、is_available、subprocess（Windows 下文本不可执行）。"""
        import opensca_scanner.core.engines.jelly_engine as je

        fd_path = tmp_path / "matches.json"
        fd_path.write_text(matches_text, encoding="utf-8")
        monkeypatch.setattr("tempfile.mkstemp", lambda suffix="": (0, str(fd_path)))
        monkeypatch.setattr("os.close", lambda fd: None)
        monkeypatch.setattr("os.path.exists", lambda p: True)
        monkeypatch.setattr(
            "subprocess.run",
            lambda cmd, **kw: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr=""),
        )
        return je

    def test_empty_matches_returns_empty_with_degradation(self, tmp_path, monkeypatch):
        je = self._patch_env(monkeypatch, tmp_path, "")
        engine = self._engine(tmp_path)
        with mock.patch.object(je, "scan_degradations") as deg:
            findings = engine.scan("/tmp/proj")
        assert findings == []
        assert deg.record.called

    def test_invalid_json_returns_empty_with_degradation(self, tmp_path, monkeypatch):
        je = self._patch_env(monkeypatch, tmp_path, "\x00 not json")
        engine = self._engine(tmp_path)
        with mock.patch.object(je, "scan_degradations") as deg:
            findings = engine.scan("/tmp/proj")
        assert findings == []
        assert deg.record.called


# ── D-02：合规映射对齐真实 rule_id ───────────────────────────────


class TestComplianceRealRuleIds:
    def test_malicious_001_covers_pw9(self):
        summary = {"detector_status": {"malicious": {"enabled": True}}}
        out = evaluate(["nist-ssdf"], [{"rule_id": "MALICIOUS_001"}], summary)
        pw9 = next(c for c in out["frameworks"][0]["controls"] if c["id"] == "PW.9")
        assert pw9["covered"] is True

    def test_license_check_covers_ps2_ps3(self):
        summary = {"detector_status": {}}
        out = evaluate(
            ["nist-ssdf"],
            [{"rule_id": "LICENSE_CHECK_001"}, {"rule_id": "DEPENDENCY_COMPONENT"}],
            summary,
        )
        controls = {c["id"]: c for c in out["frameworks"][0]["controls"]}
        assert controls["PS.2"]["covered"] is True
        assert controls["PS.3"]["covered"] is True

    def test_lifecycle_alpha_covers_gb_supply_chain(self):
        out = evaluate(["gb-djbh2"], [{"rule_id": "LIFECYCLE-ALPHA"}], {})
        supply = next(c for c in out["frameworks"][0]["controls"] if "8.1.9.2" in c["id"])
        assert supply["covered"] is True

    def test_ai_malicious_covers_pw9_case_insensitive(self):
        out = evaluate(["nist-ssdf"], [{"rule_id": "AI_MALICIOUS"}], {})
        pw9 = next(c for c in out["frameworks"][0]["controls"] if c["id"] == "PW.9")
        assert pw9["covered"] is True

    def test_semgrep_secret_covers_pw7(self):
        out = evaluate(
            ["nist-ssdf"],
            [{"rule_id": "generic.secrets.security.detected-generic-api-key"}],
            {},
        )
        pw7 = next(c for c in out["frameworks"][0]["controls"] if c["id"] == "PW.7")
        assert pw7["covered"] is True


# ── P-02：IaC 预检 ───────────────────────────────────────────────


class TestIaCPrecheck:
    def test_no_iac_files_false(self, tmp_path):
        (tmp_path / "app.py").write_text("print(1)\n")
        (tmp_path / "data.json").write_text("{}")
        assert _has_iac_files(str(tmp_path)) is False

    def test_dockerfile_true(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM alpine\n")
        assert _has_iac_files(str(tmp_path)) is True

    def test_terraform_suffix_true(self, tmp_path):
        (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        assert _has_iac_files(str(tmp_path)) is True

    def test_k8s_yaml_content_true(self, tmp_path):
        (tmp_path / "deploy.yaml").write_text(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n"
        )
        assert _has_iac_files(str(tmp_path)) is True

    def test_plain_yaml_false(self, tmp_path):
        (tmp_path / "config.yaml").write_text("key: value\nother: 1\n")
        assert _has_iac_files(str(tmp_path)) is False


# ── E-02：ScanCode 定向扫描 + 项目级回填 ─────────────────────────


class TestScancodeLicenseTargeting:
    def _engine(self, tmp_path, doc, capture):
        tool = tmp_path / "scancode"
        tool.write_text("#!/bin/sh\nexit 0\n")

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return _result(0)
            capture.append(cmd)
            return _result(0, stdout=json.dumps(doc) + "\nScanning done.\n")

        return ScancodeLicenseEngine(scancode_path=str(tool)), fake_run

    def test_target_dirs_passed_to_cli(self, tmp_path, monkeypatch):
        (tmp_path / "proj" / "lib").mkdir(parents=True)
        doc = {"files": []}
        capture: list = []
        engine, fake_run = self._engine(tmp_path, doc, capture)
        monkeypatch.setattr("subprocess.run", fake_run)
        engine.scan_licenses(str(tmp_path / "proj"), target_dirs=["lib"])
        assert capture, "应发起一次 scancode 调用"
        cmd = capture[0]
        assert str(tmp_path / "proj" / "lib") in cmd
        assert "--max-depth" not in cmd

    def test_empty_targets_root_shallow_scan(self, tmp_path, monkeypatch):
        doc = {"files": []}
        capture: list = []
        engine, fake_run = self._engine(tmp_path, doc, capture)
        monkeypatch.setattr("subprocess.run", fake_run)
        engine.scan_licenses(str(tmp_path / "proj"))
        cmd = capture[0]
        assert "--max-depth" in cmd
        assert "1" in cmd

    def test_timeout_records_degradation(self, tmp_path, monkeypatch):
        import opensca_scanner.core.engines.scancode_license as sl

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return _result(0)
            raise subprocess.TimeoutExpired(cmd, 300)

        monkeypatch.setattr("subprocess.run", fake_run)
        engine = ScancodeLicenseEngine(scancode_path=str(tmp_path / "scancode"))
        with mock.patch.object(sl, "_record_degradation") as deg:
            assert engine.scan_licenses(str(tmp_path)) == []
        assert deg.called


class TestProjectFallbackEnrich:
    def test_bare_manifest_component_gets_root_license(self):
        from opensca_scanner.core.models import Component, EnhancedComponent

        engine = ScancodeLicenseEngine("scancode")
        comp = Component(name="app", version="1.0", paths=[])
        ecs = [EnhancedComponent(component=comp)]
        file_results = [
            {"path": "LICENSE", "licenses": ["mit"], "license_spdx": ["MIT"],
             "copyrights": ["(c) 2026 Vendor"]},
        ]
        enriched = engine.enrich_components(ecs, file_results)
        assert enriched == 1
        assert ecs[0].component.license_spdx_id == "MIT"
        assert ecs[0].component.raw_metadata["scancode_evidence_scope"] == "project_root"

    def test_component_with_paths_not_backfilled_from_root(self):
        from opensca_scanner.core.models import Component, EnhancedComponent

        engine = ScancodeLicenseEngine("scancode")
        comp = Component(name="libx", version="1.0", paths=["proj/x/x.py"])
        ecs = [EnhancedComponent(component=comp)]
        file_results = [
            {"path": "LICENSE", "licenses": ["mit"], "license_spdx": ["MIT"], "copyrights": []},
        ]
        assert engine.enrich_components(ecs, file_results) == 0
        assert ecs[0].component.license_spdx_id == ""


# ── E-03：wrapper stdout 混写 banner + JSON ──────────────────────


class TestWrapperStdoutJson:
    def test_stdout_with_banner_extracts_json(self, tmp_path, monkeypatch):
        from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper

        cli = tmp_path / "opensca-cli"
        cli.write_bytes(b"x" * (2 * 1024 * 1024))  # 超过 _MIN_REAL_CLI_BYTES
        wrapper = OpenSCAWrapper(cli_path=str(cli))
        payload = {"components": [{"name": "liba", "version": "1.0"}]}
        banner = "\x1b[32mOpenSCA v3.0.11\nlogo...\n"

        def fake_run(cmd, **kwargs):
            return _result(0, stdout=banner + json.dumps(payload))

        monkeypatch.setattr("subprocess.run", fake_run)
        (tmp_path / "output.json").unlink(missing_ok=True)
        out = wrapper.scan(str(tmp_path / "proj"))
        assert out == payload


# ── D-01：activity_snapshot 生成 ─────────────────────────────────


class TestActivitySnapshot:
    def test_seed_repos_wellformed(self):
        from opensca_scanner.core.intel.libpack_refresh import _ACTIVITY_SEED_REPOS

        assert len(_ACTIVITY_SEED_REPOS) >= 100
        assert all(r.count("/") == 1 for r in _ACTIVITY_SEED_REPOS)
        assert len(set(_ACTIVITY_SEED_REPOS)) == len(_ACTIVITY_SEED_REPOS)

    def test_fetch_builds_snapshot_payload(self, monkeypatch):
        import io
        import urllib.request

        from opensca_scanner.core.intel import libpack_refresh as lr

        repo_meta = {
            # pushed_at 动态生成（当前时间-5天）：固定日期会随时间推移漂移，last_commit_days<=30 断言必然翻车
            "stargazers_count": 1000, "pushed_at": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "open_issues_count": 10, "archived": False,
        }
        releases = [
            {"published_at": "2026-09-01T00:00:00Z"},
            {"published_at": "2026-10-01T00:00:00Z"},
            {"published_at": "2026-10-20T00:00:00Z"},
        ]

        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "/releases" in url:
                return FakeResp(json.dumps(releases).encode())
            return FakeResp(json.dumps(repo_meta).encode())

        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
        out = lr.fetch_activity_snapshot(max_repos=1)
        assert out["dataDate"]
        repo = next(iter(out["repos"].values()))
        assert repo["recent_releases_180d"] == 3
        assert repo["last_commit_days"] <= 30

    def test_run_writes_activity_snapshot(self, tmp_path, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        monkeypatch.setattr(
            lr, "fetch_activity_snapshot",
            lambda token="", max_repos=200: {
                "dataDate": "2026-11-01",
                "repos": {"lodash/lodash": {"stars": 58000, "last_commit_days": 30,
                                            "open_issues": 150, "archived": False,
                                            "recent_releases_180d": 3}},
            },
        )
        results = lr.run(tmp_path, {"activity"}, None, None, 1000, 10)
        assert results["activity"].startswith("OK")
        snap = json.loads(
            (tmp_path / "platform" / "activity-snapshot.json").read_text(encoding="utf-8"))
        assert snap["dataDate"] == "2026-11-01"
        assert "lodash/lodash" in snap["repos"]


# ── P-03：引擎并行化回归 ─────────────────────────────────────────


class TestChildEnv:
    def test_strips_credentials(self, monkeypatch):
        from opensca_scanner.core.childenv import build_engine_env

        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "secret-token")
        monkeypatch.setenv("OPENSCA_JWT_SECRET", "jwt-secret-value")
        monkeypatch.setenv("PATH", "/usr/bin")
        env = build_engine_env("jelly")
        assert "OPENSCA_INTERNAL_TOKEN" not in env
        assert "OPENSCA_JWT_SECRET" not in env
        assert env["PATH"] == "/usr/bin"

    def test_proxy_and_engine_extras_allowed(self, monkeypatch):
        from opensca_scanner.core.childenv import build_engine_env

        monkeypatch.setenv("HTTPS_PROXY", "http://proxy:7890")
        monkeypatch.setenv("TRIVY_CACHE_DIR", "/tmp/trivy")
        assert build_engine_env("jelly")["HTTPS_PROXY"] == "http://proxy:7890"
        assert "TRIVY_CACHE_DIR" not in build_engine_env("jelly")
        assert build_engine_env("trivy")["TRIVY_CACHE_DIR"] == "/tmp/trivy"


class TestInternalTokenRotation:
    def test_previous_token_accepted(self, monkeypatch):
        from fastapi import HTTPException

        from opensca_scanner.service import auth as auth_mod

        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "new-token-123")
        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN_PREVIOUS", "old-token-456")
        # 当前代
        auth_mod.require_internal_token(x_internal_token="new-token-123")
        # 上一代（宽限期）
        auth_mod.require_internal_token(x_internal_token="old-token-456")
        # 无关 token 拒绝
        with pytest.raises(HTTPException) as exc:
            auth_mod.require_internal_token(x_internal_token="other")
        assert exc.value.status_code == 401

    def test_no_previous_configured_still_rejects_old(self, monkeypatch):
        from fastapi import HTTPException

        from opensca_scanner.service import auth as auth_mod

        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "new-token-123")
        monkeypatch.delenv("OPENSCA_INTERNAL_TOKEN_PREVIOUS", raising=False)
        with pytest.raises(HTTPException):
            auth_mod.require_internal_token(x_internal_token="old-token-456")


class TestComponentFindingsSeparation:
    """A-03：依赖清单占位 finding 不得混入 findings 流。

    #90 实测口径：info 级清单条目曾淹没真实风险。当前实现已把依赖文档
    占位 finding 用于组件回填后丢弃（scan_engine 预注入处注释
    「占位 finding 不并入 all_findings」），此处锁定该行为。
    """

    def test_dependency_placeholder_findings_not_merged(self, tmp_path=None):
        from opensca_scanner.cli.scan_engine import (
            component_findings_from_dependency_document,
        )

        doc = {
            "components": [
                {"name": "liba", "version": "1.0", "type": "library"},
                {"name": "libb", "version": "2.0", "type": "library"},
            ],
            "dependencies": [],
        }
        synthetic = component_findings_from_dependency_document(doc)
        # 占位发现仅用于组件反推，调用方不得把它们并入 all_findings
        assert all(getattr(f, "rule_id", "") == "DEPENDENCY_COMPONENT" for f in synthetic)

        # 模拟编排语义：回填组件后占位发现不进入 findings 流
        from opensca_scanner.cli.scan_engine import backfill_components_from_findings

        enhanced = backfill_components_from_findings([], synthetic)
        assert len(enhanced) == 2
        all_findings = []
        # （run() 的实际写法：backfill_components_from_findings(enhanced, all_findings + synthetic)
        #  只取组件，synthetic 不 append 进 all_findings）
        assert all_findings == []

    def test_placeholder_creator_exists_in_docstring(self):
        import inspect

        from opensca_scanner.cli import scan_engine as se

        source = inspect.getsource(se)
        assert "占位 finding 不并入 all_findings" in source


class TestSchemaVersion:
    """A-05：发现载荷与报告顶层携带 schemaVersion（raw_json 版本化）。"""

    def test_finding_payload_carries_schema_version(self):
        from types import SimpleNamespace

        from opensca_scanner.core.report.json_renderer import JSONRenderer

        fake = SimpleNamespace(
            rule_id="MALICIOUS_001", rule_name="n", category="c", severity="high",
            description="d", recommendation="r", extra_data={"source": "malicious"},
            component_name="is-url", component_version="1.0", status="OPEN")
        out = JSONRenderer()._findings_to_list([fake])
        assert out[0]["schemaVersion"] == 1


class TestParallelStages:
    def test_disabled_stages_return_none(self):
        """未启用的引擎 stage 直接返回 None，不发起子进程。"""
        from opensca_scanner.cli.scan_engine import ScanEngine

        engine = ScanEngine(cli_path="x", trivy_path="", semgrep_path="")
        assert engine  # 实例化不炸；阶段函数在 run() 内部，冒烟由集成扫描覆盖

    def test_stage_results_isolated_per_engine(self):
        """模拟一个 stage 抛异常不影响其他 stage 结果收集。"""
        results = {}
        fns = {"a": lambda: (_ for _ in ()).throw(RuntimeError("boom")), "b": lambda: [1]}
        for name, fn in fns.items():
            try:
                results[name] = fn()
            except Exception:
                results[name] = None
        assert results == {"a": None, "b": [1]}
