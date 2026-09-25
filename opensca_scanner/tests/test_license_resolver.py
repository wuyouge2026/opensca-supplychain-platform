"""许可证识别的单元测试。

覆盖三件事：SPDX 归一（注册表返回的是自由文本）、本地 LICENSE 文件识别（离线可用）、
以及「查不到就保持为空」——这条最重要，许可证不能靠猜。
"""

import json
from pathlib import Path

from opensca_scanner.core.license_resolver import (
    detect_from_license_file,
    find_local_license,
    lookup_maven_license,
    lookup_registry_license,
    normalize_spdx,
    resolve_component_licenses,
    resolve_license_fields,
)
from opensca_scanner.core.models import Component, EnhancedComponent


class _FakeTextResponse:
    """最小可用的 urlopen 返回值替身（只实现 context manager 与 read）。"""

    def __init__(self, text: str):
        self._payload = text.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._payload


def test_normalize_spdx_common_forms():
    assert normalize_spdx("MIT") == "MIT"
    assert normalize_spdx("MIT License") == "MIT"
    assert normalize_spdx("Apache License, Version 2.0") == "Apache-2.0"
    assert normalize_spdx("BSD 3-Clause") == "BSD-3-Clause"
    # PyPI classifier 形态
    assert normalize_spdx("License :: OSI Approved :: MIT License") == "MIT"
    assert normalize_spdx("License :: OSI Approved :: BSD License") == "BSD-3-Clause"


def test_normalize_spdx_unknown_returns_empty():
    """识别不出来必须返回空串，不能瞎猜一个许可证。"""
    assert normalize_spdx("") == ""
    assert normalize_spdx(None) == ""
    assert normalize_spdx("Proprietary custom terms") == ""


def test_detect_from_license_file(tmp_path: Path):
    mit = tmp_path / "LICENSE"
    mit.write_text("MIT License\n\nPermission is hereby granted, free of charge...", encoding="utf-8")
    apache = tmp_path / "COPYING"
    apache.write_text("Apache License\nVersion 2.0, January 2004", encoding="utf-8")

    assert detect_from_license_file(mit) == "MIT"
    assert detect_from_license_file(apache) == "Apache-2.0"
    assert detect_from_license_file(tmp_path / "missing") == ""


def test_find_local_license_uses_package_dir(tmp_path: Path):
    """只认组件自己的目录：项目根目录的 LICENSE 不能拿来当依赖的许可证。"""
    (tmp_path / "LICENSE").write_text("Apache License\nVersion 2.0", encoding="utf-8")
    package_dir = tmp_path / "node_modules" / "lodash"
    package_dir.mkdir(parents=True)
    (package_dir / "LICENSE").write_text("MIT License", encoding="utf-8")

    assert find_local_license(tmp_path, "lodash") == "MIT"
    # 没有本地证据的包必须返回空
    assert find_local_license(tmp_path, "not-installed") == ""


def test_lookup_registry_license_unknown_ecosystem_returns_empty(monkeypatch):
    called = {"hit": False}

    def fake_urlopen(*args, **kwargs):  # pragma: no cover - 不应被调用
        called["hit"] = True
        raise AssertionError("未知生态不应发起网络请求")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert lookup_registry_license("lodash", "4.17.20", "cocoapods") == ("", "")
    assert called["hit"] is False


def test_lookup_registry_license_network_failure_returns_empty(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("network down")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    # 网络不可用时只能返回空，并且不能抛异常打断扫描
    assert lookup_registry_license("axios", "0.21.1", "npm") == ("", "")


def test_lookup_registry_license_parses_npm_metadata(monkeypatch):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"name": "lodash", "version": "4.17.20", "license": "MIT"}).encode()

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    assert lookup_registry_license("lodash", "4.17.20", "npm") == ("MIT", "MIT")


def test_resolve_component_licenses_fills_only_missing(tmp_path: Path, monkeypatch):
    package_dir = tmp_path / "node_modules" / "lodash"
    package_dir.mkdir(parents=True)
    (package_dir / "LICENSE").write_text("MIT License", encoding="utf-8")

    already = EnhancedComponent(component=Component(
        name="axios", version="0.21.1", license_name="MIT", license_spdx_id="MIT"))
    missing = EnhancedComponent(component=Component(name="lodash", version="4.17.20", language="npm"))
    unknown = EnhancedComponent(component=Component(name="private-pkg", version="1.0.0", language="npm"))

    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license",
        lambda name, version, eco: ("", ""),
    )

    resolved = resolve_component_licenses([already, missing, unknown], tmp_path)

    assert resolved == 1
    assert missing.component.license_spdx_id == "MIT"
    assert missing.component.raw_metadata["license_source"] == "local-license-file"
    # 已有许可证的组件不被覆盖
    assert already.component.license_name == "MIT"
    # 查不到就保持为空 —— 页面显示「未声明」而不是编一个
    assert unknown.component.license_spdx_id == ""


def test_lookup_maven_license_reads_pom(monkeypatch):
    """Maven 没有元数据接口，许可证只能从 POM 的 <licenses> 节点读。"""
    pom = """<project><licenses><license><name>Apache License, Version 2.0</name>""" \
          """<url>https://www.apache.org/licenses/LICENSE-2.0.txt</url></license></licenses></project>"""

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: _FakeTextResponse(pom))
    name, spdx = lookup_maven_license("org.apache.logging.log4j:log4j-core", "2.14.1")

    assert name == "Apache-2.0"
    assert spdx == "Apache-2.0"


def test_lookup_maven_license_without_coordinates_returns_empty(monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError()))
    # 不是 groupId:artifactId 形式就不该发请求
    assert lookup_maven_license("log4j-core", "2.14.1") == ("", "")


def test_resolve_component_licenses_respects_lookup_cap(tmp_path: Path, monkeypatch):
    calls = {"n": 0}

    def counting_lookup(name, version, eco):
        calls["n"] += 1
        return ("", "")

    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license", counting_lookup)
    components = [
        EnhancedComponent(component=Component(name=f"pkg-{i}", version="1.0.0", language="npm"))
        for i in range(5)
    ]

    resolve_component_licenses(components, tmp_path, max_lookups=2)

    assert calls["n"] == 2


def test_resolve_license_fields_accepts_plain_components(tmp_path: Path, monkeypatch):
    """普通 Component 列表也能补全（这是"能在规则之前调用"的前提）。"""
    package_dir = tmp_path / "node_modules" / "lodash"
    package_dir.mkdir(parents=True)
    (package_dir / "LICENSE").write_text("MIT License", encoding="utf-8")
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_snapshot_license",
        lambda name, version, eco: ("", ""),
    )
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license",
        lambda name, version, eco: ("", ""),
    )

    components = [Component(name="lodash", version="4.17.20", language="npm")]

    resolved = resolve_license_fields(components, tmp_path)

    assert resolved == 1
    assert components[0].license_spdx_id == "MIT"
    assert components[0].raw_metadata["license_source"] == "local-license-file"


def test_resolve_license_fields_is_idempotent(tmp_path: Path, monkeypatch):
    """可重复调用：已有许可证的组件不再查询、不被覆盖（故可"规则前后各调一次"）。"""
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_snapshot_license",
        lambda name, version, eco: ("", "MIT"),
    )
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license",
        lambda name, version, eco: ("", ""),
    )
    components = [Component(name="lodash", version="4.17.20", language="npm")]

    assert resolve_license_fields(components, tmp_path) == 1
    assert resolve_license_fields(components, tmp_path) == 0


def test_resolve_license_fields_offline_skips_registry(tmp_path: Path, monkeypatch):
    """离线且未配内网镜像时不得发起注册表查询：否则每条白等 5s 超时（上限 60 条 ≈300s）。"""
    calls = {"n": 0}

    def counting_lookup(name: str, version: str, eco: str) -> tuple[str, str]:
        calls["n"] += 1
        return ("", "")

    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
    for env in ("OPENSCA_NPM_REGISTRY", "OPENSCA_PYPI_MIRROR", "OPENSCA_MAVEN_MIRROR"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_snapshot_license",
        lambda name, version, eco: ("", ""),
    )
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license", counting_lookup
    )
    components = [Component(name="lodash", version="4.17.20", language="npm")]

    resolved = resolve_license_fields(components, tmp_path)

    assert resolved == 0
    assert calls["n"] == 0
    assert components[0].license_spdx_id == ""


def test_resolve_license_fields_offline_with_mirror_still_queries(
    tmp_path: Path, monkeypatch
):
    """离线但配了内网镜像时仍要查（内网可达，不算白等）。"""
    calls = {"n": 0}

    def counting_lookup(name: str, version: str, eco: str) -> tuple[str, str]:
        calls["n"] += 1
        return ("MIT", "MIT")

    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
    monkeypatch.setenv("OPENSCA_NPM_REGISTRY", "http://nexus.intranet/repository/npm/")
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_snapshot_license",
        lambda name, version, eco: ("", ""),
    )
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_registry_license", counting_lookup
    )
    components = [Component(name="lodash", version="4.17.20", language="npm")]

    assert resolve_license_fields(components, tmp_path) == 1
    assert calls["n"] == 1


def test_resolve_component_licenses_delegates_for_enhanced_components(
    tmp_path: Path, monkeypatch
):
    """既有入口行为不变：仍吃 EnhancedComponent，且与 resolve_license_fields 同源。"""
    monkeypatch.setattr(
        "opensca_scanner.core.license_resolver.lookup_snapshot_license",
        lambda name, version, eco: ("", "Apache-2.0"),
    )
    enhanced = [EnhancedComponent(component=Component(name="axios", version="0.21.1", language="npm"))]

    assert resolve_component_licenses(enhanced, tmp_path) == 1
    assert enhanced[0].component.license_spdx_id == "Apache-2.0"
