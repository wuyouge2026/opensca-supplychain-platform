"""联网 / 断网双模式兼容性测试。

背景：平台要同时支持"联网自更新"与"内网离线升级包"两种运行方式，二者共用同一套代码，
差异只体现在取数口：引擎命令是否带"不联网"参数、规则/许可证从哪里读。
这里锁定这些差异，避免以后有人只改了一处，导致离线环境静默失效。
"""

import json
from pathlib import Path

import pytest

from opensca_scanner.core import license_resolver, runtime_mode
from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine
from opensca_scanner.core.engines.trivy_engine import TrivyEngine
from opensca_scanner.core.license_resolver import (
    load_license_snapshot,
    lookup_snapshot_license,
    resolve_component_licenses,
)
from opensca_scanner.core.models import Component, EnhancedComponent


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in (
        "OPENSCA_NETWORK_MODE",
        "OPENSCA_LIBPACK_ROOT",
        "OPENSCA_RULES_DIR",
        "OPENSCA_LICENSE_SNAPSHOT",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE", None)
    yield


# ── 模式判定 ──────────────────────────────────────────

def test_default_mode_is_online(monkeypatch):
    assert runtime_mode.network_mode() == runtime_mode.ONLINE
    assert runtime_mode.is_offline() is False


def test_offline_aliases(monkeypatch):
    for value in ("offline", "OFFLINE", "air-gapped", "none"):
        monkeypatch.setenv("OPENSCA_NETWORK_MODE", value)
        assert runtime_mode.is_offline() is True


def test_unknown_mode_falls_back_to_online(monkeypatch):
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "whatever")
    assert runtime_mode.network_mode() == runtime_mode.ONLINE


# ── 规则目录优先级 ────────────────────────────────────

def test_rules_dir_explicit_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path / "rules-explicit"))
    assert runtime_mode.rules_dir() == str(tmp_path / "rules-explicit")


def test_rules_dir_from_libpack(tmp_path, monkeypatch):
    (tmp_path / "platform").mkdir()
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(tmp_path))

    assert runtime_mode.rules_dir() == str(tmp_path / "platform")


def test_rules_dir_default_is_package_rules():
    # 历史 bug：默认算成了 core/rules（代码目录），导致规则文件读不到、发现数默默变少
    path = Path(runtime_mode.rules_dir())

    assert path.is_dir()
    assert path.name == "rules"
    assert path.parent.name == "opensca_scanner"
    assert (path / "cn_vuln_db.json").exists()


def test_trivy_cache_dir_explicit_in_both_modes(tmp_path, monkeypatch):
    """trivy 缓存目录必须总是显式给出（容器 HOME 可能被宿主污染，缓存会落错位置）。"""
    monkeypatch.setenv("OPENSCA_TRIVY_CACHE_DIR", str(tmp_path / "cache"))

    assert runtime_mode.trivy_cache_dir() == str(tmp_path / "cache")


def test_trivy_cache_dir_prefers_libpack_when_offline(tmp_path, monkeypatch):
    libpack_trivy = tmp_path / "trivy"
    libpack_trivy.mkdir(parents=True)
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(tmp_path))

    assert runtime_mode.trivy_cache_dir() == str(libpack_trivy)


# ── semgrep 规则来源 ──────────────────────────────────

def test_semgrep_config_online_keeps_requested(monkeypatch):
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "online")
    assert runtime_mode.semgrep_config("auto") == "auto"


def test_semgrep_config_offline_uses_local_rules(tmp_path, monkeypatch):
    rules = tmp_path / "semgrep" / "rules"
    rules.mkdir(parents=True)
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(tmp_path))

    assert runtime_mode.semgrep_config("auto") == str(rules)


def test_semgrep_config_offline_without_pack_keeps_requested(monkeypatch):
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
    assert runtime_mode.semgrep_config("auto") == "auto"


# ── 引擎命令：离线参数只在 offline 加 ─────────────────

def test_trivy_online_command_has_no_offline_flags():
    cmd = TrivyEngine(trivy_path="trivy")._build_command("/tmp/p")

    assert "--skip-db-update" not in cmd
    assert "--skip-java-db-update" not in cmd
    assert "--cache-dir" not in cmd
    assert "--format" in cmd and "json" in cmd


def test_trivy_offline_command_skips_db_update_and_uses_cache_dir():
    cmd = TrivyEngine(trivy_path="trivy", offline=True, cache_dir="/libpack/trivy")._build_command("/tmp/p")

    assert "--skip-db-update" in cmd
    assert "--skip-java-db-update" in cmd
    assert cmd[cmd.index("--cache-dir") + 1] == "/libpack/trivy"


def test_trivy_offline_can_point_to_internal_registry():
    cmd = TrivyEngine(
        trivy_path="trivy", offline=True, db_repository="registry.intranet/trivy-db:2"
    )._build_command("/tmp/p")

    assert cmd[cmd.index("--db-repository") + 1] == "registry.intranet/trivy-db:2"


def test_osv_online_command_has_no_offline_flags():
    cmd = OSVScannerEngine(osvscanner_path="osv-scanner")._build_command("/tmp/p", "/tmp/o.json")

    assert "--offline" not in cmd
    assert "--offline-vulnerabilities" not in cmd


def test_osv_offline_command_disables_network():
    cmd = OSVScannerEngine(osvscanner_path="osv-scanner", offline=True)._build_command("/tmp/p", "/tmp/o.json")

    assert "--offline" in cmd
    assert "--offline-vulnerabilities" in cmd


# ── 许可证：离线快照优先 ───────────────────────────────

def test_load_and_lookup_license_snapshot(tmp_path, monkeypatch):
    snapshot = tmp_path / "license-snapshot.json"
    snapshot.write_text(json.dumps({
        "npm|lodash@4.17.20": "MIT",
        "PyPI|flask@0.12.2": "BSD-3-Clause",
    }), encoding="utf-8")

    table = load_license_snapshot(str(snapshot))

    assert table["npm|lodash@4.17.20"] == ("MIT", "MIT")

    # 走真实通路（环境变量 → 查找）而不是直接给私有缓存赋值：
    # 缓存自 C5a 起按 (路径, mtime) 失效，直接注入的缓存会在下次查找时被覆盖
    monkeypatch.setenv("OPENSCA_LICENSE_SNAPSHOT", str(snapshot))
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE", None)
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE_KEY", None)

    assert lookup_snapshot_license("lodash", "4.17.20", "npm") == ("MIT", "MIT")
    # 生态大小写不敏感；未命中的返回空
    assert lookup_snapshot_license("flask", "0.12.2", "PyPI") == ("BSD-3-Clause", "BSD-3-Clause")
    assert lookup_snapshot_license("axios", "0.21.1", "npm") == ("", "")


def test_load_license_snapshot_broken_file_is_ignored(tmp_path):
    broken = tmp_path / "license-snapshot.json"
    broken.write_text("{ not json", encoding="utf-8")

    assert load_license_snapshot(str(broken)) == {}


def test_resolve_uses_snapshot_without_touching_network(tmp_path, monkeypatch):
    """断网场景：快照命中就不该再走注册表（否则内网会白等超时）。"""
    snapshot = tmp_path / "license-snapshot.json"
    snapshot.write_text(json.dumps({"npm|axios@0.21.1": "MIT"}), encoding="utf-8")
    monkeypatch.setenv("OPENSCA_LICENSE_SNAPSHOT", str(snapshot))

    network_calls = {"n": 0}

    def fail_network(*args, **kwargs):  # pragma: no cover
        network_calls["n"] += 1
        raise AssertionError("快照命中时不应发起网络查询")

    monkeypatch.setattr("urllib.request.urlopen", fail_network)

    component = EnhancedComponent(component=Component(name="axios", version="0.21.1", language="npm"))
    resolved = resolve_component_licenses([component], tmp_path)

    assert resolved == 1
    assert component.component.license_spdx_id == "MIT"
    assert component.component.raw_metadata["license_source"] == "libpack-snapshot"
    assert network_calls["n"] == 0


def test_snapshot_cache_invalidates_on_file_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """替换快照文件后必须重新加载（不重启扫描进程也算数）。

    为什么值得一条专门的测试：`_SNAPSHOT_CACHE` 曾是进程级一次性缓存 —— 现场按文档
    「apply 后下一次扫描即生效」换了快照，结果读到的还是旧表，表现为"替换了却看起来没生效"，
    属于最难归因的一类故障（快照本身合法、日志也不会报错）。
    """
    import os

    path = tmp_path / "license-snapshot.json"
    path.write_text(
        json.dumps([{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "license": "MIT"}]),
        encoding="utf-8",
    )
    os.utime(path, (1_700_000_000, 1_700_000_000))
    monkeypatch.setenv("OPENSCA_LICENSE_SNAPSHOT", str(path))
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE", None)
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE_KEY", None)

    assert lookup_snapshot_license("lodash", "4.17.20", "npm") == ("MIT", "MIT")

    # 换一份内容并推进 mtime（模拟 libpack 原子切换）
    path.write_text(
        json.dumps(
            [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "license": "Apache-2.0"}]
        ),
        encoding="utf-8",
    )
    os.utime(path, (1_800_000_000, 1_800_000_000))

    assert lookup_snapshot_license("lodash", "4.17.20", "npm") == ("Apache-2.0", "Apache-2.0")


# ── trivy 漏洞库：本地优先（不依赖 mirror 可达）─────────────────

def _make_trivy_cache(root: Path, with_db: bool = True) -> Path:
    cache = root / "trivy"
    (cache / "db").mkdir(parents=True, exist_ok=True)
    if with_db:
        (cache / "db" / "trivy.db").write_bytes(b"fake-db")
    return cache


def test_trivy_cache_dir_prefers_libpack_when_local_db_exists(tmp_path, monkeypatch):
    """online 模式：libpack 里有可用 DB 时也要用它（mirror 不可达时这是唯一可用库）。"""
    libpack = tmp_path / "libpack"
    _make_trivy_cache(libpack, with_db=True)
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(libpack))
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "online")

    assert runtime_mode.trivy_cache_dir() == str(libpack / "trivy")


def test_trivy_cache_dir_falls_back_when_libpack_has_no_db(tmp_path, monkeypatch):
    """libpack 没有 DB 就不要硬用它：此时应允许联网下载（走默认缓存目录）。"""
    libpack = tmp_path / "libpack"
    _make_trivy_cache(libpack, with_db=False)
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(libpack))
    monkeypatch.setenv("OPENSCA_NETWORK_MODE", "online")
    monkeypatch.setenv("OPENSCA_TRIVY_CACHE_DIR", str(tmp_path / "cache"))

    assert runtime_mode.trivy_cache_dir() == str(tmp_path / "cache")


def test_trivy_engine_skips_db_update_when_local_db_present(tmp_path):
    """有本地库就不去联网更新——实测内网下 mirror 不可达会让 trivy 整体 FATAL、无输出。"""
    cache = _make_trivy_cache(tmp_path, with_db=True)

    engine = TrivyEngine(trivy_path="trivy", offline=False, cache_dir=str(cache))
    cmd = engine._build_command(str(tmp_path))

    assert "--skip-db-update" in cmd
    assert "--skip-java-db-update" in cmd


def test_trivy_engine_allows_db_update_when_no_local_db(tmp_path):
    """没有本地库时保持原行为（允许更新），避免把在线部署锁死在陈旧库上。"""
    cache = _make_trivy_cache(tmp_path, with_db=False)

    engine = TrivyEngine(trivy_path="trivy", offline=False, cache_dir=str(cache))

    assert "--skip-db-update" not in engine._build_command(str(tmp_path))
