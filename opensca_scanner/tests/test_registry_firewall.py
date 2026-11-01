"""G-08 仓库防火墙准入评估单元测试。"""

import json

from opensca_scanner.core.engines.registry_firewall import (
    evaluate_admission,
    load_malicious_names,
)


def _libpack_with_malicious(tmp_path, extra=""):
    platform = tmp_path / "platform"
    platform.mkdir(parents=True, exist_ok=True)
    rows = (
        '[{"name":"tensrflwo","product":"tensrflwo","type":"typosquatting",'
        '"language":"pypi","target":"tensorflow","description":"x","severity":"critical",'
        '"source":"PyPI","reference":"https://example.com"},'
        '{"name":"evilpkg","product":"evilpkg","type":"backdoor","language":"npm",'
        '"target":"","description":"backdoor","severity":"critical","source":"npm",'
        '"reference":"https://example.com"}' + extra + "]"
    )
    (platform / "malicious_packages.json").write_text(rows, encoding="utf-8")
    return str(tmp_path)


class TestLoadMaliciousNames:
    def test_flat_index(self, tmp_path):
        names = load_malicious_names(_libpack_with_malicious(tmp_path))
        assert names["tensrflwo"] == "typosquatting"
        assert names["evilpkg"] == "backdoor"

    def test_missing_root_empty(self):
        assert load_malicious_names("") == {}


class TestEvaluateAdmission:
    def test_malicious_exact_deny(self, tmp_path):
        root = _libpack_with_malicious(tmp_path)
        out = evaluate_admission([{"name": "evilpkg", "version": "1.0", "ecosystem": "npm"}], libpack_root=root)
        d = out["decisions"][0]
        assert d["decision"] == "deny" and d["rule"] == "malicious-db:backdoor"
        assert out["summary"]["deny"] == 1

    def test_typosquat_libpack_deny(self, tmp_path):
        root = _libpack_with_malicious(tmp_path)
        out = evaluate_admission([{"name": "Tensrflwo", "version": "2.0", "ecosystem": "pypi"}], libpack_root=root)
        d = out["decisions"][0]
        assert d["decision"] == "deny"
        # 库内条目类型即 typosquatting：规则 1（恶意库直配）先于名称相似度信号命中
        assert d["rule"] == "malicious-db:typosquatting"

    def test_typosquat_name_signal_without_db(self):
        # 无库数据时，仅靠名称相似度（距离≤1）也应 deny（loash→lodash 距离 1）
        out = evaluate_admission([{"name": "loash", "version": "4.0", "ecosystem": "npm"}], libpack_root="")
        d = out["decisions"][0]
        assert d["decision"] == "deny"
        assert d["rule"].startswith("typosquat:name-similarity")

    def test_name_similarity_review(self, tmp_path):
        root = _libpack_with_malicious(tmp_path)
        out = evaluate_admission(
            [{"name": "reqwests", "version": "1.0", "ecosystem": "pypi"}], libpack_root=root
        )
        d = out["decisions"][0]
        assert d["decision"] in ("review", "deny")  # 距离=2 → review；≤1 → deny
        assert d["rule"].startswith("typosquat:")

    def test_clean_allow(self, tmp_path):
        root = _libpack_with_malicious(tmp_path)
        out = evaluate_admission(
            [{"name": "totally-normal-lib", "version": "3.1.4", "ecosystem": "pypi"}],
            libpack_root=root,
        )
        d = out["decisions"][0]
        assert d["decision"] == "allow"
        assert out["summary"]["allow"] == 1

    def test_explicit_index_overrides_libpack(self, tmp_path):
        out = evaluate_admission(
            [{"name": "blockme", "version": "1", "ecosystem": "npm"}],
            malicious_names={"blockme": "malicious"},
            libpack_root=str(tmp_path),
        )
        assert out["decisions"][0]["decision"] == "deny"

    def test_summary_counts(self, tmp_path):
        root = _libpack_with_malicious(tmp_path)
        out = evaluate_admission(
            [
                {"name": "evilpkg", "version": "1", "ecosystem": "npm"},
                {"name": "clean-one", "version": "1", "ecosystem": "npm"},
            ],
            libpack_root=root,
        )
        assert out["summary"] == {"allow": 1, "review": 0, "deny": 1}
