"""cnVuln 真实漏洞库（NVD 补库 + SQLite 默认化）契约测试。

钉住四件事（2026-12-16 任务）：
1. NVD CVE API v2 payload → 平台 cn_vuln_db 记录的转换字段与版本区间正确；
2. SQLite 默认化：req/ScanEngine 未传路径时按 OPENSCA_CN_VULN_DB → rules_dir()/vulndb.sqlite
   解析默认库；SQLite 与 JSON 同时存在时 SQLite 优先；两者都不可用时 cnVuln 引擎
   覆盖摘要如实报 ran=false + 原因（不是静默 0 条）；
3. cnnvd_id/cnvd_id 为空的记录仍按 CVE + 版本区间命中（NVD 记录没有国内编号）；
4. libpack_refresh 的 cnvuln 阶段离线时优雅降级：保留旧库并在 results 里报告。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.cn_vuln import CNVulnRule
from opensca_scanner.core.vulndb.builder import VulnDBBuilder


# ── NVD CVE API v2 → cn_vuln_db 记录 ─────────────────────────


def _nvd_payload() -> dict:
    """最小 NVD 2.0 响应样本（含 application CPE + 版本范围）。"""
    return {
        "resultsPerPage": 2,
        "startIndex": 0,
        "totalResults": 3,  # 分页测试会补第三条（CVE-2020-9488）在下一页
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "published": "2021-12-10T10:15:09.327",
                    "descriptions": [
                        {"lang": "en", "value": "Apache Log4j2 JNDI RCE (Log4Shell)"}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-506"}]}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:a:apache:log4j-core:2.0:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                            "versionStartIncluding": "2.0",
                                            "versionEndExcluding": "2.15.0",
                                        },
                                        {
                                            # 修复版本（vulnerable=false）不参与受影响区间
                                            "vulnerable": False,
                                            "criteria": (
                                                "cpe:2.3:a:apache:log4j-core:2.15.0:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                        },
                                    ],
                                }
                            ]
                        }
                    ],
                }
            },
            {
                "cve": {
                    "id": "CVE-2017-5645",
                    "published": "2017-04-17T19:30:00",
                    "descriptions": [
                        {"lang": "en", "value": "Apache Log4j serialization flaw"}
                    ],
                    "metrics": {},
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:a:apache:log4j-core:2.1:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                            "versionStartIncluding": "2.0",
                                            "versionEndExcluding": "2.8.2",
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            },
        ],
    }


def _seed_cn_record() -> dict:
    # 用 Log4Shell 区间（含 2.14.1）：测试组件版本 2.14.1 必须能命中种子记录，
    # 否则 SQLite 命中断言会因为“版本本来就不在区间内”而假失败
    return {
        "vendor": "org.apache.logging.log4j",
        "product": "log4j-core",
        "version_range": "[2.13.0,2.15.0)",
        "language": "java",
        "id": "CUSTOM-ID-0001",
        "cve_id": "CVE-2021-44228",
        "cnnvd_id": "CNNVD-202112-799",
        "cnvd_id": "CNVD-2021-100238",
        "name": "Apache Log4j 远程代码执行漏洞（Log4Shell）",
        "description": "demo",
        "suggestion": "升级",
        "attack_type": "远程",
        "release_date": "2021-12-10",
        "security_level_id": 1,
        "exploit_level_id": 0,
    }


class TestMapNvdCves:
    """NVD payload → 平台记录 schema 的字段级契约。"""

    def test_converts_cpe_range_to_record_shape(self):
        from opensca_scanner.core.intel.libpack_refresh import map_nvd_cves

        records = map_nvd_cves(_nvd_payload())
        by_cve = {r["cve_id"]: r for r in records}
        assert set(by_cve) == {"CVE-2021-44228", "CVE-2017-5645"}

        rec = by_cve["CVE-2021-44228"]
        assert set(rec) == {
            "vendor", "product", "version_range", "language", "id",
            "cve_id", "cnnvd_id", "cnvd_id", "name", "description",
            "suggestion", "attack_type", "release_date",
            "security_level_id", "exploit_level_id",
        }
        assert rec["vendor"] == "apache"
        assert rec["product"] == "log4j-core"
        # vulnerable=true 的 CPE 区间；vulnerable=false 的 2.15.0（修复版）不产生区间
        assert rec["version_range"] == "[2.0,2.15.0)"
        assert rec["id"] == "CVE-2021-44228"
        # NVD 记录没有国内编号：允许为空串（匹配按 CVE + 版本区间）
        assert rec["cnnvd_id"] == ""
        assert rec["cnvd_id"] == ""
        assert rec["name"] == "Apache Log4j2 JNDI RCE (Log4Shell)"
        assert rec["release_date"] == "2021-12-10"
        assert rec["security_level_id"] == 1  # CRITICAL → 1
        assert rec["language"] == ""

    def test_second_cve_range(self):
        from opensca_scanner.core.intel.libpack_refresh import map_nvd_cves

        by_cve = {r["cve_id"]: r for r in map_nvd_cves(_nvd_payload())}
        rec = by_cve["CVE-2017-5645"]
        assert rec["version_range"] == "[2.0,2.8.2)"
        assert rec["security_level_id"] == 0  # 无 CVSS 数据 → 未知，不猜

    def test_skips_non_application_and_malformed(self):
        from opensca_scanner.core.intel.libpack_refresh import map_nvd_cves

        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-OS-0001",
                        "published": "2024-01-01T00:00:00",
                        "descriptions": [{"lang": "en", "value": "os cpe only"}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "operator": "OR",
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": (
                                                    "cpe:2.3:o:linux:linux_kernel:6.1:"
                                                    "*:*:*:*:*:*:*:*"
                                                ),
                                            }
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                },
                {"cve": {"id": "CVE-NO-CFG-0001"}},
            ]
        }
        records = map_nvd_cves(payload)
        assert records == []

    def test_empty_payload_yields_no_records(self):
        from opensca_scanner.core.intel.libpack_refresh import map_nvd_cves

        assert map_nvd_cves({"vulnerabilities": []}) == []
        assert map_nvd_cves({}) == []


class TestFetchNvdPages:
    """分页取数：startIndex 推进、total 封顶、单页失败即报错。"""

    def test_fetches_until_total_reached(self, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        page1 = _nvd_payload()
        page2 = {
            "resultsPerPage": 2,
            "startIndex": 2,
            "totalResults": 3,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2020-9488",
                        "published": "2020-04-27T13:15:00",
                        "descriptions": [{"lang": "en", "value": "log4j trust"}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "operator": "OR",
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": (
                                                    "cpe:2.3:a:apache:log4j-core:2.0:"
                                                    "*:*:*:*:*:*:*:*"
                                                ),
                                                "versionStartIncluding": "2.0-beta",
                                                "versionEndExcluding": "2.13.3",
                                            }
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                }
            ],
        }
        calls: list[dict] = []

        def fake_http(url: str, attempts: int = 3) -> bytes:
            for token, payload in (("startIndex=0", page1), ("startIndex=2", page2)):
                if token in url:
                    calls.append({"url": url})
                    return json.dumps(payload).encode("utf-8")
            raise AssertionError(f"unexpected url {url}")

        monkeypatch.setattr(lr, "_http", fake_http)
        records = lr.fetch_nvd_cve_records(max_records=0, page_delay=0)
        assert len(calls) == 2
        assert {r["cve_id"] for r in records} == {
            "CVE-2021-44228", "CVE-2017-5645", "CVE-2020-9488",
        }

    def test_max_records_caps_pages(self, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        big = {
            "resultsPerPage": 2,
            "startIndex": 0,
            "totalResults": 99999,
            "vulnerabilities": [
                v for v in _nvd_payload()["vulnerabilities"]
            ],
        }
        monkeypatch.setattr(
            lr, "_http", lambda url, attempts=3: json.dumps(big).encode("utf-8")
        )
        records = lr.fetch_nvd_cve_records(max_records=1, page_delay=0)
        assert len(records) <= 1

    def test_429_is_retried_with_window_backoff(self, monkeypatch):
        """NVD 匿名档 429：等窗口重置后重试同一页，而不是单源失败。"""
        import opensca_scanner.core.intel.libpack_refresh as lr

        page2 = {
            "resultsPerPage": 2,
            "startIndex": 2,
            "totalResults": 3,
            "vulnerabilities": [],
        }
        sleeps: list[float] = []
        state = {"calls": 0}

        def flaky_http(url: str, attempts: int = 3) -> bytes:
            state["calls"] += 1
            if state["calls"] == 1:
                raise RuntimeError("HTTP Error 429: Too Many Requests")
            chosen = page2 if "startIndex=2" in url else _nvd_payload()
            return json.dumps(chosen).encode("utf-8")

        monkeypatch.setattr(lr, "_http", flaky_http)
        monkeypatch.setattr(lr.time, "sleep", lambda s: sleeps.append(s))
        records = lr.fetch_nvd_cve_records(max_records=0, page_delay=0)
        assert state["calls"] == 3  # 1 次 429 + 首页重试 + 第二页
        assert sleeps and sleeps[0] >= lr.NVD_429_BACKOFF_SECONDS
        assert {r["cve_id"] for r in records} == {"CVE-2021-44228", "CVE-2017-5645"}

    def test_429_gives_up_after_max_retries(self, monkeypatch):
        """连续 429 超过重试上限：抛出（单源失败，调用方保留旧库）。"""
        import pytest as _pytest

        import opensca_scanner.core.intel.libpack_refresh as lr

        def always_429(url: str, attempts: int = 3) -> bytes:
            raise RuntimeError("HTTP Error 429: Too Many Requests")

        monkeypatch.setattr(lr, "_http", always_429)
        monkeypatch.setattr(lr.time, "sleep", lambda s: None)
        with _pytest.raises(RuntimeError, match="429"):
            lr.fetch_nvd_cve_records(max_records=0, page_delay=0)


# ── SQLite 默认化与诚实覆盖 ───────────────────────────────────


def _build_sqlite(records: list[dict], db_path: Path) -> Path:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    json_tmp = db_path.parent / "_seed.json"
    json_tmp.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    VulnDBBuilder(str(db_path)).build_from_json(str(json_tmp))
    return db_path


def _make_pipeline(tmp_path, monkeypatch, *, json_records=None, sqlite_mode="default"):
    """搭好 rules_dir（JSON 库）与默认/环境 SQLite，返回 create_default_pipeline 产物。"""
    rules = tmp_path / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "cn_vuln_db.json").write_text(
        json.dumps(json_records if json_records is not None else [_seed_cn_record()],
                   ensure_ascii=False),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules))

    from opensca_scanner.core.pipeline import create_default_pipeline

    if sqlite_mode == "default":
        _build_sqlite([_seed_cn_record()], rules / "vulndb.sqlite")
        return create_default_pipeline()
    if sqlite_mode == "env":
        db = _build_sqlite([_seed_cn_record()], tmp_path / "env" / "vulndb.sqlite")
        monkeypatch.setenv("OPENSCA_CN_VULN_DB", str(db))
        return create_default_pipeline()
    if sqlite_mode == "none":
        monkeypatch.delenv("OPENSCA_CN_VULN_DB", raising=False)
        return create_default_pipeline()
    if sqlite_mode == "junk_env_with_default":
        # 显式传了坏路径（如平台仍下发旧路径）→ 回落默认库而不是 JSON
        monkeypatch.delenv("OPENSCA_CN_VULN_DB", raising=False)
        _build_sqlite([_seed_cn_record()], rules / "vulndb.sqlite")
        return create_default_pipeline(cn_vuln_db=str(tmp_path / "missing.sqlite"))
    raise AssertionError(sqlite_mode)


def _cn_rule(pipeline):
    return next(r for r in pipeline.rules if r.rule_id == "CN_VULN_001")


_LOG4J = Component(
    name="log4j-core", vendor="org.apache.logging.log4j", version="2.14.1"
)


class TestSQLiteDefaultResolution:
    """req 为空时扫描器自己解析默认 SQLite 库；优先级 env > 默认路径。"""

    def test_sqlite_preferred_over_json_when_both_exist(self, tmp_path, monkeypatch):
        # JSON 里放一条 SQLite 没有的记录：如果引擎用了 JSON，它会命中 CVE-JSON-ONLY
        json_only = dict(_seed_cn_record(), id="JSON-ONLY", cve_id="CVE-JSON-ONLY")
        pipeline = _make_pipeline(
            tmp_path, monkeypatch,
            json_records=[_seed_cn_record(), json_only],
            sqlite_mode="default",
        )
        rule = _cn_rule(pipeline)
        findings = rule.analyze(_LOG4J, {})
        assert rule.db_source == "sqlite"
        assert findings, "SQLite 命中不了说明默认路径没生效"
        assert all(f.extra_data.get("cve_id") != "CVE-JSON-ONLY" for f in findings)

    def test_env_var_path_wins_over_default(self, tmp_path, monkeypatch):
        pipeline = _make_pipeline(tmp_path, monkeypatch, sqlite_mode="env")
        rule = _cn_rule(pipeline)
        rule.analyze(_LOG4J, {})
        assert rule.db_source == "sqlite"
        assert rule.sqlite_db_path == str(tmp_path / "env" / "vulndb.sqlite")

    def test_explicit_param_beats_env(self, tmp_path, monkeypatch):
        env_db = _build_sqlite([_seed_cn_record()], tmp_path / "env" / "vulndb.sqlite")
        param_db = _build_sqlite([_seed_cn_record()], tmp_path / "param" / "vulndb.sqlite")
        monkeypatch.setenv("OPENSCA_CN_VULN_DB", str(env_db))
        rules = tmp_path / "rules"
        rules.mkdir()
        (rules / "cn_vuln_db.json").write_text(
            json.dumps([_seed_cn_record()], ensure_ascii=False), encoding="utf-8"
        )
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules))
        from opensca_scanner.core.pipeline import create_default_pipeline

        pipeline = create_default_pipeline(cn_vuln_db=str(param_db))
        rule = _cn_rule(pipeline)
        rule.analyze(_LOG4J, {})
        assert rule.sqlite_db_path == str(param_db)

    def test_env_unusable_falls_back_to_default_sqlite(self, tmp_path, monkeypatch):
        # env 指向不存在的文件 → 回落 rules_dir()/vulndb.sqlite（仍是 SQLite，不是 JSON）
        monkeypatch.setenv("OPENSCA_CN_VULN_DB", str(tmp_path / "nope.sqlite"))
        pipeline = _make_pipeline(tmp_path, monkeypatch, sqlite_mode="junk_env_with_default")
        pipeline = pipeline  # junk_env_with_default 自带默认库
        rule = _cn_rule(pipeline)
        findings = rule.analyze(_LOG4J, {})
        assert rule.db_source == "sqlite"
        assert findings


class TestHonestCoverage:
    """cnVuln 引擎覆盖：没库 → ran=false + 原因；有库 → ran=true + note（条数/更新日期）。"""

    def _stage_entry(self, pipeline, findings=None):
        from types import SimpleNamespace

        from opensca_scanner.core.engine_stages import build_default_stages, run_stages
        from opensca_scanner.core.engine_stages.base import StageContext
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        ctx = StageContext(
            engine=SimpleNamespace(),
            project_path="/tmp/project",
            pipeline=pipeline,
            all_findings=findings or [],
            calculator=ScoreCalculator(),
        )
        summary = run_stages(build_default_stages(ctx))
        return next(item for item in summary if item["stage"] == "cnVuln")

    def test_missing_db_reports_ran_false_with_reason(self, tmp_path, monkeypatch):
        pipeline = _make_pipeline(
            tmp_path, monkeypatch, json_records=[], sqlite_mode="none"
        )
        # rules 目录里没有任何 JSON（上面 json_records=[] 已写入空数组 → 0 条也算无库？）
        # 空数组 JSON 属于"文件在但 0 条"，同样无产出，语义一致地按不可用处理
        entry = self._stage_entry(pipeline)
        assert entry["ran"] is False
        assert entry["findings"] == 0
        assert "国内漏洞库" in entry["error"]
        assert "SQLite" in entry["error"]

    def test_usable_db_reports_ran_true_with_count_and_date(self, tmp_path, monkeypatch):
        pipeline = _make_pipeline(tmp_path, monkeypatch, sqlite_mode="default")
        entry = self._stage_entry(pipeline)
        assert entry["ran"] is True
        assert entry["error"] == ""
        note = entry.get("note", "")
        assert "1 条" in note, note
        assert "更新于" in note

    def test_rule_registered_but_zero_hits_counts_as_ran(self, tmp_path, monkeypatch):
        pipeline = _make_pipeline(tmp_path, monkeypatch, sqlite_mode="default")
        entry = self._stage_entry(pipeline, findings=[])
        assert entry["ran"] is True
        assert entry["findings"] == 0

    def test_scan_report_carries_cnvuln_stage(self, tmp_path, monkeypatch):
        rules = tmp_path / "rules"
        rules.mkdir()
        (rules / "cn_vuln_db.json").write_text(
            json.dumps([_seed_cn_record()], ensure_ascii=False), encoding="utf-8"
        )
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules))
        monkeypatch.delenv("OPENSCA_CN_VULN_DB", raising=False)
        project = tmp_path / "project"
        project.mkdir()
        (project / ".env").write_text('API_KEY="abcdefghijklmnopqrstuvwxyz123456"\n')
        out = tmp_path / "out"

        from opensca_scanner.cli.scan_engine import ScanEngine

        engine = ScanEngine(
            mock=True, enable_secret_scan=True,
            trivy_path=str(tmp_path / "no-such-trivy"),
        )
        report = engine.run(str(project), ["json"], str(out))
        coverage = {item["stage"]: item for item in report.engine_coverage}
        assert "cnVuln" in coverage
        assert coverage["cnVuln"]["ran"] is True


class TestEmptyCnIdsStillMatch:
    """cnnvd_id/cnvd_id 为空的记录仍按 CVE + 版本区间命中（NVD 记录形态）。"""

    def _rule_with_record(self, tmp_path, record):
        db = _build_sqlite([record], tmp_path / "nvd" / "vulndb.sqlite")
        return CNVulnRule(sqlite_db_path=str(db))

    def test_sqlite_record_without_cn_ids_matches(self, tmp_path):
        record = {
            "vendor": "apache",
            "product": "log4j-core",
            "version_range": "[2.0,2.15.0)",
            "language": "",
            "id": "CVE-2021-44228",
            "cve_id": "CVE-2021-44228",
            "cnnvd_id": "",
            "cnvd_id": "",
            "name": "Apache Log4j2 JNDI RCE",
            "description": "RCE via JNDI",
            "suggestion": "升级到 2.15.0+",
            "attack_type": "远程",
            "release_date": "2021-12-10",
            "security_level_id": 1,
            "exploit_level_id": 0,
        }
        rule = self._rule_with_record(tmp_path, record)
        findings = rule.analyze(_LOG4J, {})
        assert len(findings) == 1
        assert findings[0].extra_data["cve_id"] == "CVE-2021-44228"
        assert findings[0].extra_data["cnnvd_id"] == ""
        assert findings[0].extra_data["cnvd_id"] == ""

    def test_json_record_without_cn_ids_matches(self):
        rules_json = Path(__file__).parent.parent / "opensca_scanner" / "rules"
        db_json = {
            "vendor": "", "product": "log4j-core",
            "version_range": "[2.0,2.15.0)", "language": "",
            "id": "CVE-TEST-NOCN", "cve_id": "CVE-TEST-NOCN",
            "cnnvd_id": "", "cnvd_id": "",
            "name": "NVD 补库记录", "description": "", "suggestion": "",
            "attack_type": "", "release_date": "",
            "security_level_id": 3, "exploit_level_id": 0,
        }
        # 直接走规则逻辑（不落盘）：JSON 加载器要求文件，落临时文件
        import tempfile

        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump([db_json], fh)
            path = fh.name
        try:
            rule = CNVulnRule(db_path=path)
            findings = rule.analyze(_LOG4J, {})
            assert len(findings) == 1
            assert findings[0].extra_data["cve_id"] == "CVE-TEST-NOCN"
        finally:
            Path(path).unlink(missing_ok=True)

    def test_fixed_version_does_not_match_nvd_range(self, tmp_path):
        record = {
            "vendor": "apache", "product": "log4j-core",
            "version_range": "[2.0,2.15.0)", "language": "",
            "id": "CVE-2021-44228", "cve_id": "CVE-2021-44228",
            "cnnvd_id": "", "cnvd_id": "",
            "name": "x", "description": "", "suggestion": "",
            "attack_type": "", "release_date": "",
            "security_level_id": 1, "exploit_level_id": 0,
        }
        rule = self._rule_with_record(tmp_path, record)
        fixed = Component(name="log4j-core", vendor="apache", version="2.15.0")
        assert rule.analyze(fixed, {}) == []


# ── libpack_refresh：cnvuln 阶段 ─────────────────────────────


class TestRefreshCNVulnStage:
    """NVD 补库阶段：离线优雅降级 + 产物落 platform/cn_vuln_db.json + SQLite。"""

    def test_degrades_gracefully_offline(self, tmp_path, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        root = tmp_path / "libpack"
        platform = root / "platform"
        platform.mkdir(parents=True)
        (platform / "cn_vuln_db.json").write_text(
            json.dumps([_seed_cn_record()], ensure_ascii=False), encoding="utf-8"
        )

        def boom(url: str, attempts: int = 3) -> bytes:
            raise OSError("network unreachable")

        monkeypatch.setattr(lr, "_http", boom)
        db_path = tmp_path / "out" / "vulndb.sqlite"
        result = lr.refresh_cn_vuln_db(
            out_dir=tmp_path / "out", libpack_root=root, db_path=str(db_path)
        )
        assert result["fetched"] is False
        assert result["records"] == 1
        # 旧库保留（原文件未动，且 staging 产物含旧记录）
        merged = json.loads((tmp_path / "out" / "platform" / "cn_vuln_db.json").read_text("utf-8"))
        assert {r["cve_id"] for r in merged} == {"CVE-2021-44228"}
        # SQLite 里也是旧记录
        conn = sqlite3.connect(str(db_path))
        count = conn.execute("SELECT COUNT(*) FROM cn_vuln").fetchone()[0]
        conn.close()
        assert count == 1

    def test_run_wires_cnvuln_stage_and_builds_db(self, tmp_path, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        root = tmp_path / "libpack"
        platform = root / "platform"
        platform.mkdir(parents=True)
        (platform / "cn_vuln_db.json").write_text(
            json.dumps([_seed_cn_record()], ensure_ascii=False), encoding="utf-8"
        )
        monkeypatch.setattr(lr, "fetch_nvd_cve_records", lambda max_records=0: [])

        results = lr.run(
            tmp_path / "out", {"cnvuln"}, root, None, 0, 0, 0,
            cnvuln_build_db=True,
        )
        assert results["cn_vuln"].startswith("OK")
        # staging 产物保留既有 CN 记录（NVD 没给新数据时不清空旧库）
        merged = json.loads(
            (tmp_path / "out" / "platform" / "cn_vuln_db.json").read_text("utf-8")
        )
        assert {r["cve_id"] for r in merged} == {"CVE-2021-44228"}
        db_path = tmp_path / "out" / "platform" / "vulndb.sqlite"
        conn = sqlite3.connect(str(db_path))
        count = conn.execute("SELECT COUNT(*) FROM cn_vuln").fetchone()[0]
        conn.close()
        assert count == 1

    def test_run_merges_nvd_records_with_existing(self, tmp_path, monkeypatch):
        import opensca_scanner.core.intel.libpack_refresh as lr

        root = tmp_path / "libpack"
        platform = root / "platform"
        platform.mkdir(parents=True)
        (platform / "cn_vuln_db.json").write_text(
            json.dumps([_seed_cn_record()], ensure_ascii=False), encoding="utf-8"
        )
        nvd_record = {
            "vendor": "apache", "product": "log4j-core",
            "version_range": "[2.0,2.8.2)", "language": "",
            "id": "CVE-2017-5645", "cve_id": "CVE-2017-5645",
            "cnnvd_id": "", "cnvd_id": "",
            "name": "Apache Log4j serialization flaw", "description": "x",
            "suggestion": "upgrade",
            "attack_type": "", "release_date": "2017-04-17",
            "security_level_id": 2, "exploit_level_id": 0,
        }
        monkeypatch.setattr(
            lr, "fetch_nvd_cve_records", lambda max_records=0: [nvd_record]
        )
        results = lr.run(
            tmp_path / "out", {"cnvuln"}, root, None, 0, 0, 0,
            cnvuln_build_db=True,
        )
        assert results["cn_vuln"].startswith("OK")
        merged = json.loads(
            (tmp_path / "out" / "platform" / "cn_vuln_db.json").read_text("utf-8")
        )
        assert {r["cve_id"] for r in merged} == {"CVE-2021-44228", "CVE-2017-5645"}
        # 合并后的库必须落 SQLite（默认化路径的源头）
        db_path = tmp_path / "out" / "platform" / "vulndb.sqlite"
        conn = sqlite3.connect(str(db_path))
        count = conn.execute("SELECT COUNT(*) FROM cn_vuln").fetchone()[0]
        conn.close()
        assert count == 2


# ── 安全护栏：默认 SQLite 路径必须在允许的输入根内 ────────────


def test_default_db_path_passes_input_guard(tmp_path, monkeypatch):
    platform = tmp_path / "platform"
    platform.mkdir()
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(platform))
    from opensca_scanner.core.runtime_mode import rules_dir
    from opensca_scanner.core.scan_guard import assert_allowed_input_path

    # 不应抛 UnsafeInputError（默认路径解析在服务端校验之后仍合规）
    assert_allowed_input_path(
        str(Path(rules_dir()) / "vulndb.sqlite"), field="cn_vuln_db"
    )
