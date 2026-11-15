"""IAST / Fuzzing 的「可用性」必须说真话。

历史缺陷（2026-11-15 发现）：
  - ``IASTEngine.is_available()`` 末尾是 ``... or True``，恒为 True；
  - ``FuzzingEngine.is_available()`` 恒为 True。
两者都导致报告里分不清"真的做了运行时污点分析/模糊测试"与"只扫了配置文件/检查了有没有
fuzz 入口"——这正是本项目反复强调的"看起来能用"类问题。

现在的约定：
  - ``is_available()`` 只在**有真实工具产物**（运行期报告）时为 True；
  - 无产物时 ``scan()`` 仍执行内置启发式，但发现必须标注 ``*-heuristic`` + ``confidence=low``；
  - 并且必须往 ``scan_degradations`` 记一条降级原因，随 detector_status 出报告。
"""

from __future__ import annotations

import json

from opensca_scanner.core import scan_degradations
from opensca_scanner.core.engines.fuzzing_engine import FuzzingEngine
from opensca_scanner.core.engines.iast_engine import IASTEngine


def _write_json(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_iast_不可用_除非给了运行期报告():
    assert IASTEngine().is_available() is False
    assert IASTEngine(tool_path="", report_path="").is_available() is False
    # 路径给了但文件不存在，同样是"不可用"
    assert IASTEngine(report_path="不存在的报告.json").is_available() is False


def test_iast_给了报告就可解析(tmp_path):
    report = tmp_path / "iast.json"
    _write_json(report, {"findings": [
        {"id": "IAST-SQLI", "severity": "高危", "endpoint": "/api/x", "title": "SQL 注入"},
    ]})

    engine = IASTEngine(report_path=str(report))
    assert engine.is_available() is True

    findings = engine.scan(str(tmp_path))
    assert len(findings) == 1
    assert findings[0]["id"] == "IAST-SQLI"
    assert findings[0]["severity"] == "high"
    assert findings[0]["endpoint"] == "/api/x"


def test_iast_报告是顶层数组也能解析(tmp_path):
    report = tmp_path / "iast-list.json"
    _write_json(report, [{"id": "IAST-XSS", "severity": "medium", "url": "/p"}])

    findings = IASTEngine(report_path=str(report)).scan(str(tmp_path))

    assert len(findings) == 1
    assert findings[0]["id"] == "IAST-XSS"
    assert findings[0]["endpoint"] == "/p"


def test_iast_内置启发式发现必须标注来源与置信度(tmp_path):
    (tmp_path / "app.conf").write_text("debug = true\n", encoding="utf-8")
    scan_degradations.reset()

    findings = IASTEngine().scan(str(tmp_path))

    assert findings, "内置启发式应当仍能发现 debug=true"
    for finding in findings:
        assert finding["source"] == "iast-heuristic", "不得冒充真实 IAST 发现"
        assert finding.get("confidence") == "low"
    degradations = scan_degradations.snapshot()
    assert any(item["engine"] == "iast" for item in degradations), "降级必须显式上报"


def test_fuzzing_不可用_除非导入崩溃报告():
    assert FuzzingEngine().is_available() is False
    assert FuzzingEngine(tool_path="不存在的报告.json").is_available() is False


def test_fuzzing_内置检查标注启发式并记录降级(tmp_path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    scan_degradations.reset()

    findings = FuzzingEngine().scan(str(tmp_path))

    assert findings, "无 fuzz 入口时内置检查应给出提示项"
    for finding in findings:
        assert finding["source"] == "fuzzing-heuristic"
        assert finding.get("confidence") == "low"
    assert any(item["engine"] == "fuzzing" for item in scan_degradations.snapshot())


def test_fuzzing_导入报告后可用且以报告为准(tmp_path):
    report = tmp_path / "crash.json"
    _write_json(report, [{"id": "FUZZ-1", "severity": "critical", "crash_path": "/tmp/c"}])

    engine = FuzzingEngine(tool_path=str(report))
    assert engine.is_available() is True

    findings = engine.scan(str(tmp_path))
    assert len(findings) == 1
    assert findings[0]["severity"] == "critical"
    assert findings[0]["source"] == "fuzzing"
