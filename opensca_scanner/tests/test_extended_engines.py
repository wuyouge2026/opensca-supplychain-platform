"""扩展检测引擎测试。"""

from pathlib import Path

from opensca_scanner.core.aggregator.result_merger import ResultMerger
from opensca_scanner.core.engines.fuzzing_engine import FuzzingEngine
from opensca_scanner.core.engines.iast_engine import IASTEngine
from opensca_scanner.core.engines.provenance_engine import ProvenanceEngine
from opensca_scanner.core.engines.secret_engine import SecretEngine
from opensca_scanner.core.scoring.calculator import ScoreCalculator


def test_secret_and_provenance_engines_emit_findings(tmp_path: Path):
    """Secret 与 Provenance 内置引擎应产生标准发现。"""
    (tmp_path / ".env").write_text(
        'API_KEY="abcdefghijklmnopqrstuvwxyz123456"\n',
        encoding="utf-8",
    )
    secret_findings = SecretEngine().scan(str(tmp_path))
    provenance_findings = ProvenanceEngine().scan(str(tmp_path))

    assert any(item["id"] == "SECRET-GENERIC-API-KEY" for item in secret_findings)
    assert any(item["id"] == "PROVENANCE-MISSING" for item in provenance_findings)

    merger = ResultMerger()
    calculator = ScoreCalculator()
    findings = merger.merge_to_findings_secret(secret_findings, calculator)
    findings += merger.merge_to_findings_provenance(provenance_findings, calculator)
    assert {f.category for f in findings} >= {"secret", "provenance"}


def test_iast_and_fuzzing_builtin_engines(tmp_path: Path):
    """IAST 与 Fuzzing 内置模式应支持无外部工具运行。"""
    (tmp_path / "app.py").write_text("debug=True\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text("module demo\n", encoding="utf-8")

    iast_findings = IASTEngine().scan(str(tmp_path))
    fuzzing_findings = FuzzingEngine().scan(str(tmp_path))

    assert any(item["id"] == "IAST-RUNTIME-DEBUG" for item in iast_findings)
    assert any(item["id"] == "FUZZ-TARGET-MISSING" for item in fuzzing_findings)

    merger = ResultMerger()
    calculator = ScoreCalculator()
    findings = merger.merge_to_findings_iast(iast_findings, calculator)
    findings += merger.merge_to_findings_fuzzing(fuzzing_findings, calculator)
    assert {f.category for f in findings} >= {"runtime_security", "fuzzing"}
