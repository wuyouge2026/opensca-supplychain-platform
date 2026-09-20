"""zizmor 引擎的三条硬约束。

1. 项目里没有 workflow → 不调用外部二进制、不报错、返回空；
2. 二进制不存在 → 跳过并告警，**不阻断**整体扫描；
3. SARIF 里的相对路径要能还原成正确文件路径（两种基准都出现过）。
"""

import json

from opensca_scanner.core.engines.zizmor_engine import ZizmorEngine

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "zizmor", "rules": [{"id": "template-injection"}]}},
            "results": [
                {
                    "ruleId": "template-injection",
                    "level": "error",
                    "message": {"text": "注入：${{ github.event.issue.title }}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": ".github/workflows/ci.yml"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                },
                {
                    "ruleId": "unpinned-uses",
                    "level": "warning",
                    "message": {"text": "action 未固定版本"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "release.yml"},
                                "region": {"startLine": 7},
                            }
                        }
                    ],
                },
            ],
        }
    ],
}


def _make_workflows(tmp_path):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    return workflows


def test_无workflow目录_不调用外部二进制(tmp_path, monkeypatch):
    engine = ZizmorEngine()
    calls = []
    monkeypatch.setattr(engine, "_run", lambda binary, target: calls.append(target) or "")

    assert engine.workflow_targets(str(tmp_path)) == []
    assert engine.scan(str(tmp_path)) == []
    assert calls == []


def test_只有非yaml文件_视为无workflow(tmp_path):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "README.md").write_text("说明", encoding="utf-8")

    assert ZizmorEngine().workflow_targets(str(tmp_path)) == []


def test_二进制缺失_跳过且不抛异常(tmp_path, monkeypatch):
    _make_workflows(tmp_path)
    engine = ZizmorEngine(zizmor_path="definitely-not-installed-zizmor")
    monkeypatch.setattr("opensca_scanner.core.engines.zizmor_engine.shutil.which", lambda name: None)

    assert engine.is_available() is False
    assert engine.scan(str(tmp_path)) == []


def test_解析sarif并还原两种相对路径(tmp_path, monkeypatch):
    _make_workflows(tmp_path)
    engine = ZizmorEngine()
    engine._binary = "zizmor"  # 视为已就绪，避免依赖测试机是否装了 zizmor
    monkeypatch.setattr(engine, "_run", lambda binary, target: json.dumps(SARIF))

    findings = engine.scan(str(tmp_path))

    assert len(findings) == 2
    by_rule = {f["id"]: f for f in findings}

    # 相对仓库根的 uri：按项目根还原
    assert by_rule["template-injection"]["file_path"] == str(
        tmp_path / ".github" / "workflows" / "ci.yml"
    )
    # 相对扫描目标的 uri：按 workflow 目录还原（不能拼成 workflows/.github/...）
    assert by_rule["unpinned-uses"]["file_path"] == str(
        tmp_path / ".github" / "workflows" / "release.yml"
    )
    assert by_rule["template-injection"]["severity"] == "high"
    assert all(f["category"] == "cicd" and f["source"] == "zizmor" for f in findings)


def test_输出不是合法json_跳过而不是报错(tmp_path, monkeypatch):
    _make_workflows(tmp_path)
    engine = ZizmorEngine()
    engine._binary = "zizmor"
    monkeypatch.setattr(engine, "_run", lambda binary, target: "这不是 JSON")

    assert engine.scan(str(tmp_path)) == []


def test_可执行文件不存在时_run_返回空串(tmp_path):
    engine = ZizmorEngine()

    # 真实调用一个不存在的可执行文件：应被捕获并返回空串，而不是抛异常
    assert engine._run(str(tmp_path / "no-such-binary"), str(tmp_path)) == ""
