"""SARIF 解析层的行为约束。

关键点：SARIF 只有 error/warning/note 三档，critical 不能从 level 推断；
缺位置的条目**不能丢**（丢了就是静默漏报），也**不能编造**文件行号。
"""

from opensca_scanner.core.aggregator.sarif_reader import parse_sarif

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "zizmor",
                    "rules": [
                        {
                            "id": "template-injection",
                            "shortDescription": {"text": "模板注入"},
                            "helpUri": "https://docs.zizmor.sh/audits/#template-injection",
                        },
                        {"id": "unpinned-uses"},
                    ],
                }
            },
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
                {
                    "ruleId": "missing-location",
                    "level": "note",
                    "message": {"text": "没有位置信息的提示"},
                },
            ],
        }
    ],
}


def test_parse_sarif_映射级别与位置():
    findings = parse_sarif(SARIF, source="zizmor", category="cicd")

    assert len(findings) == 3
    first, second, third = findings

    # error 只能映射到 high：SARIF 没有 critical 这一档
    assert first["severity"] == "high"
    assert first["file_path"] == ".github/workflows/ci.yml"
    assert first["line"] == 42
    assert first["source"] == "zizmor"
    assert first["category"] == "cicd"
    assert first["reference"].endswith("#template-injection")

    assert second["severity"] == "medium"
    assert second["line"] == 7
    # 规则没有 shortDescription 时，用消息兜底当标题
    assert second["title"] == "action 未固定版本"

    # 缺位置：保留条目，但不编造路径与行号
    assert third["severity"] == "low"
    assert third["file_path"] == ""
    assert third["line"] is None


def test_parse_sarif_空文档与空runs():
    assert parse_sarif({}, source="zizmor") == []
    assert parse_sarif({"runs": []}, source="zizmor") == []


def test_parse_sarif_不规则结构不抛异常():
    weird = {"runs": [{"results": [None, {"ruleId": "x"}, {"locations": [None]}]}]}

    findings = parse_sarif(weird, source="zizmor")

    assert [f["id"] for f in findings] == ["x", "ZIZMOR-UNKNOWN"]
