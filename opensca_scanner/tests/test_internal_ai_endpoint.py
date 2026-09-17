"""内部 AI 分析端点（按负载分析）的行为测试。

校验重点：
- 按负载即可分析，不依赖本服务的扫描结果存储（Java 侧 findingId 在本服务并不存在）；
- 返回结构稳定（finding_id / suggestion / model_version），便于 Java 侧直接回传前端。
"""

from opensca_scanner.service.routers.internal_ai import analyze_finding


def test_analyze_finding_returns_structured_suggestion():
    """完整负载：返回结构与检测器字段一致。"""
    payload = {
        "id": 42,
        "finding_id": "42",
        "severity": "low",
        "rule_id": "TEST-RULE-1",
        "description": "依赖组件存在已知漏洞",
        "recommendation": "升级到修复版本",
        "component_name": "lodash",
        "component_version": "4.17.11",
        "extra_data": {"engine": "opensca", "cvss": 3.1},
    }

    result = analyze_finding(payload)

    assert result["finding_id"] == "42"
    assert result["model_version"] == "rule-baseline-v1"
    suggestion = result["suggestion"]
    assert set(suggestion) >= {"is_fp", "fp_probability", "explanation", "source"}
    assert isinstance(suggestion["is_fp"], bool)
    assert 0.0 <= suggestion["fp_probability"] <= 1.0


def test_analyze_finding_accepts_minimal_payload():
    """最小负载：缺字段不得抛错（检测器对字段均有默认值）。"""
    result = analyze_finding({"severity": "high"})

    assert result["finding_id"] == ""
    assert "suggestion" in result
    assert result["suggestion"]["is_fp"] is False or result["suggestion"]["is_fp"] is True
