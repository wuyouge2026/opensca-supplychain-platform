"""严重程度归一测试。

背景：OSV-Scanner / DepReach 的结果里 severity 有时是 CVSS 分值（实测约一半的风险行
显示成数字如 6.3、9.8），导致「严重程度」列、统计卡、筛选全部失真。
这里锁定归一规则：等级原样保留、中文映射成等级、分值按分段映射、认不出的不猜。
"""

from opensca_scanner.core.aggregator.result_merger import normalize_severity


def test_normalize_severity_keeps_levels():
    assert normalize_severity("critical") == "critical"
    assert normalize_severity("HIGH") == "high"
    assert normalize_severity(" medium ") == "medium"
    assert normalize_severity("info") == "info"


def test_normalize_severity_maps_chinese():
    assert normalize_severity("极危") == "critical"
    assert normalize_severity("高危") == "high"
    assert normalize_severity("中危") == "medium"
    assert normalize_severity("低危") == "low"


def test_normalize_severity_maps_cvss_scores():
    assert normalize_severity("9.8") == "critical"
    assert normalize_severity(9.0) == "critical"
    assert normalize_severity("7.5") == "high"
    assert normalize_severity("6.3") == "medium"
    assert normalize_severity("4.0") == "medium"
    assert normalize_severity("3.1") == "low"
    assert normalize_severity("0.0") == "low"


def test_normalize_severity_defaults_and_unknown():
    assert normalize_severity(None) == "medium"
    assert normalize_severity("") == "medium"
    # 认不出的原样返回（小写），不编造等级
    assert normalize_severity("Unknown-Risk") == "unknown-risk"
