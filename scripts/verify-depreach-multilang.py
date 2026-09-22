#!/usr/bin/env python3
"""DepReach 多语言可达性精度验证（离线程序化验证）。

覆盖：
1. 语言支持矩阵（Java/JS/Python/Go 等）
2. Java 构建类型识别（Maven/Gradle）
3. 漏洞结果标准化（severity/CVE 映射）
4. 可达性标记保留（REACHABLE 判定）
5. mock 数据可达性分布

说明：真实 depreach.run() 需要联网下载漏洞库（appthreat-vdb），
离线环境下用模块级能力验证；联网后可打开 RUN_REAL_SCAN=1 跑真实扫描。
"""
import os
import sys
import tempfile

sys.path.insert(0, "/app")

from opensca_scanner.core.engines.depreach_engine import (
    DepReachEngine,
    LANGUAGE_SUPPORT_MATRIX,
)

PASS, FAIL = 0, 0


def check(name: str, cond: bool, detail: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def main():
    print("===== 1. 语言支持矩阵 =====")
    supported = {k: v["supported"] for k, v in LANGUAGE_SUPPORT_MATRIX.items()}
    check("Java 受支持", supported.get("java") is True)
    check("JavaScript 受支持", supported.get("javascript") is True)
    check("Python 受支持", supported.get("python") is True)
    check("Go 明确不支持（有免责声明）", supported.get("go") is False)
    check("Rust 明确不支持", supported.get("rust") is False)
    for lang, sv in {"java": "good", "javascript": "partial", "python": "partial"}.items():
        check(f"{lang} depreach_support={sv}", LANGUAGE_SUPPORT_MATRIX[lang]["depreach_support"] == sv)

    print("\n===== 2. Java 构建类型识别（调用图预处理） =====")
    engine = DepReachEngine()
    with tempfile.TemporaryDirectory() as d:
        r = engine._preprocess_java_callgraph(d)
        check("空目录 -> none", r["build_type"] == "none")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "pom.xml"), "w") as f:
            f.write("<project/>")
        r = engine._preprocess_java_callgraph(d)
        check("pom.xml -> maven", r["build_type"] == "maven")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "build.gradle"), "w") as f:
            f.write("apply plugin: 'java'")
        r = engine._preprocess_java_callgraph(d)
        check("build.gradle -> gradle", r["build_type"] == "gradle")

    print("\n===== 3. 严重级别标准化映射 =====")
    for raw, want in [("CRITICAL", "critical"), ("HIGH", "high"), ("MEDIUM", "medium"),
                      ("LOW", "low"), ("UNKNOWN", "info"), ("NONE", "info")]:
        check(f"{raw} -> {want}", engine._normalize_severity(raw) == want)

    print("\n===== 4. 漏洞标准化（CVE/purl 映射） =====")
    vulns = [{
        "package": "flask", "installed_version": "0.12.2",
        "purl": "pkg:pypi/flask@0.12.2", "cve": "CVE-2025-0001",
        "severity": "MEDIUM", "score": 5.5, "description": "session vuln",
        "affected_version": "<3.1.3", "CWE": "CWE-200",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0001"],
        "reachability": {"https://github.com/pallets/flask/commit/abc":
                         {"is_reachable": True, "functions": ["session_accessed"]}},
    }]
    n = engine._normalize(vulns)
    check("CVE id 保留", n and n[0]["id"] == "CVE-2025-0001")
    check("severity 小写", n and n[0]["severity"] == "medium")
    check("source=depreach", n and n[0]["source"] == "depreach")
    check("可达性元数据保留", n and n[0]["reachability"] != {})
    check("fixed_version 映射", n and n[0]["fixed_version"] == "<3.1.3")

    no_cve = engine._normalize([{"package": "unknown", "purl": "pkg:pypi/unknown@1.0.0",
                                 "severity": "UNKNOWN"}])
    check("无 CVE 生成 fallback ID", no_cve and no_cve[0]["id"].startswith("DEPREACH-"))
    check("UNKNOWN -> info + 0.0", no_cve and no_cve[0]["severity"] == "info" and no_cve[0]["cvss_score"] == 0.0)

    print("\n===== 5. 可达性（REACHABLE）判定 =====")
    merger = __import__("opensca_scanner.core.aggregator.result_merger", fromlist=["ResultMerger"]).ResultMerger()
    check("空 dict -> 不可达", merger._is_depreach_reachable({}) is False)
    check("None -> 不可达", merger._is_depreach_reachable(None) is False)
    check("全部 is_reachable=False -> 不可达",
          merger._is_depreach_reachable({"u1": {"is_reachable": False}}) is False)
    check("至少一个 True -> 可达",
          merger._is_depreach_reachable(
              {"u1": {"is_reachable": False}, "u2": {"is_reachable": True}}) is True)

    print("\n===== 6. mock 数据可达性分布 =====")
    mock = engine.scan_mock()
    check("mock 至少 2 条", len(mock) >= 2)
    reachable = any(r.get("is_reachable") for item in mock
                    for r in item.get("reachability", {}).values())
    not_reachable = any(not r.get("is_reachable") for item in mock
                        for r in item.get("reachability", {}).values())
    check("mock 含可达漏洞", reachable)
    check("mock 含不可达漏洞", not_reachable)

    print("\n===== 7. 引擎可用性（模块导入） =====")
    check("DepReachEngine.is_available()", engine.is_available())

    print(f"\n{'='*50}")
    print(f"结果：{PASS} PASS / {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()