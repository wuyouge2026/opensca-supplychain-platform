"""等保 2.0 合规检查器单元测试。"""


from opensca_scanner.core.compliance.checker import ComplianceChecker
from opensca_scanner.core.models import Finding


class TestComplianceChecker:
    """ComplianceChecker 单元测试。"""

    def test_load_mapping_default(self):
        """默认映射文件加载。"""
        checker = ComplianceChecker()
        mapping = checker.load_mapping()
        assert len(mapping) >= 71  # GB/T 22239-2019 三级 8.1 安全通用要求 71 个子项
        assert mapping[0]["id"] == "8.1.1.1"
        assert mapping[0]["name"] == "安全物理环境-物理位置选择"

    def test_load_mapping_invalid_path(self):
        """无效路径应返回空列表。"""
        checker = ComplianceChecker(mapping_path="/nonexistent/path.yaml")
        mapping = checker.load_mapping()
        assert mapping == []

    def test_check_empty_findings(self):
        """无发现项时全部返回未覆盖。"""
        checker = ComplianceChecker()
        results = checker.check([])
        assert len(results) >= 71
        for r in results:
            assert r["status"] == "未覆盖"

    def test_check_malicious_finding(self):
        """恶意包发现应匹配入侵防范控制项。"""
        checker = ComplianceChecker()
        findings = [
            Finding(
                rule_id="MALICIOUS-001",
                rule_name="恶意包检测",
                category="malicious",
                severity="critical",
                description="发现恶意包",
            )
        ]
        results = checker.check(findings)
        # 查找安全计算环境-入侵防范（8.1.4.4）
        item = next(r for r in results if r["id"] == "8.1.4.4")
        assert item["status"] == "不符合"
        assert "MALICIOUS" in item["matched_rules"]

    def test_check_vuln_finding(self):
        """漏洞发现应匹配安全审计控制项。"""
        checker = ComplianceChecker()
        findings = [
            Finding(
                rule_id="CN_VULN-001",
                rule_name="国内漏洞检测",
                category="vulnerability",
                severity="medium",
                description="发现已知漏洞",
            )
        ]
        results = checker.check(findings)
        # 查找安全计算环境-安全审计（8.1.4.3）
        item = next(r for r in results if r["id"] == "8.1.4.3")
        assert "CN_VULN" in item["matched_rules"]
        assert item["status"] in ("部分符合", "符合")

    def test_check_low_severity_only(self):
        """仅低严重度发现应为部分符合。"""
        checker = ComplianceChecker()
        findings = [
            Finding(
                rule_id="MALICIOUS-002",
                rule_name="低风险检测",
                category="malicious",
                severity="low",
                description="低风险发现",
            )
        ]
        results = checker.check(findings)
        # 安全计算环境-入侵防范（8.1.4.4）
        item = next(r for r in results if r["id"] == "8.1.4.4")
        assert item["status"] == "部分符合"

    def test_check_severity_map(self):
        """严重度映射正确。"""
        checker = ComplianceChecker()
        mapping = checker.load_mapping()
        sev_map = {m["id"]: m["severity"] for m in mapping}
        assert sev_map["8.1.4.4"] == "critical"  # 安全计算环境-入侵防范
        assert sev_map["8.1.4.10"] == "low"  # 安全计算环境-剩余信息保护

    def test_check_default_returns_chinese_severity_labels(self):
        """缺省 check() 输出沿用旧映射路径的中文严重度标签。"""
        checker = ComplianceChecker()
        results = checker.check([])
        sev = {r["id"]: r["severity"] for r in results}
        assert sev["8.1.4.4"] == "严重"  # 安全计算环境-入侵防范
        assert sev["8.1.4.10"] == "低危"  # 安全计算环境-剩余信息保护
