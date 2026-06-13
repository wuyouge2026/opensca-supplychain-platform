"""规则引擎单元测试。"""

import json
from pathlib import Path

import pytest

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule
from opensca_scanner.core.rules.cn_vuln import CNVulnRule
from opensca_scanner.core.rules.malicious import MaliciousRule
from opensca_scanner.core.rules.source_risk import SourceRiskRule
from opensca_scanner.core.rules.version_policy import VersionPolicyRule
from opensca_scanner.core.rules.license_check import LicenseCheckRule
from opensca_scanner.core.version_range import VersionRange


class TestBaseRule:
    """BaseRule 抽象基类测试。"""

    def test_cannot_instantiate_directly(self):
        """测试 BaseRule 不能直接实例化。"""
        with pytest.raises(TypeError):
            BaseRule()  # type: ignore


class TestCNVulnRule:
    """国内漏洞库匹配规则测试。"""

    @pytest.fixture
    def cn_vuln_db_path(self) -> str:
        """返回 cn_vuln_db.json 路径。"""
        rules_dir = Path(__file__).parent.parent / "opensca_scanner" / "rules"
        return str(rules_dir / "cn_vuln_db.json")

    @pytest.fixture
    def cn_vuln_rule(self, cn_vuln_db_path: str) -> CNVulnRule:
        """返回初始化的 CNVulnRule 实例。"""
        return CNVulnRule(db_path=cn_vuln_db_path)

    def test_rule_attributes(self, cn_vuln_rule: CNVulnRule):
        """测试规则属性正确。"""
        assert cn_vuln_rule.rule_id == "CN_VULN_001"
        assert cn_vuln_rule.rule_name == "国内漏洞库匹配"
        assert cn_vuln_rule.category == "vulnerability"
        assert cn_vuln_rule.priority == 10

    def test_match_log4j_vulnerability(self, cn_vuln_rule: CNVulnRule):
        """测试 CNVulnRule 能正确匹配 log4j-core 2.14.1 的漏洞。"""
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
            language="java",
        )
        findings = cn_vuln_rule.analyze(component, {})

        # 2.14.1 应匹配多个 Log4j 漏洞
        assert len(findings) > 0
        # 应匹配到 Log4Shell
        cve_ids = set()
        for f in findings:
            cve_ids.add(f.extra_data.get("cve_id", ""))
        assert "CVE-2021-44228" in cve_ids

    def test_not_match_log4j_fixed_version(self, cn_vuln_rule: CNVulnRule):
        """测试已修复版本 2.17.0 不应匹配早期 Log4j 漏洞。

        注意：CVE-2021-44832 影响范围至 2.17.1（开区间），
        因此 2.17.0 应匹配 CVE-2021-44832，但不匹配 Log4Shell 等早期漏洞。
        """
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.17.0",
            language="java",
        )
        findings = cn_vuln_rule.analyze(component, {})

        # 2.17.0 应匹配 CVE-2021-44832（影响至 2.17.1）
        assert len(findings) > 0
        cve_ids = {f.extra_data.get("cve_id", "") for f in findings}
        assert "CVE-2021-44832" in cve_ids

        # 但不应匹配 Log4Shell 等更早的漏洞
        assert "CVE-2021-44228" not in cve_ids  # Log4Shell（[2.13.0,2.15.0)）
        assert "CVE-2021-45105" not in cve_ids  # DoS（[2.13.0,2.17.0)）

    def test_not_match_unrelated_component(self, cn_vuln_rule: CNVulnRule):
        """测试不相关的组件应返回空列表。"""
        component = Component(
            name="express",
            vendor="",
            version="4.18.2",
            language="javascript",
        )
        findings = cn_vuln_rule.analyze(component, {})
        assert len(findings) == 0

    def test_match_log4j_boundary_version(self, cn_vuln_rule: CNVulnRule):
        """测试边界版本匹配。"""
        # 2.0-beta9 应匹配 Log4Shell（左边界）
        component_beta = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.0-beta9",
            language="java",
        )
        findings_beta = cn_vuln_rule.analyze(component_beta, {})
        log4shell_findings = [
            f
            for f in findings_beta
            if f.extra_data.get("cve_id") == "CVE-2021-44228"
        ]
        assert len(log4shell_findings) > 0

    def test_match_multiple_vulnerabilities(self, cn_vuln_rule: CNVulnRule):
        """测试同一组件匹配多个漏洞。"""
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
            language="java",
        )
        findings = cn_vuln_rule.analyze(component, {})

        # 2.14.1 应匹配多个漏洞
        assert len(findings) >= 3

        cve_ids = {f.extra_data.get("cve_id", "") for f in findings}
        assert "CVE-2021-44228" in cve_ids  # Log4Shell
        assert "CVE-2021-45105" in cve_ids  # DoS
        assert "CVE-2021-45046" in cve_ids  # 第二个 DoS

    def test_finding_has_correct_structure(self, cn_vuln_rule: CNVulnRule):
        """测试 Finding 结构正确。"""
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
            language="java",
        )
        findings = cn_vuln_rule.analyze(component, {})
        assert len(findings) > 0

        finding = findings[0]
        assert finding.rule_id == "CN_VULN_001"
        assert finding.rule_name == "国内漏洞库匹配"
        assert finding.category == "vulnerability"
        assert finding.severity in ("critical", "high", "medium", "low", "info")
        assert len(finding.description) > 0
        assert finding.component_name == "log4j-core"
        assert finding.component_version == "2.14.1"
        assert "vuln_id" in finding.extra_data
        assert "cve_id" in finding.extra_data

    def test_rule_with_empty_db_path(self):
        """测试空 db_path 时规则不报错。"""
        rule = CNVulnRule(db_path="")
        component = Component(name="test", version="1.0")
        findings = rule.analyze(component, {})
        assert len(findings) == 0

    def test_rule_with_nonexistent_db_path(self):
        """测试不存在的 db_path 时规则不报错。"""
        rule = CNVulnRule(db_path="/nonexistent/path.json")
        component = Component(name="test", version="1.0")
        findings = rule.analyze(component, {})
        assert len(findings) == 0

    def test_finding_severity_mapping(self, cn_vuln_rule: CNVulnRule):
        """测试严重等级映射正确。"""
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
            language="java",
        )
        findings = cn_vuln_rule.analyze(component, {})

        severity_map = {f.extra_data.get("cve_id", ""): f.severity for f in findings}
        # CVE-2021-44228: security_level_id=1 → critical
        assert severity_map.get("CVE-2021-44228") == "critical"
        # CVE-2021-45105: security_level_id=2 → high
        assert severity_map.get("CVE-2021-45105") == "high"


class TestMaliciousRule:
    """恶意包检测规则测试。"""

    @pytest.fixture
    def blacklist_path(self) -> str:
        """返回 malicious_packages.json 路径。"""
        rules_dir = Path(__file__).parent.parent / "opensca_scanner" / "rules"
        return str(rules_dir / "malicious_packages.json")

    @pytest.fixture
    def malicious_rule(self, blacklist_path: str) -> MaliciousRule:
        """返回初始化的 MaliciousRule 实例。"""
        return MaliciousRule(blacklist_path=blacklist_path)

    def test_rule_attributes(self, malicious_rule: MaliciousRule):
        """测试规则属性正确。"""
        assert malicious_rule.rule_id == "MALICIOUS_001"
        assert malicious_rule.rule_name == "恶意包检测"
        assert malicious_rule.category == "malicious"
        assert malicious_rule.priority == 20

    def test_exact_match(self, malicious_rule: MaliciousRule):
        """测试精确匹配 log4j-core-malicious。"""
        component = Component(
            name="log4j-core-malicious",
            version="1.0.0",
        )
        findings = malicious_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["match_type"] == "exact"
        assert findings[0].extra_data["blacklist_name"] == "log4j-core-malicious"

    def test_fuzzy_match(self, malicious_rule: MaliciousRule):
        """测试模糊匹配 'requesr' (Levenshtein 距离 1 于 requesrs)。"""
        component = Component(
            name="requesr",
            version="1.0.0",
        )
        findings = malicious_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["match_type"] == "fuzzy"
        assert findings[0].extra_data["blacklist_name"] == "requesrs"

    def test_no_match(self, malicious_rule: MaliciousRule):
        """测试安全组件不应匹配。"""
        component = Component(
            name="safe-package",
            version="1.0.0",
        )
        findings = malicious_rule.analyze(component, {})
        assert len(findings) == 0

    def test_case_sensitivity(self, malicious_rule: MaliciousRule):
        """测试大小写不敏感匹配。"""
        component = Component(
            name="LOG4J-CORE-MALICIOUS",
            version="1.0.0",
        )
        findings = malicious_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["match_type"] == "exact"

    def test_finding_structure(self, malicious_rule: MaliciousRule):
        """验证 Finding 字段正确。"""
        component = Component(
            name="log4j-core-malicious",
            version="1.0.0",
        )
        findings = malicious_rule.analyze(component, {})
        assert len(findings) > 0
        finding = findings[0]
        assert finding.rule_id == "MALICIOUS_001"
        assert finding.rule_name == "恶意包检测"
        assert finding.category == "malicious"
        assert finding.severity in ("critical", "high", "medium", "low", "info")
        assert len(finding.description) > 0
        assert len(finding.recommendation) > 0
        assert "blacklist_name" in finding.extra_data
        assert "match_type" in finding.extra_data
        assert "match_target" in finding.extra_data
        assert "source" in finding.extra_data
        assert "reference" in finding.extra_data
        assert finding.component_name == "log4j-core-malicious"
        assert finding.component_version == "1.0.0"

    def test_levenshtein_distance(self):
        """测试 Levenshtein 距离计算。"""
        assert MaliciousRule._levenshtein_distance("", "") == 0
        assert MaliciousRule._levenshtein_distance("a", "") == 1
        assert MaliciousRule._levenshtein_distance("", "a") == 1
        assert MaliciousRule._levenshtein_distance("abc", "abc") == 0
        assert MaliciousRule._levenshtein_distance("abc", "abd") == 1
        assert MaliciousRule._levenshtein_distance("abc", "ab") == 1
        assert MaliciousRule._levenshtein_distance("abc", "abcd") == 1
        assert MaliciousRule._levenshtein_distance("kitten", "sitting") == 3

    def test_empty_blacklist_path(self):
        """测试空路径不报错。"""
        rule = MaliciousRule(blacklist_path="")
        component = Component(name="test", version="1.0")
        findings = rule.analyze(component, {})
        assert len(findings) == 0


class TestSourceRiskRule:
    """来源风险检测规则测试。"""

    @pytest.fixture
    def domain_list_path(self) -> str:
        """返回 source_risk_domains.json 路径。"""
        rules_dir = Path(__file__).parent.parent / "opensca_scanner" / "rules"
        return str(rules_dir / "source_risk_domains.json")

    @pytest.fixture
    def source_risk_rule(self, domain_list_path: str) -> SourceRiskRule:
        """返回初始化的 SourceRiskRule 实例。"""
        return SourceRiskRule(domain_list_path=domain_list_path)

    def test_rule_attributes(self, source_risk_rule: SourceRiskRule):
        """测试规则属性正确。"""
        assert source_risk_rule.rule_id == "SOURCE_RISK_001"
        assert source_risk_rule.rule_name == "来源风险检测"
        assert source_risk_rule.category == "source_risk"
        assert source_risk_rule.priority == 30

    def test_match_malware_host(self, source_risk_rule: SourceRiskRule):
        """URL 中包含 malware-host.com 应产生 Finding。"""
        component = Component(
            name="evil-component",
            version="1.0",
            raw_metadata={
                "repository_url": "https://evil.malware-host.com/pkg"
            },
        )
        findings = source_risk_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert "malware-host.com" in findings[0].description

    def test_safe_domain(self, source_risk_rule: SourceRiskRule):
        """pypi.org 不应产生 Finding。"""
        component = Component(
            name="safe-component",
            version="1.0",
            raw_metadata={
                "repository_url": "https://pypi.org/safe-package"
            },
        )
        findings = source_risk_rule.analyze(component, {})
        assert len(findings) == 0

    def test_unknown_source(self, source_risk_rule: SourceRiskRule):
        """无来源信息组件产生 info Finding。"""
        component = Component(
            name="no-source",
            version="1.0",
        )
        findings = source_risk_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert "来源未知" in findings[0].description

    def test_no_purl_info(self, source_risk_rule: SourceRiskRule):
        """没有 purl 和 raw_metadata 时产生 info Finding。"""
        component = Component(
            name="unknown-origin",
            version="1.0",
            purl="",
            raw_metadata={},
        )
        findings = source_risk_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "info"

    def test_match_domain_method(self):
        """测试域名匹配方法。"""
        rule = SourceRiskRule(domain_list_path="")
        # glob 通配符匹配子域名
        assert rule._match_domain("evil.untrusted-source.com", "*.untrusted-source.com")
        # 精确域名匹配
        assert rule._match_domain("pypi.org", "pypi.org")
        # 带协议的 URL 匹配子域名
        assert rule._match_domain("https://evil.malware-host.com/pkg", "*.malware-host.com")
        # 根域名不匹配子域名模式（*.malware-host.com 需要前缀）
        assert not rule._match_domain("malware-host.com", "*.malware-host.com")
        # 不匹配
        assert not rule._match_domain("safe.example.com", "*.malware-host.com")
        # 带端口号的 URL
        assert rule._match_domain("http://evil.untrusted-source.com:8080/path", "*.untrusted-source.com")

    def test_context_source(self, source_risk_rule: SourceRiskRule):
        """从 context 中获取来源信息。"""
        component = Component(
            name="ctx-source",
            version="1.0",
        )
        context = {
            "potential_sources": {
                "ctx-source": "https://evil.malware-host.com/pkg"
            }
        }
        findings = source_risk_rule.analyze(component, context)
        assert len(findings) == 1
        assert findings[0].severity == "critical"


class TestVersionPolicyRule:
    """版本策略检测规则测试。"""

    @pytest.fixture
    def version_policy_rule(self) -> VersionPolicyRule:
        """返回 VersionPolicyRule 实例。"""
        return VersionPolicyRule()

    def test_rule_attributes(self, version_policy_rule: VersionPolicyRule):
        """测试规则属性正确。"""
        assert version_policy_rule.rule_id == "VERSION_POLICY_001"
        assert version_policy_rule.rule_name == "版本策略检测"
        assert version_policy_rule.category == "version_policy"
        assert version_policy_rule.priority == 40

    def test_unpinned_wildcard(self, version_policy_rule: VersionPolicyRule):
        """测试通配符版本 '1.*'。"""
        component = Component(name="test", version="1.*")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "unpinned"
        assert findings[0].severity == "medium"

    def test_unpinned_x_wildcard(self, version_policy_rule: VersionPolicyRule):
        """测试通配符版本 '1.x'。"""
        component = Component(name="test", version="1.x")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "unpinned"

    def test_unpinned_caret(self, version_policy_rule: VersionPolicyRule):
        """测试范围操作符 '^1.0.0'。"""
        component = Component(name="test", version="^1.0.0")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "unpinned"

    def test_unpinned_tilde(self, version_policy_rule: VersionPolicyRule):
        """测试范围操作符 '~1.0.0'。"""
        component = Component(name="test", version="~1.0.0")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "unpinned"

    def test_prerelease_alpha(self, version_policy_rule: VersionPolicyRule):
        """测试预发布版本 '2.0.0-alpha'。"""
        component = Component(name="test", version="2.0.0-alpha")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "prerelease"
        assert findings[0].severity == "low"

    def test_prerelease_beta(self, version_policy_rule: VersionPolicyRule):
        """测试预发布版本 '1.0.0-beta'。"""
        component = Component(name="test", version="1.0.0-beta")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "prerelease"

    def test_prerelease_snapshot(self, version_policy_rule: VersionPolicyRule):
        """测试预发布版本 '1.0-SNAPSHOT'。"""
        component = Component(name="test", version="1.0-SNAPSHOT")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "prerelease"

    def test_prerelease_rc(self, version_policy_rule: VersionPolicyRule):
        """测试预发布版本 '3.0.0-rc.1'。"""
        component = Component(name="test", version="3.0.0-rc.1")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].extra_data["policy_type"] == "prerelease"

    def test_stable_version(self, version_policy_rule: VersionPolicyRule):
        """稳定版本 '1.2.3' 不应产生 Finding。"""
        component = Component(name="test", version="1.2.3")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 0

    def test_semver_stable(self, version_policy_rule: VersionPolicyRule):
        """semver 稳定版本 '2.14.1' 不应产生 Finding。"""
        component = Component(name="test", version="2.14.1")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 0

    def test_empty_version(self, version_policy_rule: VersionPolicyRule):
        """空版本不应产生 Finding。"""
        component = Component(name="test", version="")
        findings = version_policy_rule.analyze(component, {})
        assert len(findings) == 0


class TestLicenseCheckRule:
    """许可证合规分析规则测试。"""

    @pytest.fixture
    def license_db_path(self) -> str:
        """返回 license_db.json 路径。"""
        rules_dir = Path(__file__).parent.parent / "opensca_scanner" / "rules"
        return str(rules_dir / "license_db.json")

    @pytest.fixture
    def license_check_rule(self, license_db_path: str) -> LicenseCheckRule:
        """返回初始化的 LicenseCheckRule 实例。"""
        return LicenseCheckRule(license_db_path=license_db_path)

    def test_rule_attributes(self, license_check_rule: LicenseCheckRule):
        """测试规则属性正确。"""
        assert license_check_rule.rule_id == "LICENSE_CHECK_001"
        assert license_check_rule.rule_name == "许可证合规分析"
        assert license_check_rule.category == "license"
        assert license_check_rule.priority == 50

    def test_permissive_mit(self, license_check_rule: LicenseCheckRule):
        """MIT 许可证（permissive）不应产生 Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="MIT",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 0

    def test_permissive_apache(self, license_check_rule: LicenseCheckRule):
        """Apache-2.0（permissive）不应产生 Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="Apache-2.0",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 0

    def test_forbidden_sspl(self, license_check_rule: LicenseCheckRule):
        """SSPL-1.0（forbidden）应产生 high Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="SSPL-1.0",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert findings[0].extra_data["category"] == "forbidden"

    def test_forbidden_proprietary(self, license_check_rule: LicenseCheckRule):
        """Proprietary（forbidden）应产生 high Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="Proprietary",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert findings[0].extra_data["category"] == "forbidden"

    def test_restrictive_gpl(self, license_check_rule: LicenseCheckRule):
        """GPL-3.0-only（restrictive）应产生 medium Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="GPL-3.0-only",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "medium"
        assert findings[0].extra_data["category"] == "restrictive"

    def test_restrictive_lgpl(self, license_check_rule: LicenseCheckRule):
        """LGPL-2.1-only（restrictive）应产生 medium Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="LGPL-2.1-only",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "medium"
        assert findings[0].extra_data["category"] == "restrictive"

    def test_unknown_license(self, license_check_rule: LicenseCheckRule):
        """未知许可证应产生 info Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="Unknown-License-1.0",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert findings[0].extra_data["category"] == "unknown"

    def test_no_license(self, license_check_rule: LicenseCheckRule):
        """空 SPDX ID 时应产生 info Finding。"""
        component = Component(
            name="test",
            version="1.0",
            license_spdx_id="",
        )
        findings = license_check_rule.analyze(component, {})
        assert len(findings) == 1
        assert findings[0].severity == "info"
        assert "未声明许可证" in findings[0].description
