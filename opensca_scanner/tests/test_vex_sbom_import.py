"""G-09 VEX 消费 + 第三方 SBOM 导入单元测试。"""

import pytest

from opensca_scanner.core.models import Finding
from opensca_scanner.core.sbom_import import detect_sbom_format, import_sbom
from opensca_scanner.core.vex_consumer import (
    apply_to_findings,
    detect_format,
    load_vex,
)


def _cdx_vex(cve: str, state: str, justification: str = "") -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "vulnerabilities": [{
            "id": cve,
            "analysis": {"state": state, "justification": justification, "detail": "vendor analysis"},
            "affects": [{"ref": "pkg:npm/lodash@4.17.20"}],
        }],
    }


class TestVexFormat:
    def test_detect(self):
        assert detect_format(_cdx_vex("CVE-1", "not_affected")) == "cyclonedx"
        assert detect_format({"@context": "https://openvex.dev/ns", "statements": []}) == "openvex"
        assert detect_format({"foo": 1}) == "unknown"

    def test_openvex_parse(self):
        doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": {"name": "CVE-2021-44228"},
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
                "products": [{"identifier": "pkg:maven/org.apache.logging.log4j/log4j-core@2.15.0"}],
            }],
        }
        idx = load_vex(doc)
        assert idx["CVE-2021-44228"]["status"] == "false_positive"
        assert idx["CVE-2021-44228"]["justification"] == "vulnerable_code_not_present"


class TestApplyToFindings:
    def _finding(self, cve: str, purl: str = "") -> Finding:
        return Finding(
            rule_id=cve,
            rule_name="漏洞",
            category="vulnerability",
            severity="high",
            description="t",
            component_name="log4j-core",
            extra_data={"source": "trivy", "purl": purl},
        )

    def test_not_affected_marks_false_positive(self):
        idx = load_vex(_cdx_vex("CVE-2021-44228", "not_affected", "code_not_present"))
        f = self._finding("CVE-2021-44228")
        stats = apply_to_findings([f], idx)
        assert stats["not_affected"] == 1
        assert f.status == "false_positive"
        assert f.extra_data["vex"]["justification"] == "code_not_present"

    def test_fixed_marks_closed(self):
        idx = load_vex(_cdx_vex("CVE-2021-44228", "resolved"))
        f = self._finding("CVE-2021-44228")
        apply_to_findings([f], idx)
        assert f.status == "closed"

    def test_product_scope_narrows(self):
        doc = _cdx_vex("CVE-2021-44228", "not_affected")
        doc["vulnerabilities"][0]["affects"] = [{"ref": "pkg:npm/other@1.0.0"}]
        idx = load_vex(doc)
        f = self._finding("CVE-2021-44228", purl="pkg:npm/lodash@4.17.20")
        stats = apply_to_findings([f], idx)
        assert stats["applied"] == 0
        assert f.status == "open"

    def test_unrelated_finding_untouched(self):
        idx = load_vex(_cdx_vex("CVE-2021-44228", "not_affected"))
        f = self._finding("CVE-9999-00001")
        apply_to_findings([f], idx)
        assert f.status == "open"


class TestSbomImport:
    def test_detect(self):
        assert detect_sbom_format({"bomFormat": "CycloneDX"}) == "cyclonedx"
        assert detect_sbom_format({"spdxVersion": "SPDX-2.3"}) == "spdx"
        assert detect_sbom_format({}) == "unknown"

    def test_cyclonedx_import(self):
        doc = {
            "bomFormat": "CycloneDX",
            "components": [{
                "name": "lodash", "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20",
                "hashes": [{"alg": "SHA-256", "content": "abc"}],
                "licenses": [{"license": {"id": "MIT"}}],
            }],
            "dependencies": [{"ref": "root", "dependsOn": ["pkg:npm/lodash@4.17.20"]}],
        }
        out = import_sbom(doc)
        assert out["components"][0]["name"] == "lodash"
        assert out["components"][0]["license_spdx_id"] == "MIT"
        assert out["components"][0]["hashes"][0]["alg"] == "SHA-256"
        assert out["components"][0]["ecosystem"] == "npm"
        assert out["dependencies"][0]["depends_on"] == ["pkg:npm/lodash@4.17.20"]

    def test_spdx_import(self):
        doc = {
            "spdxVersion": "SPDX-2.3",
            "packages": [{
                "name": "log4j-core", "versionInfo": "2.14.1",
                "SPDXID": "SPDXRef-Pkg-log4j",
                "licenseConcluded": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "def"}],
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                }],
            }],
            "relationships": [{
                "spdxElementId": "SPDXRef-Document",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-Pkg-log4j",
            }],
        }
        out = import_sbom(doc)
        c = out["components"][0]
        assert c["name"] == "log4j-core" and c["license_spdx_id"] == "Apache-2.0"
        assert c["ecosystem"] == "maven"
        assert c["hashes"][0]["alg"] == "SHA-256"
        assert out["dependencies"][0]["depends_on"] == ["log4j-core"]

    def test_unknown_rejected(self):
        with pytest.raises(ValueError):
            import_sbom({"hello": "world"})
