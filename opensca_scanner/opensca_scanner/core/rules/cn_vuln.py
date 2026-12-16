"""国内漏洞库匹配规则（CNNVD/CNVD）。

根据组件名称和版本信息匹配国内漏洞库（cn_vuln_db.json），
发现已知漏洞并生成对应的 Finding 和 Vulnerability 对象。
"""

import logging
from typing import Any

from opensca_scanner.core.models import Component, Finding, Vulnerability
from opensca_scanner.core.rules.base import BaseRule
from opensca_scanner.core.version_range import VersionRange

logger = logging.getLogger(__name__)

SEVERITY_MAP: dict[int, str] = {
    1: "critical",
    2: "high",
    3: "medium",
    4: "low",
    0: "info",
}


class CNVulnRule(BaseRule):
    """国内漏洞库（CNNVD/CNVD）匹配规则。

    加载 cn_vuln_db.json 或 SQLite 漏洞库数据，对每个组件进行厂商名和产品名匹配，
    然后使用 VersionRange 做版本范围匹配，发现已知漏洞。
    """

    rule_id = "CN_VULN_001"
    rule_name = "国内漏洞库匹配"
    category = "vulnerability"
    priority = 10

    #: 最近一次 analyze 实际使用的库形态（"sqlite" / "json" / ""）。
    #: 为什么需要：SQLite 默认化之后，"到底用了哪个库"不能靠日志反推——
    #: 测试与覆盖探针（cnVulnStage）都要读它做断言/说明。
    db_source: str = ""

    def __init__(self, db_path: str = "", sqlite_db_path: str = ""):
        """初始化 CNVulnRule。

        Args:
            db_path: 漏洞库 JSON 文件路径（旧模式）
            sqlite_db_path: SQLite 数据库路径（新模式，优先使用）
        """
        self.db_path = db_path
        self.sqlite_db_path = sqlite_db_path
        self._db: list[dict[str, Any]] | None = None
        self._reader = None

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """根据组件名和版本匹配国内漏洞库。

        Args:
            component: 待分析的组件
            context: 分析上下文（当前未使用）

        Returns:
            匹配到的 Finding 列表
        """
        findings: list[Finding] = []
        records = self._load_records(component)

        if not records:
            logger.warning("国内漏洞库为空或加载失败，跳过匹配")
            return findings

        for entry in records:
            vuln = self._match_vulnerability(component, entry)
            if vuln is not None:
                severity = SEVERITY_MAP.get(
                    vuln.security_level_id, "info"
                )
                finding = Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity=severity,
                    description=(
                        f"组件 {component.name} ({component.version}) "
                        f"命中国内漏洞库: {vuln.name}"
                    ),
                    recommendation=vuln.suggestion,
                    extra_data={
                        "vuln_id": vuln.id,
                        "cve_id": vuln.cve_id,
                        "cnnvd_id": vuln.cnnvd_id,
                        "cnvd_id": vuln.cnvd_id,
                    },
                    component_name=component.name,
                    component_version=component.version,
                )
                findings.append(finding)

        return findings

    def _load_records(
        self, component: Component
    ) -> list[dict[str, Any]]:
        """加载漏洞记录，优先使用 SQLite 模式。

        Args:
            component: 当前分析的组件

        Returns:
            漏洞记录列表
        """
        # 优先 SQLite 模式
        if self.sqlite_db_path:
            try:
                from opensca_scanner.core.vulndb.reader import VulnDBReader

                with VulnDBReader(self.sqlite_db_path) as reader:
                    records = reader.query_by_vendor_product(
                        vendor=component.vendor,
                        product=component.name,
                    )
                self.db_source = "sqlite"
                return records
            except Exception as e:
                logger.warning(
                    f"SQLite 查询失败，降级到 JSON: {e}"
                )

        # 降级到 JSON 模式
        records = self._load_db()
        self.db_source = "json" if records else ""
        return records

    def _load_db(self) -> list[dict[str, Any]]:
        """加载国内漏洞库 JSON 文件。

        Returns:
            漏洞库条目列表
        """
        return self._load_json_db("_db", self.db_path, self, "漏洞库")

    def _match_vulnerability(
        self, component: Component, vuln_entry: dict[str, Any]
    ) -> Vulnerability | None:
        """匹配单个组件与漏洞记录。

        检查厂商和产品名是否匹配，然后使用 VersionRange 做版本匹配。

        Args:
            component: 待匹配的组件
            vuln_entry: 漏洞库中的单条记录

        Returns:
            匹配成功返回 Vulnerability 对象，否则返回 None
        """
        entry_product = vuln_entry.get("product", "")
        entry_vendor = vuln_entry.get("vendor", "")

        # 厂商名匹配（如果漏洞库中 vendor 非空）
        if entry_vendor:
            component_vendor = component.vendor.lower()
            entry_vendor_lower = entry_vendor.lower()
            # 如果组件有 vendor 信息且与漏洞记录不一致，则跳过此漏洞
            # 若组件 vendor 为空，则仅按产品名匹配（向后兼容）
            if component_vendor:
                if entry_vendor_lower not in component_vendor and component_vendor not in entry_vendor_lower:
                    return None

        # 产品名匹配
        if entry_product and entry_product != component.name:
            return None

        # 版本范围匹配
        version_range_str = vuln_entry.get("version_range", "")
        if not version_range_str:
            return None

        try:
            version_range = VersionRange.parse(version_range_str)
        except ValueError as e:
            logger.warning(
                f"解析版本范围失败: {version_range_str}, 错误: {e}"
            )
            return None

        if not version_range.contains(component.version):
            return None

        # 构造 Vulnerability 对象
        return Vulnerability(
            id=vuln_entry.get("id", ""),
            cve_id=vuln_entry.get("cve_id", ""),
            cnnvd_id=vuln_entry.get("cnnvd_id", ""),
            cnvd_id=vuln_entry.get("cnvd_id", ""),
            name=vuln_entry.get("name", ""),
            description=vuln_entry.get("description", ""),
            suggestion=vuln_entry.get("suggestion", ""),
            attack_type=vuln_entry.get("attack_type", ""),
            release_date=vuln_entry.get("release_date", ""),
            security_level_id=vuln_entry.get("security_level_id", 0),
            exploit_level_id=vuln_entry.get("exploit_level_id", 0),
            source="cn_vuln",
            affected_version=version_range_str,
        )
