"""OpenSCA CLI 原始 JSON 输出解析器。

将 OpenSCAWrapper 返回的原始 JSON dict 转换为 OpenSCAResult 结构化模型。
"""

import logging
from datetime import datetime
from typing import Any

from opensca_scanner.core.models import (
    Component,
    OpenSCAResult,
    Vulnerability,
)
from opensca_scanner.core.purl_normalizer import full_name_from_purl, generate_purl, normalize_purl

logger = logging.getLogger(__name__)


class OpenSCAResultParser:
    """解析 OpenSCA CLI 原始 JSON 输出。

    处理 OpenSCA CLI 的标准 JSON 输出格式，提取组件、漏洞和元信息。
    """

    def parse(self, raw: dict[str, Any]) -> OpenSCAResult:
        """将原始 CLI 输出解析为 OpenSCAResult。

        Args:
            raw: OpenSCA CLI 输出的原始 JSON 字典

        Returns:
            结构化的 OpenSCAResult 对象
        """
        tool_name, tool_version, scan_time = self._parse_info(raw)
        components = self._parse_components(raw)
        vulnerabilities = self._parse_vulnerabilities(raw)

        return OpenSCAResult(
            tool_name=tool_name,
            tool_version=tool_version,
            scan_time=scan_time,
            components=components,
            vulnerabilities=vulnerabilities,
            raw_json=raw,
        )

    def _parse_info(
        self, raw: dict[str, Any]
    ) -> tuple[str, str, datetime | None]:
        """解析工具信息。

        Args:
            raw: 原始数据

        Returns:
            (工具名, 版本号, 扫描时间)
        """
        info = raw.get("info", {})
        tool_name = info.get("tool", "")
        tool_version = str(info.get("version", ""))
        time_str = info.get("time", "")

        scan_time = None
        if time_str:
            try:
                # 尝试多种时间格式
                for fmt in [
                    "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%dT%H:%M:%SZ",
                    "%Y-%m-%dT%H:%M:%S%z",
                    "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%d",
                ]:
                    try:
                        scan_time = datetime.strptime(time_str, fmt)
                        break
                    except ValueError:
                        continue
            except (ValueError, TypeError):
                logger.warning(f"无法解析扫描时间: {time_str}")

        return tool_name, tool_version, scan_time

    def _parse_components(
        self, raw: dict[str, Any]
    ) -> list[Component]:
        """从原始数据中提取组件列表。

        解析 depends 数组中的每个条目，生成 Component 对象。

        Args:
            raw: 原始数据

        Returns:
            Component 对象列表
        """
        depends = raw.get("depends", [])
        if not depends:
            return []

        seen: set[tuple[str, str, str]] = set()
        components: list[Component] = []

        for entry in depends:
            name = entry.get("name", "")
            vendor = entry.get("vendor", "")
            version = entry.get("version", "")
            language = entry.get("language", "")

            # PURL：规范化或生成。必须先去重之前算好——上游 opensca-cli 会在 name 里
            # 丢掉 npm 作用域（@napi-rs/canvas → canvas），而 purl 是完整的，用它回填
            # 之后再去重，才能把同一包的两种写法合成一条（否则会重复计数，规则也会
            # 按裸名误判成抢注包/误命中黑名单，见 tests/test_scoped_npm_names.py）。
            raw_purl = entry.get("purl", "")
            if raw_purl:
                purl = normalize_purl(raw_purl)
            else:
                purl = generate_purl(
                    Component(name=name, version=version, vendor=vendor, language=language)
                )
            name = full_name_from_purl(purl) or name

            # 去重
            key = (name, version, vendor)
            if key in seen:
                continue
            seen.add(key)

            # 解析许可证
            licenses = entry.get("licenses", [])
            license_name = ""
            license_spdx_id = ""
            if isinstance(licenses, list) and licenses:
                first_license = licenses[0]
                if isinstance(first_license, dict):
                    license_name = first_license.get("name", "")
                    license_spdx_id = first_license.get("spdx_id", "")
                    # 如果 spdx_id 为空但 name 是 SPDX ID，使用 name
                    if not license_spdx_id and license_name and license_name.isascii() and license_name[0].isupper():
                        license_spdx_id = license_name
                elif isinstance(first_license, str):
                    license_name = first_license
                    license_spdx_id = first_license

            # 路径
            paths = entry.get("path", [])
            if isinstance(paths, str):
                paths = [paths]
            if not isinstance(paths, list):
                paths = []

            component = Component(
                name=name,
                vendor=vendor,
                version=version,
                language=language,
                paths=paths,
                license_name=license_name,
                license_spdx_id=license_spdx_id,
                purl=purl,
            )
            components.append(component)

        return components

    def _parse_vulnerabilities(
        self, raw: dict[str, Any]
    ) -> list[Vulnerability]:
        """从原始数据中提取漏洞列表。

        从 depends 数组的每个组件中收集漏洞信息。

        Args:
            raw: 原始数据

        Returns:
            Vulnerability 对象列表
        """
        depends = raw.get("depends", [])
        if not depends:
            return []

        seen: set[str] = set()
        vulnerabilities: list[Vulnerability] = []

        for entry in depends:
            component_name = entry.get("name", "")
            entry.get("version", "")
            vuln_list = entry.get("vulnerabilities", [])

            if not isinstance(vuln_list, list):
                continue

            for vuln_entry in vuln_list:
                if not isinstance(vuln_entry, dict):
                    continue

                vuln_id = vuln_entry.get("id", "")
                if not vuln_id:
                    continue

                # 去重
                if vuln_id in seen:
                    continue
                seen.add(vuln_id)

                vulnerability = Vulnerability(
                    id=vuln_id,
                    cve_id=vuln_entry.get("cve_id", ""),
                    cnnvd_id=vuln_entry.get("cnnvd_id", ""),
                    cnvd_id=vuln_entry.get("cnvd_id", ""),
                    name=vuln_entry.get("name", ""),
                    description=vuln_entry.get("description", ""),
                    suggestion=vuln_entry.get("suggestion", ""),
                    attack_type=vuln_entry.get("attack_type", ""),
                    release_date=vuln_entry.get("release_date", ""),
                    security_level_id=vuln_entry.get(
                        "security_level_id", 0
                    ),
                    exploit_level_id=vuln_entry.get(
                        "exploit_level_id", 0
                    ),
                    source=vuln_entry.get("source", "opensca"),
                    component_name=component_name,
                    affected_version=vuln_entry.get("version", ""),
                )
                vulnerabilities.append(vulnerability)

        return vulnerabilities
