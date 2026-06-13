"""DepReach 扫描引擎封装。

DepReach 是 SCA+可达性分析工具，通过 Python 模块直接调用。
程序化调用 depreach.run()，解析返回的漏洞列表。
"""

import importlib
import logging
import os
import sys
import tempfile
from typing import Any

logger = logging.getLogger(__name__)


class DepReachEngine:
    """DepReach 扫描引擎封装。

    通过 importlib 动态导入 depreach 模块，调用其 run() 函数
    对项目目录进行 SCA + 可达性分析。
    """

    def __init__(
        self,
        depreach_path: str = "",
        timeout: int = 600,
        skip_update: bool = False,
        use_cache: bool = False,
        jobs: int = 0,
    ):
        """初始化 DepReachEngine。

        Args:
            depreach_path: DepReach 项目根目录路径（含 depreach.py + scripts/ 的目录）
            timeout: 超时秒数
            skip_update: 是否跳过漏洞库更新
            use_cache: 是否使用可达性缓存
            jobs: 并行任务数（0=默认 6）
        """
        self.depreach_path = depreach_path
        self.timeout = timeout
        self.skip_update = skip_update
        self.use_cache = use_cache
        self.jobs = jobs
        self._module = None  # 延迟加载

    def _import_depreach(self):
        """动态导入 depreach 模块。"""
        if self._module is not None:
            return self._module

        if not self.depreach_path:
            raise ValueError("depreach_path 未设置")

        depreach_dir = os.path.abspath(self.depreach_path)
        if not os.path.isdir(depreach_dir):
            raise FileNotFoundError(f"DepReach 目录不存在: {depreach_dir}")

        # 确保 depreach 所在目录在 sys.path
        if depreach_dir not in sys.path:
            sys.path.insert(0, depreach_dir)

        try:
            self._module = importlib.import_module("depreach")
            logger.info(f"成功导入 DepReach 模块: {depreach_dir}")
        except ImportError as e:
            logger.error(f"导入 DepReach 模块失败: {e}")
            raise

        return self._module

    def scan(
        self,
        project_path: str,
        output_file: str = "",
    ) -> list[dict[str, Any]]:
        """执行 DepReach 扫描。

        Args:
            project_path: 待扫描的项目目录
            output_file: 输出 JSON 路径（留空则用临时文件）

        Returns:
            标准化发现列表，每项包含：
            - id: CVE ID
            - title: CVE 标题
            - description: 漏洞描述
            - severity: critical/high/medium/low/info
            - cvss_score: CVSS 评分
            - package_name: 包名
            - package_version: 安装版本
            - fixed_version: 修复版本（affected_version）
            - source: "depreach"
            - purl: 包 PURL
            - cwe: CWE 编号
            - reachability: 可达性分析结果
            - references: 参考链接列表
        """
        mod = self._import_depreach()

        if not output_file:
            fd, output_file = tempfile.mkstemp(suffix="_depreach_results.json")
            os.close(fd)

        try:
            logger.info(f"执行 DepReach 扫描: {project_path}")

            # 调用 depreach.run()
            vulns, exit_code = mod.run(
                input_dir=project_path,
                output_file=output_file,
                skip_update=self.skip_update,
                cache=self.use_cache,
                jobs=self.jobs or 6,
            )

            logger.info(
                f"DepReach 扫描完成: {len(vulns)} 个发现, "
                f"exit_code={exit_code}"
            )

            return self._normalize(vulns)

        except Exception as e:
            logger.error(f"DepReach 扫描失败: {e}")
            raise

    def _normalize(self, vulns: list[dict]) -> list[dict[str, Any]]:
        """标准化 DepReach 输出为统一格式。

        Args:
            vulns: DepReach 原始漏洞列表

        Returns:
            标准化后的发现列表
        """
        findings = []

        for v in vulns:
            severity_raw = v.get("severity", "UNKNOWN")
            cve = v.get("cve", "")

            finding = {
                "id": cve or f"DEPREACH-{v.get('purl', 'unknown')}",
                "title": f"{v.get('package', '')} - {cve}",
                "description": v.get("description", ""),
                "severity": self._normalize_severity(severity_raw),
                "cvss_score": float(v.get("score", 0)) if v.get("score") else 0.0,
                "package_name": v.get("package", ""),
                "package_version": v.get("installed_version", ""),
                "fixed_version": v.get("affected_version", ""),
                "source": "depreach",
                "purl": v.get("purl", ""),
                "cwe": v.get("CWE", ""),
                "reachability": v.get("reachability", {}),
                "references": v.get("references", []),
            }
            findings.append(finding)

        return findings

    def _normalize_severity(self, severity: str) -> str:
        """标准化严重级别。

        DepReach 级别: CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN/NONE
        """
        mapping = {
            "CRITICAL": "critical", "HIGH": "high",
            "MEDIUM": "medium", "LOW": "low",
            "UNKNOWN": "info", "NONE": "info",
        }
        return mapping.get(severity.upper().strip(), severity.lower().strip())

    def is_available(self) -> bool:
        """检查 DepReach 模块是否可导入。"""
        try:
            self._import_depreach()
            return True
        except (ImportError, FileNotFoundError, ValueError):
            return False

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 DepReach 扫描结果（用于测试/演示）。

        Returns:
            模拟的发现列表（含 reachability）
        """
        return [
            {
                "id": "CVE-2025-0001",
                "title": "flask - CVE-2025-0001",
                "description": (
                    "Flask session does not add Vary: Cookie header "
                    "when accessed in some ways."
                ),
                "severity": "medium",
                "cvss_score": 5.5,
                "package_name": "flask",
                "package_version": "0.12.2",
                "fixed_version": "<3.1.3",
                "source": "depreach",
                "purl": "pkg:pypi/flask@0.12.2",
                "cwe": "CWE-200",
                "reachability": {
                    "https://github.com/pallets/flask/commit/abc123": {
                        "is_reachable": True,
                        "functions": ["session.session_accessed", "app.handle_request"],
                        "url": "https://github.com/pallets/flask/commit/abc123",
                    }
                },
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0001"],
            },
            {
                "id": "CVE-2025-0002",
                "title": "requests - CVE-2025-0002",
                "description": "Requests package redirect handling issue.",
                "severity": "high",
                "cvss_score": 7.5,
                "package_name": "requests",
                "package_version": "2.25.0",
                "fixed_version": ">=2.32.0",
                "source": "depreach",
                "purl": "pkg:pypi/requests@2.25.0",
                "cwe": "CWE-601",
                "reachability": {
                    "https://github.com/psf/requests/commit/xyz789": {
                        "is_reachable": False,
                        "functions": [],
                        "url": "https://github.com/psf/requests/commit/xyz789",
                    }
                },
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0002"],
            },
        ]
