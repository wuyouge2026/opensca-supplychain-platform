"""OSV-Scanner 扫描引擎封装。

通过 subprocess 调用 osv-scanner CLI 进行依赖漏洞扫描，
解析 JSON 输出为结构化漏洞数据。
"""

import json
import logging
import os
import subprocess
import tempfile
from typing import Any

logger = logging.getLogger(__name__)


class OSVScannerEngine:
    """OSV-Scanner 扫描引擎封装。

    通过 subprocess 调用 osv-scanner CLI 对项目目录进行依赖漏洞扫描，
    返回标准化的漏洞发现列表。
    """

    def __init__(
        self,
        osvscanner_path: str = "osv-scanner",
        recursive: bool = True,
        timeout: int = 300,
    ):
        """初始化 OSVScannerEngine。

        Args:
            osvscanner_path: osv-scanner 可执行文件路径
            recursive: 是否递归扫描子目录
            timeout: CLI 调用超时（秒）
        """
        self.osvscanner_path = osvscanner_path
        self.recursive = recursive
        self.timeout = timeout

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """执行 osv-scanner 扫描。

        Args:
            project_path: 待扫描的项目目录

        Returns:
            标准化发现列表
        """
        # 创建临时输出文件
        fd, output_path = tempfile.mkstemp(suffix="_osvscanner.json")
        os.close(fd)

        cmd = self._build_command(project_path, output_path)

        try:
            logger.info(f"执行 OSV-Scanner 扫描: {project_path}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            if result.returncode != 0 and result.returncode != 1:
                # 返回码 1 表示发现漏洞（osv-scanner 的正常行为）
                logger.warning(
                    f"OSV-Scanner 返回非零退出码: {result.returncode}"
                )
                if result.stderr:
                    logger.warning(f"OSV-Scanner stderr: {result.stderr}")

            # 读取输出文件
            if os.path.exists(output_path):
                with open(output_path, "r", encoding="utf-8") as f:
                    output_data = f.read()
                findings = self._parse_output(output_data)
            else:
                logger.warning("OSV-Scanner 输出文件不存在")
                findings = []

            return findings

        except FileNotFoundError:
            logger.error(f"OSV-Scanner 可执行文件未找到: {self.osvscanner_path}")
            raise
        except subprocess.TimeoutExpired:
            logger.error(f"OSV-Scanner 扫描超时（{self.timeout}秒）")
            raise
        except Exception as e:
            logger.error(f"OSV-Scanner 扫描失败: {e}")
            raise
        finally:
            # 清理临时文件
            try:
                if os.path.exists(output_path):
                    os.unlink(output_path)
            except OSError as e:
                logger.warning(f"清理临时文件失败: {e}")

    def _build_command(self, project_path: str, output_path: str) -> list[str]:
        """构建 osv-scanner 命令。

        Args:
            project_path: 项目路径
            output_path: 输出文件路径

        Returns:
            命令参数列表
        """
        cmd = [self.osvscanner_path, "scan", "source"]
        cmd.extend(["--format", "json"])
        cmd.extend(["--output-file", output_path])
        if self.recursive:
            cmd.append("-r")
        cmd.append(project_path)
        return cmd

    def _parse_output(self, output_data: str) -> list[dict[str, Any]]:
        """解析 OSV-Scanner JSON 输出。

        Args:
            output_data: JSON 字符串

        Returns:
            标准化漏洞列表
        """
        findings = []

        try:
            data = json.loads(output_data)
        except json.JSONDecodeError as e:
            logger.error(f"解析 OSV-Scanner JSON 输出失败: {e}")
            return findings

        # 遍历 results
        for result in data.get("results", []):
            source_path = result.get("source", {}).get("path", "")

            for pkg_entry in result.get("packages", []):
                pkg = pkg_entry.get("package", {})
                pkg_name = pkg.get("name", "")
                pkg_version = pkg.get("version", "")
                ecosystem = pkg.get("ecosystem", "")

                # 获取 groups 中的 call analysis 信息
                groups = pkg_entry.get("groups", [])

                # 构建 group 查找表: vuln_id -> group_info
                group_map = {}
                for g in groups:
                    for vid in g.get("ids", []):
                        group_map[vid] = g

                vulns = pkg_entry.get("vulnerabilities", [])
                for vuln in vulns:
                    vuln_id = vuln.get("id", "")
                    aliases = vuln.get("aliases", [])
                    cve_id = next((a for a in aliases if a.startswith("CVE-")), vuln_id)

                    summary = vuln.get("summary", "")
                    details = vuln.get("details", "")

                    # 从 groups 获取 severity 和 call analysis
                    group_info = group_map.get(vuln_id, {})
                    severity = group_info.get("max_severity", "UNKNOWN")
                    experimental_analysis = group_info.get("experimental_analysis", {})
                    analysis_info = experimental_analysis.get(vuln_id, {})
                    is_called = analysis_info.get("called", None)  # None=无分析

                    # 提取 CVSS 评分
                    cvss_score = self._extract_cvss(vuln)

                    # 提取修复版本
                    fixed_version = self._extract_fixed_version(vuln)

                    # 提取参考链接
                    references = []
                    for ref in vuln.get("references", []):
                        url = ref.get("url", "")
                        if url:
                            references.append(url)

                    finding = {
                        "id": cve_id,
                        "title": summary or cve_id,
                        "description": details or summary or "",
                        "severity": self._normalize_severity(severity),
                        "cvss_score": cvss_score,
                        "package_name": pkg_name,
                        "package_version": pkg_version,
                        "fixed_version": fixed_version,
                        "ecosystem": ecosystem,
                        "source": "osv-scanner",
                        "osv_id": vuln_id,
                        "is_called": is_called,
                        "references": references,
                    }
                    findings.append(finding)

        return findings

    def _extract_cvss(self, vuln: dict) -> float:
        """从 vulnerability 中提取 CVSS 评分。

        尝试从 severity 数组提取 CVSS_V3 向量，然后解析评分。
        回退到 database_specific.severity 估算。

        Args:
            vuln: OSV vulnerability 对象

        Returns:
            CVSS 评分
        """
        # 尝试从 severity 数组提取
        for sev in vuln.get("severity", []):
            sev_type = sev.get("type", "")
            score_str = sev.get("score", "")
            if sev_type == "CVSS_V3" and score_str:
                try:
                    parts = score_str.split("/")
                    for part in parts:
                        if part.startswith("CVSS:"):
                            break
                except Exception:
                    pass

        # 从 database_specific 估算
        db_specific = vuln.get("database_specific", {}) or {}
        severity_text = str(db_specific.get("severity", "")).upper()
        severity_map = {
            "CRITICAL": 9.5, "HIGH": 7.5,
            "MEDIUM": 5.5, "LOW": 2.5, "NONE": 0.0,
        }
        return severity_map.get(severity_text, 0.0)

    def _extract_fixed_version(self, vuln: dict) -> str:
        """从 affected 字段提取修复版本。

        Args:
            vuln: OSV vulnerability 对象

        Returns:
            修复版本字符串
        """
        fixed_versions = []
        for affected in vuln.get("affected", []):
            for r in affected.get("ranges", []):
                if r.get("type") == "ECOSYSTEM":
                    for event in r.get("events", []):
                        if "fixed" in event:
                            fixed_versions.append(event["fixed"])
                        elif "last_affected" in event:
                            fixed_versions.append(f"<={event['last_affected']}")

        # 去重并返回
        unique_versions = list(dict.fromkeys(fixed_versions))
        return ", ".join(unique_versions) if unique_versions else ""

    def _normalize_severity(self, severity: str) -> str:
        """标准化严重级别为小写。

        Args:
            severity: OSV 输出的严重级别（CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN）

        Returns:
            小写标准化后的级别
        """
        mapping = {
            "CRITICAL": "critical", "HIGH": "high",
            "MEDIUM": "medium", "LOW": "low",
            "UNKNOWN": "info", "NONE": "info",
        }
        return mapping.get(severity.upper().strip(), severity.lower().strip())

    def is_available(self) -> bool:
        """检查 osv-scanner CLI 是否可用。"""
        try:
            result = subprocess.run(
                [self.osvscanner_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 OSV-Scanner 扫描结果（用于测试/演示）。"""
        return [
            {
                "id": "CVE-2024-0001",
                "title": "Prototype Pollution in lodash",
                "description": "A vulnerability in lodash permits prototype pollution.",
                "severity": "high",
                "cvss_score": 7.5,
                "package_name": "lodash",
                "package_version": "4.17.20",
                "fixed_version": "4.17.21",
                "ecosystem": "npm",
                "source": "osv-scanner",
                "osv_id": "GHSA-xxx-xxxx-xxxx",
                "is_called": True,
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"],
            },
            {
                "id": "CVE-2024-0002",
                "title": "Regular Expression Denial of Service",
                "description": "ReDoS in debug package.",
                "severity": "medium",
                "cvss_score": 5.3,
                "package_name": "debug",
                "package_version": "2.6.9",
                "fixed_version": "3.1.0",
                "ecosystem": "npm",
                "source": "osv-scanner",
                "osv_id": "GHSA-yyy-yyyy-yyyy",
                "is_called": False,
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-0002"],
            },
        ]
