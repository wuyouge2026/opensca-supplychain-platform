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
        offline: bool = False,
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
        # 离线（断网）模式：只读本地库缓存，不发任何网络请求；默认关闭
        self.offline = offline

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """执行 osv-scanner 扫描。

        支持两种模式：
        - 源码扫描（默认）：osv-scanner scan source
        - 二进制扫描：osv-scanner scan source --call-analysis

        Args:
            project_path: 待扫描的项目目录

        Returns:
            标准化发现列表
        """
        return self._run_scan(project_path, binary_mode=False)

    def scan_binary(self, project_path: str) -> list[dict[str, Any]]:
        """执行 osv-scanner 二进制扫描模式。

        使用 --call-analysis 标志对二进制文件进行调用分析，
        可判断漏洞是否在实际代码路径中被调用。

        Args:
            project_path: 待扫描的二进制文件或目录

        Returns:
            标准化发现列表（含 is_called 分析）
        """
        return self._run_scan(project_path, binary_mode=True)

    def _run_scan(self, project_path: str, binary_mode: bool = False) -> list[dict[str, Any]]:
        """OSV-Scanner 扫描核心逻辑。"""
        # 创建临时输出文件
        fd, output_path = tempfile.mkstemp(suffix="_osvscanner.json")
        os.close(fd)

        cmd = self._build_command(project_path, output_path)

        try:
            logger.info(f"执行 OSV-Scanner 扫描: {project_path}")
            # 把真实命令行打出来：离线/联网两种模式下参数差异很大，排障时需要能一眼看到
            logger.info("OSV-Scanner 命令: %s", " ".join(cmd))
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
                with open(output_path, encoding="utf-8") as f:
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

    def _build_command(self, project_path: str, output_path: str, binary_mode: bool = False) -> list[str]:
        """构建 osv-scanner 命令。

        Args:
            project_path: 项目路径
            output_path: 输出文件路径
            binary_mode: 是否启用二进制调用分析

        Returns:
            命令参数列表
        """
        cmd = [self.osvscanner_path, "scan", "source"]
        cmd.extend(["--format", "json"])
        # 离线（断网）模式：只用已缓存的本地库，不发网络请求（库由离线包预置）
        if self.offline:
            cmd.append("--offline")
            cmd.append("--offline-vulnerabilities")
        cmd.extend(["--output", output_path])
        if self.recursive:
            cmd.append("-r")
        if binary_mode:
            cmd.append("--call-analysis=all")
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
            result.get("source", {}).get("path", "")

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
                except Exception as exc:
                    logger.debug("CVSS 评分解析失败: %s", exc)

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

    def scan_mock(self, binary_mode: bool = False) -> list[dict[str, Any]]:
        """返回模拟的 OSV-Scanner 扫描结果（用于测试/演示）。

        Args:
            binary_mode: 是否返回二进制扫描模式的模拟结果

        Returns:
            标准化发现列表
        """
        if binary_mode:
            return [
                {
                    "id": "CVE-2024-3094",
                    "title": "XZ Utils Backdoor (liblzma)",
                    "description": "恶意代码注入到 liblzma 库中，影响 SSH 认证过程。",
                    "severity": "critical",
                    "cvss_score": 10.0,
                    "package_name": "liblzma",
                    "package_version": "5.6.0",
                    "fixed_version": "5.6.1",
                    "ecosystem": "binary",
                    "source": "osv-scanner",
                    "osv_id": "GHSA-wwww-wwww-wwww",
                    "is_called": True,
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"],
                },
                {
                    "id": "CVE-2024-0003",
                    "title": "Buffer Overflow in libcurl binary",
                    "description": "通过调用分析发现 libcurl 二进制中存在可利用的缓冲区溢出漏洞。",
                    "severity": "high",
                    "cvss_score": 8.2,
                    "package_name": "libcurl",
                    "package_version": "7.88.0",
                    "fixed_version": "8.0.0",
                    "ecosystem": "binary",
                    "source": "osv-scanner",
                    "osv_id": "GHSA-zzzz-zzzz-zzzz",
                    "is_called": True,
                    "references": [],
                },
            ]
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
