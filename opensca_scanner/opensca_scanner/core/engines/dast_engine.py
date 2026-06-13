"""DAST（动态应用安全测试）引擎封装。

提供外部 DAST 工具的集成点。
当前支持的工具有：
- OWASP ZAP（官方推荐，开源）
- Nuclei（社区模板，快速扫描）

注意：DAST 需要目标应用处于运行状态。
"""

import json
import logging
import os
import subprocess
import tempfile
from typing import Any

logger = logging.getLogger(__name__)


class DASTEngine:
    """DAST 引擎封装（基类），支持集成外部 DAST 工具。
    
    当前支持的 external 工具：
    - nuclei（推荐：github.com/projectdiscovery/nuclei）
    - zap（备用：OWASP ZAP API 模式）
    """

    def __init__(
        self,
        tool_path: str = "",
        target_url: str = "",
        tool_type: str = "nuclei",
        timeout: int = 300,
    ):
        """初始化 DAST 引擎。

        Args:
            tool_path: DAST 工具路径（如 /usr/local/bin/nuclei）
            target_url: 目标应用 URL（如 http://localhost:8080）
            tool_type: 工具类型（"nuclei" 或 "zap"）
            timeout: 扫描超时时间（秒）
        """
        self.tool_path = tool_path
        self.target_url = target_url
        self.tool_type = tool_type
        self.timeout = timeout

    def is_available(self) -> bool:
        """检查 DAST 工具是否可用。

        Returns:
            True 如果工具可执行
        """
        if not self.tool_path or not os.path.isfile(self.tool_path):
            logger.warning(
                f"DAST 工具路径无效: {self.tool_path}"
            )
            return False
        if not self.target_url:
            logger.warning("未指定目标 URL，跳过 DAST 扫描")
            return False
        try:
            result = subprocess.run(
                [self.tool_path, "-version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            logger.warning(f"DAST 工具不可用: {e}")
            return False

    def scan(self, target_url: str = "") -> list[dict[str, Any]]:
        """执行 DAST 扫描。

        Args:
            target_url: 目标 URL（覆盖初始化时设置的 URL）

        Returns:
            扫描发现的漏洞列表
        """
        url = target_url or self.target_url
        if not url:
            logger.error("未指定 DAST 扫描目标 URL")
            return []

        if self.tool_type == "nuclei":
            return self._scan_with_nuclei(url)
        elif self.tool_type == "zap":
            return self._scan_with_zap(url)
        else:
            logger.warning(f"不支持的 DAST 工具类型: {self.tool_type}")
            return []

    def _scan_with_nuclei(self, url: str) -> list[dict[str, Any]]:
        """使用 Nuclei 执行 DAST 扫描。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if not self.is_available():
            return []

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as tmp:
            output_path = tmp.name

        try:
            cmd = [
                self.tool_path,
                "-target", url,
                "-json",
                "-o", output_path,
                "-severity", "critical,high,medium",
                "-no-color",
            ]
            logger.info(f"执行 Nuclei 扫描: {' '.join(cmd)}")

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            findings = []
            if os.path.isfile(output_path):
                with open(output_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                entry = json.loads(line)
                                findings.append(self._normalize_nuclei(entry))
                            except json.JSONDecodeError:
                                continue

            logger.info(
                f"Nuclei 扫描完成: {len(findings)} 个发现 (返回码: {result.returncode})"
            )
            return findings

        except subprocess.TimeoutExpired:
            logger.error(f"Nuclei 扫描超时 ({self.timeout}s)")
            return []
        except Exception as e:
            logger.error(f"Nuclei 扫描失败: {e}")
            return []
        finally:
            if os.path.isfile(output_path):
                try:
                    os.unlink(output_path)
                except PermissionError:
                    pass

    def _scan_with_zap(self, url: str) -> list[dict[str, Any]]:
        """使用 OWASP ZAP API 执行 DAST 扫描。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        # ZAP 集成需要先启动 ZAP 守护进程并通过 API 交互
        # 当前为骨架实现
        logger.info(
            "OWASP ZAP 集成需要手动启动 ZAP 守护进程并将 API key 传入"
        )
        return []

    def _normalize_nuclei(self, entry: dict) -> dict[str, Any]:
        """将 Nuclei 输出规范化。

        Args:
            entry: Nuclei JSON 行

        Returns:
            规范化后的漏洞字典
        """
        severity = entry.get("info", {}).get("severity", "medium")
        severity_map = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "info": "info",
        }
        normalized_severity = severity_map.get(severity, "medium")

        return {
            "id": entry.get("template-id", "DAST-UNKNOWN"),
            "name": entry.get("info", {}).get("name", "未知漏洞"),
            "description": entry.get("info", {}).get(
                "description", entry.get("matched-at", "")
            ),
            "severity": normalized_severity,
            "url": entry.get("matched-at", ""),
            "type": "dast",
            "extra_data": {
                "template_id": entry.get("template-id", ""),
                "matcher_name": entry.get("matcher-name", ""),
                "type": entry.get("type", ""),
                "cwe_id": (
                    entry.get("info", {}).get("classification", {}).get("cwe-id", "")
                ),
                "cvss_score": self._extract_cvss(entry),
                "source": "nuclei",
            },
        }

    @staticmethod
    def _extract_cvss(entry: dict) -> float:
        """从 Nuclei 条目提取 CVSS 评分。"""
        classification = entry.get("info", {}).get("classification", {})
        cvss_score = classification.get("cvss-score", 0)
        if cvss_score:
            try:
                return float(cvss_score)
            except (ValueError, TypeError):
                pass
        return 0.0
