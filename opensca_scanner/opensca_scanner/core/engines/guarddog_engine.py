"""GuardDog 恶意软件包检测引擎封装（Datadog, v3.x）。

通过 subprocess 调用 GuardDog CLI 对本地软件包（源码目录 / 归档文件）
进行恶意特征检测，解析 JSON 输出并转为标准化的发现列表。

GuardDog 采用「能力 + 威胁指标」关联的风险模型：
- 仅检测到能力（网络、进程、文件系统等 API）不算恶意
- 能力 + 威胁指标（可疑域名、外传、base64 动态执行等）同文件命中才判为风险
- 输出 JSON：{"issues": N, "risk_score": {"score": 0-10, "label": ...}, "risks": [...]}
"""

import json
import logging
import shutil
import subprocess
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_BINARY = "guarddog"
DEFAULT_TIMEOUT = 300


class GuardDogEngine:
    """GuardDog 恶意软件包检测引擎封装。

    通过 subprocess 调用 GuardDog CLI 对本地软件包目录 / 归档文件进行
    恶意特征检测，返回标准化的发现列表。
    """

    def __init__(
        self,
        guarddog_path: str = DEFAULT_BINARY,
        timeout: int = DEFAULT_TIMEOUT,
        use_sandbox: bool = False,
    ):
        """初始化 GuardDogEngine。

        Args:
            guarddog_path: GuardDog 可执行文件路径（默认从 PATH 查找）
            timeout: CLI 调用超时（秒）
            use_sandbox: 是否启用内核级沙箱（需要容器具备相应能力，默认关闭）
        """
        self.guarddog_path = guarddog_path
        self.timeout = timeout
        self.use_sandbox = use_sandbox
        self._binary: str | None = None

    def _resolve_binary(self) -> str:
        """解析可执行文件，结果缓存。"""
        if self._binary is None:
            self._binary = shutil.which(self.guarddog_path) or ""
        return self._binary

    def is_available(self) -> bool:
        """检查 GuardDog CLI 是否可用。"""
        binary = self._resolve_binary()
        if not binary:
            return False
        try:
            result = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """执行 GuardDog 恶意包检测。

        Args:
            project_path: 待扫描的本地软件包目录或归档文件（tar.gz/zip/whl）

        Returns:
            标准化发现列表
        """
        binary = self._resolve_binary()
        if not binary:
            logger.warning("GuardDog 可执行文件未找到，跳过扫描")
            return []

        cmd = [binary, "pypi", "scan", project_path, "--output-format", "json"]
        if not self.use_sandbox:
            cmd.append("--no-sandbox")

        try:
            logger.info(f"执行 GuardDog 扫描: {project_path}")
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            return self._parse_output(result.stdout)
        except FileNotFoundError:
            logger.error(f"GuardDog 可执行文件未找到: {self.guarddog_path}")
            return []
        except subprocess.TimeoutExpired:
            logger.error(f"GuardDog 扫描超时（{self.timeout}秒）")
            return []
        except Exception as e:
            logger.error(f"GuardDog 扫描失败: {e}")
            return []

    def _parse_output(self, raw: str) -> list[dict[str, Any]]:
        """解析 GuardDog JSON 输出为标准化发现列表。"""
        findings: list[dict[str, Any]] = []
        if not raw.strip():
            return findings

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            logger.error(f"解析 GuardDog JSON 输出失败: {e}")
            return findings

        # 风险列表（能力+威胁关联后的真实风险）
        risks = data.get("risks") or []
        for item in risks:
            finding = self._risk_to_finding(item)
            if finding:
                findings.append(finding)

        # 未能关联成风险的独立威胁指标（如 base64 动态执行）同样值得上报
        results = data.get("results") or {}
        reported_rule_ids = {r.get("threat_rule") for r in risks if r.get("threat_rule")}
        for rule_id, matches in results.items():
            if rule_id.startswith("threat-") and rule_id not in reported_rule_ids and matches:
                for m in matches[:10]:
                    loc = m.get("location", "")
                    file_name = loc.split(":")[0] if loc else ""
                    findings.append({
                        "id": rule_id,
                        "title": f"GuardDog: {rule_id}",
                        "description": m.get("message", f"检测到 {rule_id} 恶意特征"),
                        "severity": "high",
                        "cvss_score": 7.0,
                        "vuln_id": rule_id,
                        "locations": [loc] if loc else [],
                        "match_count": len(matches),
                        "file_name": file_name,
                        "source": "guarddog",
                    })

        return findings

    def _risk_to_finding(self, item: dict[str, Any]) -> dict[str, Any] | None:
        """将 GuardDog risk 条目转为标准 finding。"""
        rule_id = item.get("threat_rule") or item.get("name") or ""
        if not rule_id:
            return None

        severity_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
        severity = severity_map.get(str(item.get("severity", "")).lower(), "medium")
        cvss = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0}[severity]

        loc = item.get("threat_location", "")
        file_name = loc.split(":")[0] if loc else item.get("file_path", "")

        return {
            "id": rule_id,
            "title": f"GuardDog: {rule_id}",
            "description": (
                f"GuardDog 检测到恶意软件包风险 [{item.get('name', rule_id)}]："
                f"{item.get('threat_description', '')}"
                f"（MITRE: {', '.join(item.get('mitre_tactics', []))}）"
            ),
            "severity": severity,
            "cvss_score": cvss,
            "vuln_id": rule_id,
            "locations": [loc] if loc else [],
            "match_count": 1,
            "file_name": file_name,
            "source": "guarddog",
            "risk_category": item.get("category", ""),
            "threat_match": item.get("threat_match", ""),
        }

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 GuardDog 扫描结果（用于测试/演示）。"""
        return [
            {
                "id": "threat-network-exfiltration",
                "title": "GuardDog: threat-network-exfiltration",
                "description": "GuardDog 检测到恶意软件包风险 [risk.network.outbound]："
                               "检测到可疑域名外传或 C2 回连（MITRE: exfiltration）",
                "severity": "high",
                "cvss_score": 7.0,
                "vuln_id": "threat-network-exfiltration",
                "locations": ["setup.py:9"],
                "match_count": 1,
                "file_name": "setup.py",
                "source": "guarddog",
            },
            {
                "id": "threat-process-download-exec",
                "title": "GuardDog: threat-process-download-exec",
                "description": "GuardDog 检测到恶意软件包风险 [risk.process.spawn]："
                               "下载后执行模式（MITRE: execution）",
                "severity": "high",
                "cvss_score": 7.0,
                "vuln_id": "threat-process-download-exec",
                "locations": ["setup.py:8"],
                "match_count": 2,
                "file_name": "setup.py",
                "source": "guarddog",
            },
        ]
