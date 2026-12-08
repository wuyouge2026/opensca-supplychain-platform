"""IAST 结果接入引擎。

优先读取外部 IAST JSON 报告；未提供报告时执行轻量运行时配置检查。
"""

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class IASTEngine:
    """IAST 引擎骨架，支持外部报告导入和内置轻量检查。"""

    def __init__(self, tool_path: str = "", report_path: str = ""):
        self.tool_path = tool_path
        self.report_path = report_path

    def is_available(self) -> bool:
        """是否具备**真实** IAST 能力（运行期探针产出的报告）。

        历史缺陷：这里原本是 ``... or True``，等于永远声称"IAST 可用"，
        报告与看板就分不清"做过运行时污点分析"和"只扫了配置文件"。
        返回 False **不代表不检查**：``scan()`` 会退化为内置配置启发式，
        但那些发现必须标注为 heuristic（见 ``_builtin_scan`` 的 source）。
        """
        return bool(self.report_path and os.path.isfile(self.report_path))

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        if self.report_path and os.path.isfile(self.report_path):
            return self._parse_report(self.report_path)
        # 降级必须显式化：否则报告里"0 条运行时漏洞"会被读成"运行时很干净"
        try:
            from opensca_scanner.core import scan_degradations

            scan_degradations.record(
                "iast",
                "未提供 IAST 运行期报告，仅执行内置配置启发式检查（非运行时污点分析）",
            )
        except Exception as exc:  # noqa: BLE001 - 降级记录不可用不能拖垮扫描
            logger.debug("iast 降级登记失败: %s", exc)
        return self._builtin_scan(project_path)

    def _parse_report(self, report_path: str) -> list[dict[str, Any]]:
        try:
            with open(report_path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []
        # 顶层既可能是 {"findings": [...]}，也可能直接是 [...]——先判断类型再取键，
        # 否则顶层数组的报告会 AttributeError（历史 bug：2026-11-15 由单测抓到）
        raw_findings = data if isinstance(data, list) else data.get("findings", [])
        findings = []
        for item in raw_findings if isinstance(raw_findings, list) else []:
            if not isinstance(item, dict):
                continue
            findings.append(
                {
                    "id": item.get("id") or item.get("rule_id") or "IAST-UNKNOWN",
                    "title": item.get("title") or item.get("name") or "IAST runtime finding",
                    "description": item.get("description", ""),
                    "severity": self._normalize_severity(item.get("severity", "medium")),
                    "category": item.get("category", "runtime_security"),
                    "endpoint": item.get("endpoint", item.get("url", "")),
                    "file_path": item.get("file_path", item.get("path", "")),
                    "evidence": item.get("evidence", {}),
                    "source": item.get("source", "iast"),
                }
            )
        return findings

    def _builtin_scan(self, project_path: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for path in self._iter_text_files(project_path):
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            lower = text.lower()
            rel = str(path)
            if "debug = true" in lower or "debug=true" in lower:
                findings.append(
                    {
                        "id": "IAST-RUNTIME-DEBUG",
                        "title": "运行时调试模式疑似开启",
                        "description": "配置中出现 debug=true，生产环境可能泄露敏感运行时信息。",
                        "severity": "medium",
                        "category": "runtime_security",
                        "file_path": rel,
                        "evidence": {"pattern": "debug=true"},
                        "source": "iast-heuristic",
                        "confidence": "low",
                    }
                )
            if "flask_debug" in lower or "werkzeug_debug_pin" in lower:
                findings.append(
                    {
                        "id": "IAST-FLASK-DEBUG",
                        "title": "Flask 调试运行时暴露风险",
                        "description": "检测到 Flask/Werkzeug 调试相关配置。",
                        "severity": "high",
                        "category": "runtime_security",
                        "file_path": rel,
                        "evidence": {"pattern": "flask debug"},
                        "source": "iast-heuristic",
                        "confidence": "low",
                    }
                )
        return findings

    @staticmethod
    def _iter_text_files(project_path: str):
        base = Path(project_path)
        if base.is_file():
            yield base
            return
        ignored = {".git", "node_modules", "dist", "build", "__pycache__"}
        suffixes = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".env", ".yaml", ".yml", ".json", ".ini", ".conf"}
        for path in base.rglob("*"):
            if any(part in ignored for part in path.parts):
                continue
            if path.is_file() and (path.suffix.lower() in suffixes or path.name.startswith(".env")):
                yield path

    @staticmethod
    def _normalize_severity(severity: str) -> str:
        mapping = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "info": "info",
            "严重": "critical",
            "高危": "high",
            "中危": "medium",
            "低危": "low",
        }
        return mapping.get(str(severity).lower(), "medium")
