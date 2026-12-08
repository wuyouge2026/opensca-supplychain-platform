"""Fuzzing 结果接入与轻量语料检查引擎。"""

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class FuzzingEngine:
    """Fuzzing 引擎骨架，支持外部发现导入和内置语料覆盖检查。"""

    def __init__(self, tool_path: str = "", corpus_path: str = ""):
        self.tool_path = tool_path
        self.corpus_path = corpus_path

    def is_available(self) -> bool:
        """是否具备**真实** Fuzzing 能力（模糊测试器产出的崩溃报告）。

        历史缺陷：这里原本恒返回 True，报告里就分不清"跑过 fuzzing"与
        "只检查了有没有 fuzz 入口/语料"。返回 False 时 ``scan()`` 仍会执行
        内置语料/入口检查，但发现会标注为 heuristic。
        """
        return bool(self.tool_path and os.path.isfile(self.tool_path))

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        if self.tool_path and os.path.isfile(self.tool_path):
            parsed = self._parse_report(self.tool_path)
            if parsed:
                return parsed
        try:
            from opensca_scanner.core import scan_degradations

            scan_degradations.record(
                "fuzzing",
                "未导入 fuzzing 崩溃报告，仅执行内置 fuzz 入口/语料检查（未做实际变异执行）",
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("fuzzing 降级登记失败: %s", exc)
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
                    "id": item.get("id", "FUZZ-UNKNOWN"),
                    "title": item.get("title", "Fuzzing finding"),
                    "description": item.get("description", ""),
                    "severity": self._normalize_severity(item.get("severity", "medium")),
                    "target": item.get("target", ""),
                    "crash_path": item.get("crash_path", ""),
                    "reproducer": item.get("reproducer", ""),
                    "source": item.get("source", "fuzzing"),
                }
            )
        return findings

    def _builtin_scan(self, project_path: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        fuzz_targets = []
        for path in self._iter_files(project_path):
            name = path.name.lower()
            if "fuzz" in name or "fuzzer" in name:
                fuzz_targets.append(str(path))
        corpus_count = self._count_corpus_files()
        if fuzz_targets and corpus_count == 0:
            findings.append(
                {
                    "id": "FUZZ-CORPUS-MISSING",
                    "title": "Fuzzing 目标缺少语料目录",
                    "description": "检测到 fuzz/fuzzer 入口，但未配置有效 fuzzing_corpus_path。",
                    "severity": "medium",
                    "target": fuzz_targets[0],
                    "crash_path": "",
                    "reproducer": "",
                    "source": "fuzzing-heuristic",
                    "confidence": "low",
                }
            )
        if not fuzz_targets:
            manifest_names = {"package.json", "go.mod", "pom.xml", "requirements.txt", "pyproject.toml"}
            base = Path(project_path)
            if base.is_file():
                has_manifest = base.name in manifest_names
            else:
                has_manifest = any((base / name).exists() for name in manifest_names)
            if has_manifest:
                findings.append(
                    {
                        "id": "FUZZ-TARGET-MISSING",
                        "title": "未发现 Fuzzing 入口",
                        "description": "项目存在依赖清单，但未发现 fuzz/fuzzer 测试入口。",
                        "severity": "low",
                        "target": "",
                        "crash_path": "",
                        "reproducer": "",
                        "source": "fuzzing-heuristic",
                    "confidence": "low",
                    }
                )
        return findings

    def _count_corpus_files(self) -> int:
        if not self.corpus_path:
            return 0
        path = Path(self.corpus_path)
        if path.is_file():
            return 1
        if not path.is_dir():
            return 0
        return sum(1 for item in path.rglob("*") if item.is_file())

    @staticmethod
    def _iter_files(project_path: str):
        base = Path(project_path)
        if base.is_file():
            yield base
            return
        ignored = {".git", "node_modules", "dist", "build", "__pycache__"}
        for path in base.rglob("*"):
            if any(part in ignored for part in path.parts):
                continue
            if path.is_file():
                yield path

    @staticmethod
    def _normalize_severity(severity: str) -> str:
        severity = str(severity).lower()
        return severity if severity in {"critical", "high", "medium", "low", "info"} else "medium"
