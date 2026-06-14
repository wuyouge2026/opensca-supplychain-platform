"""Fuzzing 结果接入与轻量语料检查引擎。"""

import json
import os
from pathlib import Path
from typing import Any


class FuzzingEngine:
    """Fuzzing 引擎骨架，支持外部发现导入和内置语料覆盖检查。"""

    def __init__(self, tool_path: str = "", corpus_path: str = ""):
        self.tool_path = tool_path
        self.corpus_path = corpus_path

    def is_available(self) -> bool:
        return True

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        if self.tool_path and os.path.isfile(self.tool_path):
            parsed = self._parse_report(self.tool_path)
            if parsed:
                return parsed
        return self._builtin_scan(project_path)

    def _parse_report(self, report_path: str) -> list[dict[str, Any]]:
        try:
            with open(report_path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []
        raw_findings = data.get("findings", data if isinstance(data, list) else [])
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
                    "source": "fuzzing-builtin",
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
                        "source": "fuzzing-builtin",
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
