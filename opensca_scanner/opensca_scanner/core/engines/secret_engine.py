"""轻量敏感信息检测引擎。"""

import re
from pathlib import Path
from typing import Any


class SecretEngine:
    """内置正则敏感信息扫描，不依赖外部工具。"""

    PATTERNS = [
        ("SECRET-AWS-ACCESS-KEY", "AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
        ("SECRET-PRIVATE-KEY", "私钥文件内容", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"), "critical"),
        ("SECRET-GITHUB-TOKEN", "GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "high"),
        ("SECRET-GENERIC-API-KEY", "疑似 API Key", re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"), "medium"),
    ]

    def is_available(self) -> bool:
        return True

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for path in self._iter_text_files(project_path):
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                for rule_id, title, pattern, severity in self.PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            {
                                "id": rule_id,
                                "title": title,
                                "description": f"在 {path}:{line_no} 发现疑似敏感信息。",
                                "severity": severity,
                                "file_path": str(path),
                                "line": line_no,
                                "secret_type": rule_id,
                                "source": "secret-builtin",
                            }
                        )
                        break
        return findings

    @staticmethod
    def _iter_text_files(project_path: str):
        base = Path(project_path)
        if base.is_file():
            yield base
            return
        ignored = {".git", "node_modules", "dist", "build", "__pycache__", ".venv"}
        suffixes = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".php",
            ".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".txt",
            ".md", ".properties",
        }
        for path in base.rglob("*"):
            if any(part in ignored for part in path.parts):
                continue
            if path.is_file() and (path.suffix.lower() in suffixes or path.name.startswith(".env")):
                yield path
