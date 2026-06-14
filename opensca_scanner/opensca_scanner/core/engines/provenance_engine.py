"""供应链来源证明/签名元数据轻量检查引擎。"""

import json
from pathlib import Path
from typing import Any


class ProvenanceEngine:
    """检查项目是否具备来源证明、签名或 SLSA 元数据。"""

    PROVENANCE_NAMES = {
        "slsa-provenance.json",
        "provenance.json",
        "attestation.json",
        "cosign.bundle",
        "intoto.jsonl",
        "in-toto.jsonl",
    }

    def is_available(self) -> bool:
        return True

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        base = Path(project_path)
        if base.is_file():
            base = base.parent
        provenance_files = [
            path for path in base.rglob("*")
            if path.is_file() and path.name.lower() in self.PROVENANCE_NAMES
        ]
        findings: list[dict[str, Any]] = []
        if not provenance_files:
            findings.append(
                {
                    "id": "PROVENANCE-MISSING",
                    "title": "缺少来源证明或签名元数据",
                    "description": "未发现 SLSA provenance、in-toto attestations 或 cosign bundle。",
                    "severity": "medium",
                    "file_path": "",
                    "source": "provenance-builtin",
                }
            )
            return findings

        for path in provenance_files:
            if path.suffix.lower() == ".json":
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    findings.append(
                        {
                            "id": "PROVENANCE-INVALID",
                            "title": "来源证明 JSON 无法解析",
                            "description": f"{path} 不是合法 JSON，无法用于交付审计。",
                            "severity": "low",
                            "file_path": str(path),
                            "source": "provenance-builtin",
                        }
                    )
                    continue
                if not self._has_subject(data):
                    findings.append(
                        {
                            "id": "PROVENANCE-SUBJECT-MISSING",
                            "title": "来源证明缺少 subject",
                            "description": f"{path} 未包含 subject/材料摘要，无法绑定构建产物。",
                            "severity": "low",
                            "file_path": str(path),
                            "source": "provenance-builtin",
                        }
                    )
        return findings

    @staticmethod
    def _has_subject(data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        if data.get("subject"):
            return True
        predicate = data.get("predicate")
        if isinstance(predicate, dict):
            return bool(predicate.get("subject") or predicate.get("materials"))
        return bool(data.get("materials"))
