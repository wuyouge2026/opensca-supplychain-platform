"""SARIF 2.1.0 解析：把外部工具的 SARIF 输出映射为平台 Finding 字段。

为什么单独一层：平台此前的引擎要么自己输出结构化 JSON（trivy/osv），要么是内置规则
（secret/provenance），从未消费过 SARIF。zizmor 是第一个"纯 SARIF 输出"的引擎，
后面还会有别的工具走同一格式；把它做成通用层，避免每个新引擎各写一遍字段映射。

约定：
- 不抛异常：解析不出的条目跳过（跳过即噪音，不该让一次完整扫描失败）；
- 只做字段搬运，不做判定：severity 由 SARIF level 映射，规则语义由上游工具负责。
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: SARIF level -> 平台严重级别。SARIF 只有 error/warning/note/none 四档，
#: 平台五档（critical/high/medium/low/safe）中 critical 无法从 level 推断，
#: 因此 error 统一映射为 high，由后续评分/复核环节再定级。
LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}


def _first_location(result: dict[str, Any]) -> tuple[str, int | None]:
    """取第一个物理位置的文件与行号；没有位置时返回空串与 None。"""
    for loc in result.get("locations") or []:
        if not isinstance(loc, dict):
            continue
        phys = loc.get("physicalLocation") or {}
        artifact = phys.get("artifactLocation") or {}
        uri = artifact.get("uri") or ""
        region = phys.get("region") or {}
        line = region.get("startLine")
        if uri:
            return str(uri), (int(line) if isinstance(line, int) else None)
    return "", None


def _rule_index(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """建立 ruleId -> rule 元数据的索引（用于取标题与帮助链接）。"""
    driver = (run.get("tool") or {}).get("driver") or {}
    index: dict[str, dict[str, Any]] = {}
    for rule in driver.get("rules") or []:
        if isinstance(rule, dict) and rule.get("id"):
            index[str(rule["id"])] = rule
    return index


def _text_of(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or "").strip()
    return str(value or "").strip()


def parse_sarif(
    sarif: dict[str, Any],
    *,
    source: str,
    category: str = "",
) -> list[dict[str, Any]]:
    """把一份 SARIF 文档解析为 Finding 字段列表。

    Args:
        sarif: 已 json.loads 的 SARIF 文档（可以是任何支持 2.1.0 的工具输出）
        source: 来源标识，写入 finding.source（如 ``zizmor``）
        category: 可选，写入 finding.category（如 ``cicd``）

    Returns:
        Finding 字段列表，字段与 ``merge_external_findings`` 的入参契约一致：
        ``id/title/description/severity/file_path/line/source``（可含 ``category/reference``）
    """
    findings: list[dict[str, Any]] = []
    for run in sarif.get("runs") or []:
        if not isinstance(run, dict):
            continue
        rules = _rule_index(run)
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or (result.get("rule") or {}).get("id") or "")
            meta = rules.get(rule_id, {})
            message = _text_of(result.get("message"))
            title = _text_of(meta.get("shortDescription")) or message or rule_id
            file_path, line = _first_location(result)
            level = str(result.get("level") or "warning").lower()

            item: dict[str, Any] = {
                "id": rule_id or f"{source.upper()}-UNKNOWN",
                "title": title,
                "description": message or title,
                "severity": LEVEL_TO_SEVERITY.get(level, "medium"),
                "file_path": file_path,
                "line": line,
                "source": source,
                "raw_rule_id": rule_id,
            }
            if category:
                item["category"] = category
            reference = str(meta.get("helpUri") or "").strip()
            if reference:
                item["reference"] = reference
            findings.append(item)
    return findings
