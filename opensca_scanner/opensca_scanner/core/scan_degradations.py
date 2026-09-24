"""扫描降级记录：把「某个引擎没能给出结果」这类静默失败显式化。

背景（2026-09-24 全量测试缺陷 D9）：Java 项目依赖解析依赖公网 Maven，被上游限流（HTTP 429）时
Trivy 返回空结果，扫描仍标记 COMPLETED，报告里完全看不出依赖清单是缺失的——用户会以为
「扫到了、没问题」。本模块提供进程内降级收集器：引擎在失败点记录，扫描结束时随
``detector_status`` 一起上报（回调 summary / result.json / 报告），前端与报告即可展示不完整提示。
"""

from __future__ import annotations

import threading
from typing import Any

_LOCK = threading.Lock()
_ITEMS: list[dict[str, Any]] = []


def record(engine: str, reason: str, detail: str = "", severity: str = "warning") -> None:
    """记录一条降级项（同一 engine+reason 去重，避免刷屏）。

    Args:
        engine: 引擎名（如 ``trivy``）。
        reason: 面向用户的原因短句（会随报告出给用户，避免纯技术堆栈）。
        detail: 原始错误片段（截断保存，便于排障）。
        severity: ``warning`` 表示结果可能不完整但仍可用；``error`` 表示该引擎结果不可用。
    """
    key = (engine, reason)
    with _LOCK:
        for item in _ITEMS:
            if (item["engine"], item["reason"]) == key:
                return
        _ITEMS.append({
            "engine": engine,
            "reason": reason,
            "detail": (detail or "")[:300],
            "severity": severity,
        })


def snapshot() -> list[dict[str, Any]]:
    """返回当前降级项副本（供报告构造时读取）。"""
    with _LOCK:
        return [dict(item) for item in _ITEMS]


def reset() -> None:
    """清空记录（测试与单次扫描复用进程时使用）。"""
    with _LOCK:
        _ITEMS.clear()
