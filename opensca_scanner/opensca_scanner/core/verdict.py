#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""评价结论判定（G-16）：Pass / Warn / Block，对应 GB/T 43848 第 7 章「评价结论」。

为什么需要：评分（0-100）之外，交付/准出需要**可执行的结论**——CI 门禁、
验收单据都要求「合格 / 预警 / 不合格」的明确判定与依据。判定完全由
severity 计数 + 可配置阈值推导，规则可解释：

  block：≥block_severity 级别的发现数 > block_max（默认任何 critical 即 block）
  warn ：≥warn_severity  级别的发现数 > warn_max （默认任何 high 触发预警）
  pass ：其余

阈值全部可由环境变量覆盖（部署方按验收口径调整），未配置走保守默认。
"""
from __future__ import annotations

import os
from typing import Any

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _env(name: str, default: str) -> str:
    return (os.environ.get(name) or default).strip().lower()


def _count_at_least(counts: dict[str, int], severity: str) -> int:
    """统计 severity 及更严重级别的发现总数。"""
    try:
        idx = _SEVERITY_ORDER.index((severity or "").lower())
    except ValueError:
        return 0
    return sum(int(counts.get(s, 0) or 0) for s in _SEVERITY_ORDER[: idx + 1])


def compute_verdict(severity_counts: dict[str, int], thresholds: dict[str, Any] | None = None) -> dict[str, Any]:
    """由严重级别计数推导评价结论。

    Args:
        severity_counts: {"critical": n, "high": n, "medium": n, "low": n, "info": n}
        thresholds: 覆盖项 {block_severity, block_max, warn_severity, warn_max}
            （缺省读环境变量 OPENSCA_VERDICT_BLOCK_SEVERITY/BLOCK_MAX/WARN_SEVERITY/WARN_MAX）

    Returns:
        {level: pass|warn|block, reason, thresholds, counts}
    """
    th = dict(thresholds or {})
    block_sev = str(th.get("block_severity") or _env("OPENSCA_VERDICT_BLOCK_SEVERITY", "critical"))
    block_max = int(th.get("block_max", _env("OPENSCA_VERDICT_BLOCK_MAX", "0")))
    warn_sev = str(th.get("warn_severity") or _env("OPENSCA_VERDICT_WARN_SEVERITY", "high"))
    warn_max = int(th.get("warn_max", _env("OPENSCA_VERDICT_WARN_MAX", "0")))

    counts = {
        s: int((severity_counts or {}).get(s, 0) or 0) for s in _SEVERITY_ORDER
    }
    block_count = _count_at_least(counts, block_sev)
    warn_count = _count_at_least(counts, warn_sev)

    used = {
        "block_severity": block_sev,
        "block_max": block_max,
        "warn_severity": warn_sev,
        "warn_max": warn_max,
    }

    if block_count > block_max:
        return {
            "level": "block",
            "reason": f"≥{block_severity_label(block_sev)} 发现 {block_count} 条（阈值 >{block_max}）",
            "thresholds": used,
            "counts": counts,
        }
    if warn_count > warn_max:
        return {
            "level": "warn",
            "reason": f"≥{block_severity_label(warn_sev)} 发现 {warn_count} 条（阈值 >{warn_max}），预警放行",
            "thresholds": used,
            "counts": counts,
        }
    return {
        "level": "pass",
        "reason": "各严重级别发现数均在阈值内",
        "thresholds": used,
        "counts": counts,
    }


def block_severity_label(severity: str) -> str:
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
    return labels.get((severity or "").lower(), severity)
