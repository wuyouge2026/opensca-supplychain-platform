#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""威胁情报优先级（G-04）：KEV + EPSS → 漏洞修复优先级。

为什么需要：平台风险分此前仅由 CVSS/severity 决定，而「已被在野利用（CISA KEV）」
与「 exploit 预测分（FIRST EPSS）」是 Snyk/Sonatype/Xray 等成熟产品的排序标配。
本模块从 libpack 读取 ``platform/kev.json`` 与 ``platform/epss-top.json``
（由 ``scripts/ops/refresh_libpack.py`` 刷新），为 vulnerability 类 finding 提供
确定性加权和标注，不改变既有评分曲线（只在 0-100 内向上收紧）。

规则（保守、可解释）：
  KEV 命中        → base = max(base, 92)，标注 kev=true
  EPSS ≥ 0.5      → +10
  EPSS ≥ 0.1      → +5
  EPSS ≥ 0.02     → +2
  上限 100；标注 epss 与 percentile 随 extra_data 出报告
"""
from __future__ import annotations

import bisect
import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

KEV_MIN_BASE = 92.0
EPSS_BOOSTS: tuple[tuple[float, float], ...] = ((0.5, 10.0), (0.1, 5.0), (0.02, 2.0))


class ThreatIntel:
    """KEV/EPSS 优先级数据（缺失时全部退化为无标注、不加分）。"""

    def __init__(self, libpack_root: str = ""):
        root = Path(libpack_root or os.getenv("OPENSCA_LIBPACK_ROOT", "") or "")
        self._kev_cves: frozenset[str] = frozenset()
        self._epss_cves: list[str] = []
        self._epss_scores: list[float] = []
        self._epss_percentiles: dict[str, float] = {}
        self._loaded_from = ""
        if root:
            self._load(root)

    # ── 加载 ────────────────────────────────────────────────

    def _load(self, root: Path) -> None:
        kev_path = root / "platform" / "kev.json"
        epss_path = root / "platform" / "epss-top.json"
        try:
            if kev_path.exists():
                data = json.loads(kev_path.read_text(encoding="utf-8"))
                self._kev_cves = frozenset(
                    (e.get("cve") or "").strip().upper()
                    for e in data.get("cves") or []
                    if e.get("cve")
                )
                self._loaded_from += f"kev:{data.get('count', len(self._kev_cves))} "
        except (OSError, ValueError) as exc:
            logger.warning("KEV 库加载失败（忽略，按无 KEV 处理）: %s", exc)
        try:
            if epss_path.exists():
                data = json.loads(epss_path.read_text(encoding="utf-8"))
                rows = [
                    (str(e.get("cve")).strip().upper(),
                     float(e.get("epss") or 0.0),
                     float(e.get("percentile") or 0.0))
                    for e in data.get("scores") or []
                    if e.get("cve")
                ]
                rows.sort()
                self._epss_cves = [c for c, _, _ in rows]
                self._epss_scores = [s for _, s, _ in rows]
                self._epss_percentiles = {c: p for c, _, p in rows}
                self._loaded_from += f"epss:{len(self._epss_cves)}"
        except (OSError, ValueError) as exc:
            logger.warning("EPSS 库加载失败（忽略，按无 EPSS 处理）: %s", exc)

    # ── 查询 ────────────────────────────────────────────────

    @property
    def loaded_from(self) -> str:
        return self._loaded_from

    def is_kev(self, cve: str) -> bool:
        return bool(cve) and cve.strip().upper() in self._kev_cves

    def epss(self, cve: str) -> tuple[float, float] | None:
        """返回 (epss, percentile)；库中无该 CVE 返回 None。"""
        if not cve:
            return None
        key = cve.strip().upper()
        idx = bisect.bisect_left(self._epss_cves, key)
        if idx < len(self._epss_cves) and self._epss_cves[idx] == key:
            return self._epss_scores[idx], self._epss_percentiles.get(key, 0.0)
        return None

    # ── 应用 ────────────────────────────────────────────────

    def apply_priority(self, base: float, cve: str) -> tuple[float, dict[str, Any]]:
        """对单个 vulnerability finding 的基础分应用 KEV/EPSS 优先级。

        Returns:
            (调整后的基础分, 追加到 extra_data 的标注字典)
        """
        tags: dict[str, Any] = {}
        score = float(base)
        if self.is_kev(cve):
            score = max(score, KEV_MIN_BASE)
            tags["kev"] = True
        pair = self.epss(cve)
        if pair is not None:
            epss, percentile = pair
            tags["epss"] = round(epss, 5)
            if percentile:
                tags["epss_percentile"] = round(percentile, 5)
            for threshold, boost in EPSS_BOOSTS:
                if epss >= threshold:
                    score = min(100.0, score + boost)
                    tags["epss_boost"] = boost
                    break
        return (min(100.0, score), tags)

    @staticmethod
    def extract_cve(extra_data: dict[str, Any], rule_id: str = "") -> str:
        """从 finding 提取 CVE 编号（兼容常见键名）。

        实测：OSV/Trivy 引擎发现把 CVE 写在 rule_id（如 "CVE-2021-44228"），
        cn_vuln 规则写在 extra_data.cve_id —— 两处都要覆盖，否则主流洞拿不到优先级。
        """
        for key in ("cve_id", "cve", "vulnerability_id"):
            val = extra_data.get(key)
            if isinstance(val, str) and val.strip().upper().startswith("CVE-"):
                return val.strip().upper()
        rid = (rule_id or "").strip().upper()
        if rid.startswith("CVE-"):
            return rid
        return ""
