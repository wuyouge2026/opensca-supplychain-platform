#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""typosquatting / 依赖混淆信号检测（G-11）。

为什么需要：Socket/Endor 的核心信号之一。平台已有 malicious_packages 库（含
type=typosquatting 条目 + 仿冒名），本模块补齐**主动发现**侧：

  信号 A  名称相似度：组件名与已知热门/官方包名的编辑距离 ≤ max_distance
          且不是目标本身 → 可疑仿冒（典型如 tensrflwo ↔ tensorflow）
  信号 B  恶意库直配：组件名与 libpack malicious_packages（任意 type）直接命中
  信号 C  安装脚本：npm package.json 含 preinstall/install/postinstall 且指向
          远程脚本或 curl/wget —— 供应链投递的常见载体

热门包名单内置 Top 常用包（离线可用），libpack 的 typosquatting 条目优先。
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

# 内置热门包（跨生态，用于离线相似度基线；libpack 的 typosquatting 目标优先）
POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "pypi": ("tensorflow", "torch", "requests", "numpy", "pandas", "django", "flask",
             "scipy", "boto3", "cryptography", "setuptools", "urllib3", "fastapi"),
    "npm": ("lodash", "express", "react", "axios", "webpack", "typescript", "chalk",
            "commander", "request", "debug", "jquery", "moment", "vue"),
    "maven": ("log4j-core", "guava", "jackson-databind", "spring-core", "commons-lang3"),
    "golang": ("gorilla/mux", "go-sql-driver/mysql", "gin-gonic/gin"),
}

_REMOTE_HINT = re.compile(r"(curl|wget|https?://|iwr|Invoke-WebRequest)", re.IGNORECASE)


def levenshtein(a: str, b: str, cap: int = 4) -> int:
    """编辑距离（带提前剪枝；返回值 > cap 时结果仅供「> cap」判断）。"""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur.append(v)
            row_min = min(row_min, v)
        if row_min > cap:
            return cap + 1
        prev = cur
    return prev[-1]


@lru_cache(maxsize=4)
def _load_libpack_targets(libpack_root: str) -> dict[str, dict[str, str]]:
    """从 libpack malicious_packages 提取 {生态: {包名: 目标官方包}}。

    实测教训：库文件 9.8MB（30000 条），逐组件调用若无缓存，扫描和自检脚本都会
    因反复解析 JSON 而超时 —— 必须按根目录缓存。
    """
    out: dict[str, dict[str, str]] = {}
    if not libpack_root:
        return out
    path = Path(libpack_root) / "platform" / "malicious_packages.json"
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        if (row.get("type") or "") != "typosquatting":
            continue
        eco = (row.get("language") or row.get("source") or "").lower()
        name = (row.get("name") or row.get("product") or "").strip()
        target = (row.get("target") or "").strip()
        if name and target:
            out.setdefault(eco, {})[name.lower()] = target
    return out


def check_name(name: str, ecosystem: str, libpack_root: str = "",
               max_distance: int = 2) -> dict[str, Any] | None:
    """信号 A/B：单组件名检测。命中返回证据 dict，未命中返回 None。"""
    n = (name or "").strip().lower()
    if not n:
        return None
    eco = (ecosystem or "").strip().lower()
    # 信号 B：恶意库直配（libpack typosquatting 条目）
    targets = _load_libpack_targets(libpack_root).get(eco, {})
    if n in targets:
        return {
            "signal": "malicious-db",
            "similar_to": targets[n],
            "distance": 0,
            "severity": "critical",
            "reason": f"组件名命中恶意包库的仿冒条目（仿冒目标 {targets[n]}）",
        }
    # 信号 A：与热门包的相似度
    popular = POPULAR_PACKAGES.get(eco, ())
    for cand in popular:
        if n == cand.lower():
            return None
        dist = levenshtein(n, cand.lower(), cap=max_distance)
        if dist <= max_distance:
            return {
                "signal": "name-similarity",
                "similar_to": cand,
                "distance": dist,
                "severity": "high" if dist <= 1 else "medium",
                "reason": f"组件名与热门包 {cand} 的编辑距离为 {dist}（≤{max_distance}），存在仿冒/混淆风险",
            }
    return None


def check_install_scripts(package_json: dict[str, Any]) -> dict[str, Any] | None:
    """信号 C：npm package.json 安装脚本检测（远程下载/执行）。"""
    scripts = (package_json or {}).get("scripts") or {}
    hooks = ("preinstall", "install", "postinstall")
    for hook in hooks:
        cmd = str(scripts.get(hook) or "")
        if cmd and _REMOTE_HINT.search(cmd):
            return {
                "signal": "install-script",
                "hook": hook,
                "command": cmd[:200],
                "severity": "high",
                "reason": f"npm {hook} 脚本包含远程下载/执行（{cmd[:80]}…），是供应链投递的常见载体",
            }
    return None
