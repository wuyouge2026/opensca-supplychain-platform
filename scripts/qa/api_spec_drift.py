#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""API 规范 drift 校验（R-18）。

为什么需要：docs/api/opensca-openapi.yaml 是**手工精编**的公开端点子集——
控制器新增/改名端点后规范必然滞后，消费方按规范集成会踩 404。本脚本：

  1. 从 spring-api 源码提取全部类级 @RequestMapping + 方法级 Mapping 路径；
  2. 与 OpenAPI YAML 的 paths 求差集；
  3. 输出 drift 报告（源码有/规范无 = spec-missing；规范有/源码无 = stale）。

用法：python api_spec_drift.py [--spec docs/api/opensca-openapi.yaml]
退出码：有 spec-missing 时为 1（可挂 CI 阻断规范滞后）。
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

SPRING_ROOT = Path(__file__).resolve().parents[2] / "spring-api" / "src" / "main" / "java"

MAPPING_RE = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\b")
REQUEST_MAPPING_RE = re.compile(r"@RequestMapping\((?:[^)]*?value\s*=\s*)?\"([^\"]+)\"")
PATH_VARIABLE_RE = re.compile(r"\{[^}]+\}")


def extract_spring_endpoints(with_tags: bool = False) -> dict[str, set[str]] | dict[str, dict[str, str]]:
    """源码 → {(method, normalized_path)}；with_tags=True 时附 {key: tag}（生成器用）。"""
    endpoints: dict[str, set[str]] = {}
    tags: dict[str, str] = {}
    for java in SPRING_ROOT.rglob("*Controller.java"):
        text = java.read_text(encoding="utf-8", errors="replace")
        tag = java.stem.replace("Controller", "").lower() or "misc"
        class_level = ""
        cm = REQUEST_MAPPING_RE.search(text)
        if cm:
            class_level = cm.group(1)
        for match in MAPPING_RE.finditer(text):
            verb = match.group(1).upper()
            if verb == "REQUEST":
                verb = "GET"  # @RequestMapping 无 method 时按 GET 记（drift 仅为提醒）
            tail = ""
            after = text[match.end(): match.end() + 200]
            tm = re.match(r"\s*(\(([^)]*)\))?", after)
            if tm and tm.group(2):
                vm = re.search(r'"([^"]+)"', tm.group(2))
                if vm and not vm.group(1).startswith("/api"):
                    tail = vm.group(1)
            full = (class_level + tail) or ""
            full = "/" + full.strip("/")
            norm = PATH_VARIABLE_RE.sub("{var}", full)
            endpoints.setdefault(verb, set()).add(norm)
            if with_tags:
                tags[f"{verb} {norm}"] = tag
    return (endpoints, tags) if with_tags else endpoints


def extract_spec_paths(spec_path: Path) -> dict[str, set[str]]:
    """OpenAPI YAML → {(METHOD, path)}。

    实测（首跑抓到自错）：路径键在 ``paths:`` 下缩进 2 格、方法键再深一层 ——
    按 0 格找路径会得到 0 端点的假报告。
    """
    endpoints: dict[str, set[str]] = {}
    in_paths = False
    current_path = ""
    for raw in spec_path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_paths = line.strip() == "paths:"
            current_path = ""
            continue
        if not in_paths:
            continue
        if indent == 2 and line.strip().startswith("/api/"):
            current_path = line.strip().rstrip(":").strip()
            continue
        if current_path and indent > 2:
            verb = line.strip().split(":")[0].strip().lower()
            if verb in ("get", "post", "put", "delete", "patch"):
                endpoints.setdefault(verb.upper(), set()).add(current_path)
    return endpoints


def normalize(p: str) -> str:
    return PATH_VARIABLE_RE.sub("{var}", p)


def main() -> int:
    ap = argparse.ArgumentParser(description="API 规范 drift 校验（R-18）")
    ap.add_argument("--spec", default=str(Path(__file__).resolve().parents[2] / "docs" / "api" / "opensca-openapi.yaml"))
    ap.add_argument("--json", action="store_true", help="输出 JSON（CI 用）")
    args = ap.parse_args()

    spec_path = Path(args.spec)
    spring = extract_spring_endpoints()
    spec = extract_spec_paths(spec_path)

    spec_keys = {(v, normalize(p)) for v, ps in spec.items() for p in ps}
    spring_keys = {(v, normalize(p)) for v, ps in spring.items() for p in ps}
    public = {k for k in spring_keys if k[1].startswith("/api/") and "internal" not in k[1]}

    missing_in_spec = sorted(public - spec_keys)
    stale_in_spec = sorted(spec_keys - spring_keys)

    if args.json:
        print(json.dumps({
            "spring_public_endpoints": len(public),
            "spec_endpoints": len(spec_keys),
            "missing_in_spec": [f"{v} {p}" for v, p in missing_in_spec],
            "stale_in_spec": [f"{v} {p}" for v, p in stale_in_spec],
        }, ensure_ascii=False, indent=1))
    else:
        print(f"[drift] 源码公开端点 {len(public)} ｜ 规范端点 {len(spec_keys)}")
        if missing_in_spec:
            print("spec-missing（源码有、规范无 —— 规范需更新）:")
            for v, p in missing_in_spec:
                print(f"  + {v} {p}")
        if stale_in_spec:
            print("stale（规范有、源码无 —— 规范需清理）:")
            for v, p in stale_in_spec:
                print(f"  - {v} {p}")
        if not missing_in_spec and not stale_in_spec:
            print("[drift] 规范与源码一致")

    return 1 if missing_in_spec else 0


if __name__ == "__main__":
    import json
    sys.exit(main())
