#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenAPI 规范生成器（R-18）：源码 → 全端点骨架 + 保留人工精编块。

为什么是"生成 + 保留"而不是"纯手工"或"纯生成"：
  - 纯手工（现状）：127 个公开端点只覆盖 8 个，drift 不可收敛（实测）；
  - 纯生成：注解里没有 schema 细节，生成的规范空洞；
  - 折中：路径/方法/标签由源码生成（保证不遗漏），已有精编块（含 requestBody/
    schema 的 8 个核心端点）原样保留。

运行在 venv（依赖 pyyaml，主应用既有依赖）。
用法：python generate_openapi.py   # 生成 docs/api/opensca-openapi.yaml
之后跑 api_spec_drift.py 应为 0 missing（可挂 CI）。
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from api_spec_drift import extract_spring_endpoints  # noqa: E402

SPEC = Path(__file__).resolve().parents[2] / "docs" / "api" / "opensca-openapi.yaml"

# 判定"精编块"的信号：块内含 requestBody / components 引用 / parameters 的视为人工维护
_CURATED_MARKERS = ("requestBody", "$ref", "parameters")


def load_old(spec: Path) -> dict:
    if not spec.exists():
        return {}
    return yaml.safe_load(spec.read_text(encoding="utf-8")) or {}


def main() -> int:
    endpoints, tags = extract_spring_endpoints(with_tags=True)
    old = load_old(SPEC)
    old_paths = old.get("paths") or {}

    new_paths: dict = {}
    reused = generated = 0
    flat = sorted(((verb, p) for verb, ps in endpoints.items() for p in ps),
                  key=lambda kv: (kv[1], kv[0]))
    for (verb, path) in flat:
        key = f"{verb.lower()} {path}"
        old_block = (old_paths.get(path) or {}).get(verb.lower())
        if isinstance(old_block, dict) and any(
            marker in str(old_block) for marker in _CURATED_MARKERS
        ):
            block = old_block                      # 保留人工精编
            reused += 1
        else:
            tag = tags.get(key, "misc")
            block = {
                "tags": [tag],
                "summary": "TODO: 补充说明（生成骨架）",
                "responses": {"200": {"description": "OK"}},
            }
            generated += 1
        entry = new_paths.setdefault(path, {})
        entry[verb.lower()] = block

    spec = {
        "openapi": "3.0.3",
        "info": {
            "title": "OpenSCA Supply Chain Assessment Platform API",
            "version": "1.0",
            "description": (
                "由 generate_openapi.py 从源码生成（全端点骨架）；"
                "带 requestBody/$ref 的块为人工精编，改动会被生成器保留。"
                "生成后运行 api_spec_drift.py 校验。"
            ),
        },
        "servers": [{"url": "{base}", "variables": {"base": {"default": "http://127.0.0.1:8080"}}}],
        "security": [{"bearerAuth": []}],
        "paths": new_paths,
        "components": old.get("components") or {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
        },
    }

    SPEC.write_text(
        yaml.dump(spec, allow_unicode=True, sort_keys=False, width=110),
        encoding="utf-8",
    )
    print(f"[openapi] 生成端点 {len(new_paths)} 个（精编保留 {reused} / 骨架生成 {generated}）")
    print(f"[openapi] -> {SPEC}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
