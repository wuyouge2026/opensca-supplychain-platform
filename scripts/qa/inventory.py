#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析后端真实路由，产出功能模块清单（供功能测试自动遍历）。

来源（可复核）：
  - Spring: spring-api/src/main/java/**/*Controller.java 的 @RequestMapping/@GetMapping/@PostMapping/...
  - FastAPI: opensca_scanner/opensca_scanner/service/routers/*.py 的 @router.<method> 与 fastapi_app.py 的 include_router(prefix=...)
输出：endpoints.json（机器可读）+ modules-inventory.md（人读）
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

def _find_repo(start: Path) -> Path:
    """定位仓库根（含 web/src 与 spring-api）：先看自身，再看各祖先自身与其下的 opensca/。"""
    for p in [start, *start.parents]:
        for cand in (p, p / "opensca"):
            if (cand / "web" / "src").exists() and (cand / "spring-api").exists():
                return cand
    return start


ROOT = _find_repo(Path(__file__).resolve().parent)  # work/test -> .agents/runs/<id>/work/test -> 供应链
OUT = Path(__file__).resolve().parent

SPRING_SRC = ROOT / "spring-api" / "src" / "main" / "java"
FASTAPI_DIR = ROOT / "opensca_scanner" / "opensca_scanner" / "service"

METHOD_ANN = re.compile(
    r"@(Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*)?[\"']([^\"']*)[\"']")
REQ_ANN = re.compile(
    r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?[\"']([^\"']*)[\"']")
REQ_ANN_METHOD = re.compile(
    r"@RequestMapping\s*\([^)]*method\s*=\s*(?:RequestMethod\.)?(\w+)", re.S)


def spring_endpoints():
    out = []
    for f in sorted(SPRING_SRC.rglob("*Controller.java")):
        text = f.read_text(encoding="utf-8", errors="replace")
        m = REQ_ANN.search(text)
        base = m.group(1) if m else ""
        for ann in METHOD_ANN.finditer(text):
            verb, path = ann.group(1).upper(), ann.group(2)
            line = text[: ann.start()].count("\n") + 1
            full = (base.rstrip("/") + "/" + path.lstrip("/")).rstrip("/") or base
            out.append({
                "stack": "spring", "module": f.stem, "method": verb.upper(),
                "path": full, "source": f"{f.relative_to(ROOT).as_posix()}:{line}",
            })
        for ann in REQ_ANN_METHOD.finditer(text):
            line = text[: ann.start()].count("\n") + 1
            out.append({
                "stack": "spring", "module": f.stem, "method": ann.group(1).upper(),
                "path": base, "source": f"{f.relative_to(ROOT).as_posix()}:{line}",
            })
    return out


ROUTER_ANN = re.compile(
    r"@router\.(get|post|put|delete|patch)\s*\(\s*[\"']([^\"']*)[\"']", re.I)
INCLUDE = re.compile(
    r"include_router\s*\(\s*([\w\.]+)[^)]*?prefix\s*=\s*[\"']([^\"']*)[\"']", re.S)
ROUTER_NAME = re.compile(r"^(\w+)\s*=\s*APIRouter\(", re.M)
PREFIX_IN_DECL = re.compile(r"APIRouter\((.{0,400}?)\)", re.S)
PREFIX_FIELD = re.compile(r"prefix\s*=\s*[\"']([^\"']*)[\"']")


def _decl_prefixes(text: str) -> dict:
    """从 APIRouter(prefix="...") 声明里抽 prefix（容忍多行）。"""
    out = {}
    for m in re.finditer(r"(\w+)\s*=\s*APIRouter\(", text):
        chunk = text[m.end(): m.end() + 400]
        p = PREFIX_FIELD.search(chunk)
        out[m.group(1)] = p.group(1) if p else ""
    return out


def fastapi_live():
    """优先用运行时 /openapi.json（权威）；不可达时回退代码解析。"""
    import urllib.request
    base = os.environ.get("FASTAPI_BASE", "http://127.0.0.1:8000")
    try:
        with urllib.request.urlopen(base + "/openapi.json", timeout=20) as r:
            spec = json.loads(r.read().decode("utf-8"))
        eps = []
        for path, ops in spec.get("paths", {}).items():
            for verb, meta in ops.items():
                if verb.lower() not in ("get", "post", "put", "delete", "patch"):
                    continue
                eps.append({
                    "stack": "fastapi", "method": verb.upper(), "path": path,
                    "module": (meta.get("tags") or ["untagged"])[0],
                    "summary": meta.get("summary", ""),
                    "source": "live:/openapi.json",
                })
        if eps:
            return eps, "live:/openapi.json"
    except Exception as exc:  # noqa: BLE001
        print(f"[inventory] live openapi 不可达({exc})，回退代码解析")
    return fastapi_endpoints(), "code:routers/*.py"


def fastapi_endpoints():
    app_prefix = ""
    app = FASTAPI_DIR / "fastapi_app.py"
    if app.exists():
        decls = _decl_prefixes(app.read_text(encoding="utf-8", errors="replace"))
        app_prefix = decls.get("_api_router", "") or decls.get("api_router", "")
    out = []
    for f in sorted((FASTAPI_DIR / "routers").glob("*.py")):
        text = f.read_text(encoding="utf-8", errors="replace")
        pref = next(iter(_decl_prefixes(text).values()), "")
        for ann in ROUTER_ANN.finditer(text):
            line = text[: ann.start()].count("\n") + 1
            sub = ann.group(2)
            path = (app_prefix + pref).rstrip("/") + ("/" + sub.lstrip("/") if sub else "")
            out.append({
                "stack": "fastapi", "module": f.stem, "method": ann.group(1).upper(),
                "path": path, "source": f"{f.relative_to(ROOT).as_posix()}:{line}",
            })
    return out


def main():
    fast_eps, fast_src = fastapi_live()
    code_module = {e["path"]: e["module"] for e in fastapi_endpoints()}
    for e in fast_eps:
        if e.get("module") in ("untagged", "", None) and e["path"] in code_module:
            e["module"] = code_module[e["path"]]
    eps = spring_endpoints() + fast_eps
    seen, uniq = set(), []
    for e in eps:
        key = (e["stack"], e["method"], e["path"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(e)
    uniq.sort(key=lambda e: (e["module"], e["method"], e["path"]))

    by_module = {}
    for e in uniq:
        by_module.setdefault(e["module"], []).append(e)

    (OUT / "endpoints.json").write_text(
        json.dumps(uniq, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# 功能模块清单（后端真实路由，机器解析）",
        "",
        f"- 解析来源：`spring-api/src/main/java/**/*Controller.java`（代码解析）+ "
        f"FastAPI 清单来源 `{fast_src}`",
        f"- 模块数：**{len(by_module)}**，去重端点数：**{len(uniq)}**"
        f"（Spring {sum(1 for e in uniq if e['stack']=='spring')} / "
        f"FastAPI {sum(1 for e in uniq if e['stack']=='fastapi')}）",
        "",
        "| 模块 | 栈 | 端点数 | 读写 | 代表路径 | 来源 |",
        "|---|---|---|---|---|---|",
    ]
    for mod, items in sorted(by_module.items()):
        writes = sum(1 for e in items if e["method"] != "GET")
        sample = items[0]["path"]
        lines.append(f"| {mod} | {items[0]['stack']} | {len(items)} | "
                     f"GET {len(items)-writes} / 写 {writes} | `{sample}` | `{items[0]['source']}` |")
    (OUT / "modules-inventory.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"modules={len(by_module)} endpoints={len(uniq)}")
    for mod, items in sorted(by_module.items()):
        print(f"  {mod:<38} {len(items):>3}  {items[0]['path']}")


if __name__ == "__main__":
    main()


