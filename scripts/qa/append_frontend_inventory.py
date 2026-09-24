#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把前端路由与页面清单追加到 modules-inventory.md（来源 App.jsx 行号）。"""
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
def _find_repo(start: Path) -> Path:
    """定位仓库根（含 web/src 与 spring-api）：先看自身，再看各祖先自身与其下的 opensca/。"""
    for p in [start, *start.parents]:
        for cand in (p, p / "opensca"):
            if (cand / "web" / "src").exists() and (cand / "spring-api").exists():
                return cand
    return start


REPO = _find_repo(HERE)
APP = REPO / "web" / "src" / "App.jsx"
text = APP.read_text(encoding="utf-8", errors="replace")
routes = []
for m in re.finditer(r'<Route\s+path="([^"]+)"\s+element=\{([^}]*)\}', text):
    line = text[: m.start()].count("\n") + 1
    el = m.group(2)
    comp = re.search(r"<(\w+)", el)
    routes.append((line, m.group(1), comp.group(1) if comp else el.strip()))

pages_dir = REPO / "web" / "src" / "pages"
pages = sorted(p.name for p in pages_dir.glob("*.jsx")) if pages_dir.exists() else []

extra = [
    "",
    "## 前端路由与页面（来源：`web/src/App.jsx`）",
    "",
    f"- 路由条数：**{len(routes)}**；`web/src/pages/*.jsx` 页面组件：**{len(pages)}**",
    "",
    "| 路由 | 页面组件 | 来源 |",
    "|---|---|---|",
]
for line, path, comp in routes:
    extra.append(f"| `{path}` | {comp} | `web/src/App.jsx:{line}` |")
extra += ["", "## 前端页面组件清单（`web/src/pages/`）", "",
          "、".join(f"`{p}`" for p in pages), ""]

with (HERE / "modules-inventory.md").open("a", encoding="utf-8") as fh:
    fh.write("\n".join(extra) + "\n")
print(f"routes={len(routes)} pages={len(pages)}")


