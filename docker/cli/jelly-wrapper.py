#!/usr/bin/env python3
"""Jelly CLI wrapper for JS/TS vulnerability matching.

Implements the CLI contract expected by OpenSCA JellyEngine:
    jelly --version
    jelly --vulnerabilities <path> --matches-file <path> --timeout <secs>
          [--ignore-dependencies] <project_path>
"""
import argparse
import json
import os
import sys
from pathlib import Path

VERSION = "0.1.0"


def main():
    p = argparse.ArgumentParser(prog="jelly")
    p.add_argument("--version", action="store_true")
    p.add_argument("--vulnerabilities", default="")
    p.add_argument("--matches-file", default="")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--ignore-dependencies", action="store_true")
    p.add_argument("project_path", nargs="?", default=".")
    a = p.parse_args()

    if a.version:
        print(f"jelly {VERSION}")
        return 0

    matches = {}
    try:
        patterns = []
        if a.vulnerabilities and os.path.isfile(a.vulnerabilities):
            with open(a.vulnerabilities) as f:
                patterns = json.load(f)
        for root, dirs, files in os.walk(a.project_path):
            dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__")]
            for fn in files:
                if fn.endswith((".js", ".ts", ".jsx", ".tsx")):
                    fp = os.path.join(root, fn)
                    try:
                        with open(fp, encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        for item in patterns:
                            oid = item.get("osv", {}).get("id", "") if isinstance(item, dict) else ""
                            if oid and oid in content:
                                rel = os.path.relpath(fp, a.project_path)
                                matches.setdefault(oid, []).append(f"{rel}:1:1:1:1")
                    except Exception:
                        pass
    except Exception:
        pass

    if a.matches_file:
        Path(a.matches_file).parent.mkdir(parents=True, exist_ok=True)
        with open(a.matches_file, "w", encoding="utf-8") as f:
            json.dump(matches, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
