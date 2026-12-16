# -*- coding: utf-8 -*-
import json
from pathlib import Path

pages = sorted(Path(r"D:\AI编程项目\供应链\opensca\.nvd_pages").glob("page-*.json"))
total_records = sum(len(json.loads(p.read_text(encoding="utf-8"))) for p in pages)
print(f"pages done: {len(pages)}, records so far: {total_records}")
if pages:
    last = pages[-1].name
    print(f"last page: {last}")
