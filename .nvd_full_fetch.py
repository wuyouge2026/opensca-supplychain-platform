# -*- coding: utf-8 -*-
"""全量 NVD 拉取（可恢复）：逐页抓取，页与页之间 6.5s，429 等窗口重试，
每页追加写 .nvd_pages/*.json，最后合并去重成 .nvd_cnvuln_full.json。"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, r"D:\AI编程项目\供应链\opensca\opensca_scanner")
from opensca_scanner.core.intel.libpack_refresh import map_nvd_cves  # noqa: E402

from urllib import request as _rq

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
DELAY = 6.5
ROOT = Path(r"D:\AI编程项目\供应链\opensca")
PAGES_DIR = ROOT / ".nvd_pages"
PAGES_DIR.mkdir(exist_ok=True)


def fetch_page(start: int) -> dict:
    url = f"{BASE}?resultsPerPage={PAGE}&startIndex={start}"
    last = None
    for attempt in range(1, 6):
        try:
            req = _rq.Request(url, headers={"User-Agent": "opensca-libpack-refresh/1.0"})
            with _rq.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            last = exc
            wait = 32.0 if "429" in str(exc) else 3.0 * attempt
            print(f"[page {start}] attempt {attempt} failed: {exc}; sleep {wait}s", flush=True)
            time.sleep(wait)
    raise last if last else RuntimeError("http failed")


def main() -> None:
    t0 = time.time()
    start = 0
    all_records: dict[str, dict] = {}
    total = None
    while True:
        payload = fetch_page(start)
        total = int(payload.get("totalResults") or 0)
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            print(f"[page {start}] empty page, stop", flush=True)
            break
        recs = map_nvd_cves(payload)
        for r in recs:
            all_records.setdefault(r["cve_id"], r)
        (PAGES_DIR / f"page-{start:08d}.json").write_text(
            json.dumps(recs, ensure_ascii=False), encoding="utf-8")
        print(
            f"[page {start}] got {len(recs)} (raw {len(vulns)}) total={total} "
            f"unique={len(all_records)} elapsed={time.time()-t0:.0f}s",
            flush=True,
        )
        start += PAGE
        if start >= total:
            break
        time.sleep(DELAY)
    out = ROOT / ".nvd_cnvuln_full.json"
    out.write_text(json.dumps(list(all_records.values()), ensure_ascii=False), encoding="utf-8")
    print(f"DONE {len(all_records)} unique records in {time.time()-t0:.0f}s -> {out}", flush=True)


if __name__ == "__main__":
    main()
