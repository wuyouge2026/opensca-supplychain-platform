"""一次性回填：把 legacy scan_results.json 中的组件写入 intel-components feed。

Phase 3p 后情报采集优先读取 Go 扫描写出的组件 feed；历史扫描结果保留在旧
scan_results.json（旧 api 下线后不再更新）。本脚本用于归档前一次性迁移历史
组件，使情报采集仍可覆盖历史扫描；不修改原始 scan_results.json。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path


def _feed_dir() -> Path:
    explicit = (os.getenv("OPENSCA_INTEL_FEED_DIR") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.getenv("DATA_DIR") or "/app/data").strip() or "/app/data"
    return Path(data_dir) / "intel-components"


def _safe_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (raw or "").strip()).strip(".")
    return (cleaned or "legacy-scan")[:120]


def _load_scans(path: Path) -> list[dict]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    payload = json.loads(raw)
    if isinstance(payload, list):
        return [s for s in payload if isinstance(s, dict)]
    if isinstance(payload, dict):
        for key in ("scan_results", "scans", "items", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return [s for s in value if isinstance(s, dict)]
        return [payload]
    return []


def _components_from_scan(scan: dict) -> list[dict[str, str]]:
    project_id = str(scan.get("project_id", "") or "")
    project_name = str(scan.get("project_name", "") or "")
    scan_id = str(
        scan.get("scan_id")
        or scan.get("business_task_id")
        or scan.get("id")
        or ""
    )
    seen: set[str] = set()
    components: list[dict[str, str]] = []
    findings = scan.get("findings", []) or []
    if not isinstance(findings, list):
        return components
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        comp = str(finding.get("component", "") or finding.get("component_name", "") or "").strip()
        ver = str(
            finding.get("component_version", "")
            or finding.get("version", "")
            or finding.get("affectedVersion", "")
            or ""
        ).strip()
        if not comp:
            continue
        key = comp + "\x00" + ver
        if key in seen:
            continue
        seen.add(key)
        components.append(
            {
                "name": comp,
                "version": ver,
                "project_id": project_id,
                "project_name": project_name,
                "scan_id": scan_id,
            }
        )
    return components


def _write_feed(out_dir: Path, business_task_id: str, scan: dict, components: list[dict[str, str]]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "business_task_id": business_task_id,
        "project_id": str(scan.get("project_id", "") or ""),
        "project_name": str(scan.get("project_name", "") or ""),
        "scanned_at": str(scan.get("created_at", "") or ""),
        "components": components,
    }
    path = out_dir / (_safe_name(business_task_id) + ".json")
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(out_dir), prefix=".backfill-", suffix=".tmp", delete=False
        ) as fh:
            tmp_name = fh.name
            os.chmod(tmp_name, 0o600)
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    finally:
        if tmp_name and os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass
    return path


def backfill(scan_results: Path, out_dir: Path, overwrite: bool = False) -> dict[str, object]:
    scans = _load_scans(scan_results)
    written = 0
    skipped = 0
    components_total = 0
    for index, scan in enumerate(scans, start=1):
        components = _components_from_scan(scan)
        if not components:
            skipped += 1
            continue
        scan_id = str(
            scan.get("scan_id")
            or scan.get("business_task_id")
            or scan.get("id")
            or f"legacy-scan-{index}"
        )
        target = out_dir / (_safe_name(scan_id) + ".json")
        if target.exists() and not overwrite:
            skipped += 1
            continue
        _write_feed(out_dir, scan_id, scan, components)
        written += 1
        components_total += len(components)
    return {
        "scan_results": str(scan_results),
        "out_dir": str(out_dir),
        "scans": len(scans),
        "written": written,
        "skipped": skipped,
        "components": components_total,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backfill legacy scan_results.json into intel-components feed")
    default_scan = (os.getenv("OPENSCA_SCAN_RESULTS_PATH") or "").strip()
    if not default_scan:
        data_dir = (os.getenv("DATA_DIR") or "/app/data").strip() or "/app/data"
        default_scan = str(Path(data_dir) / "scan_results.json")
    parser.add_argument("--scan-results", default=default_scan)
    parser.add_argument("--out-dir", default=str(_feed_dir()))
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    path = Path(args.scan_results)
    if not path.exists():
        print(json.dumps({"ok": True, "written": 0, "skipped": 0, "scans": 0, "message": f"未找到 {path}，无需回填"}, ensure_ascii=False))
        return 0
    try:
        summary = backfill(path, Path(args.out_dir), overwrite=args.overwrite)
        print(json.dumps({"ok": True, **summary}, ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
