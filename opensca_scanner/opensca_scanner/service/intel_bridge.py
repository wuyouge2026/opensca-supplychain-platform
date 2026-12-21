"""情报采集桥（Phase 3j：供 opensca-go 过渡期调用，替代旧 Celery intel_collect_task / Python /api/intel/collect 入口）。

行为与旧入口一致：
  1. 从共享 scan_results.json 读取历史扫描 findings，提取去重前的组件清单；
  2. 调用 core.intel.intel_collector.run_intel_cycle(scanned_components)；
  3. 结果写入 --out JSON 文件（{"ok": true, "result": {...}} 或 {"ok": false, "error": "..."}）。

stdout/stderr 仅作日志（日志走 stderr），结构化结果只通过 --out 文件返回，避免污染解析。
后续 Go 侧完成采集/匹配算法移植后可移除本桥接。
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path


def _collect_scanned_components() -> list[dict[str, str]]:
    from opensca_scanner.service.db import create_storage

    storage = create_storage()
    scanned_components: list[dict[str, str]] = []
    try:
        scan_results = storage.list_scan_results()
    except Exception:  # noqa: BLE001 - 存储读取失败不阻断采集（与旧任务容错语义一致）
        return scanned_components
    for scan in scan_results or []:
        if not isinstance(scan, dict):
            continue
        findings = scan.get("findings", []) or []
        for f in findings:
            if not isinstance(f, dict):
                continue
            comp = f.get("component", "") or f.get("component_name", "")
            ver = (
                f.get("component_version", "")
                or f.get("version", "")
                or f.get("affectedVersion", "")
            )
            if comp:
                scanned_components.append(
                    {
                        "name": str(comp),
                        "version": str(ver or ""),
                        "project_id": str(scan.get("project_id", "") or ""),
                        "project_name": str(scan.get("project_name", "") or ""),
                        "scan_id": str(scan.get("scan_id", "") or ""),
                    }
                )
    return scanned_components


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSCA intel collect bridge")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    out_path = Path(args.out)
    payload: dict[str, object] = {"ok": False, "error": ""}
    try:
        from opensca_scanner.core.intel.intel_collector import run_intel_cycle

        components = _collect_scanned_components()
        result = run_intel_cycle(components)
        payload = {"ok": True, "result": result}
    except Exception as exc:  # noqa: BLE001 - 失败原因写入结果文件供 Go 侧返回
        payload = {"ok": False, "error": str(exc)}
        print(f"intel_bridge failed: {exc}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
    try:
        out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        print(f"intel_bridge write result failed: {exc}", file=sys.stderr)
        return 1
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
