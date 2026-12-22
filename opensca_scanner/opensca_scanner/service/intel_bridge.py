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
import contextlib
import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path


def _feed_dir() -> Path:
    explicit = (os.getenv("OPENSCA_INTEL_FEED_DIR") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.getenv("DATA_DIR") or "/app/data").strip() or "/app/data"
    return Path(data_dir) / "intel-components"


def _feed_cache_path(feed_dir: Path) -> Path:
    explicit = (os.getenv("OPENSCA_INTEL_FEED_CACHE_FILE") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.getenv("DATA_DIR") or feed_dir.parent.as_posix() or "/app/data").strip() or "/app/data"
    return Path(data_dir) / "intel-feed-cache.json"


def _load_feed_cache(path: Path) -> dict[str, dict]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 缓存缺失/损坏时重建
        return {}
    files = raw.get("files") if isinstance(raw, dict) else None
    if not isinstance(files, dict):
        return {}
    return {str(k): v for k, v in files.items() if isinstance(v, dict)}


def _save_feed_cache(path: Path, files: dict[str, dict]) -> None:
    tmp_name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(path.parent), prefix=".intel-cache-", suffix=".tmp", delete=False
        ) as fh:
            tmp_name = fh.name
            os.chmod(tmp_name, 0o600)
            json.dump({"version": 1, "files": files}, fh, ensure_ascii=False)
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except Exception as exc:  # noqa: BLE001 - 缓存写失败不影响采集
        print(f"intel_bridge: 写入 feed 缓存失败: {exc}", file=sys.stderr)
    finally:
        if tmp_name and os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def _parse_feed_file(path: Path) -> list[dict[str, str]] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - 单个损坏文件不阻断其余
        print(f"intel_bridge: 跳过损坏的 feed {path.name}: {exc}", file=sys.stderr)
        return None
    entries = payload.get("components") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        return None
    default_project_id = str(payload.get("project_id", "") or "")
    default_project_name = str(payload.get("project_name", "") or "")
    default_scan_id = str(payload.get("business_task_id", "") or "")
    out: list[dict[str, str]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "") or "").strip()
        if not name:
            continue
        out.append(
            {
                "name": name,
                "version": str(item.get("version", "") or ""),
                "project_id": str(item.get("project_id", default_project_id) or ""),
                "project_name": str(item.get("project_name", default_project_name) or ""),
                "scan_id": str(item.get("scan_id", default_scan_id) or ""),
            }
        )
    return out


@contextlib.contextmanager
def _feed_cache_file_lock(path: Path, timeout: float = 3.0):
    lock_dir = Path(str(path) + ".lock")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    deadline = time.time() + timeout
    while True:
        try:
            os.mkdir(lock_dir)
            break
        except FileExistsError:
            try:
                if time.time() - lock_dir.stat().st_mtime > 15:
                    os.rmdir(lock_dir)
                    continue
            except OSError:
                pass
            if time.time() > deadline:
                raise RuntimeError("获取 intel feed 缓存写锁超时")
            time.sleep(0.02)
    try:
        yield
    finally:
        try:
            os.rmdir(lock_dir)
        except OSError:
            pass


def _collect_from_feeds() -> list[dict[str, str]]:
    """并发安全地增量读取 feed 目录（缓存读写在目录锁内完成）。"""
    feed_dir = _feed_dir()
    if not feed_dir.is_dir():
        return []
    cache_path = _feed_cache_path(feed_dir)
    with _feed_cache_file_lock(cache_path):
        return _collect_from_feeds_unlocked()


def _collect_from_feeds_unlocked() -> list[dict[str, str]]:
    """Phase 3p/4：增量读取 Go 扫描写出的组件 feed（按 mtime/size 缓存，未变文件不重解析）。"""
    feed_dir = _feed_dir()
    if not feed_dir.is_dir():
        return []
    cache_path = _feed_cache_path(feed_dir)
    old_cache = _load_feed_cache(cache_path)
    new_cache: dict[str, dict] = {}
    components: list[dict[str, str]] = []
    changed = False
    for path in sorted(feed_dir.glob("*.json")):
        try:
            st = path.stat()
        except OSError:
            continue
        sig = [st.st_mtime_ns, st.st_size]
        cached = old_cache.get(path.name)
        if cached and cached.get("sig") == sig and isinstance(cached.get("components"), list):
            parsed = cached["components"]
        else:
            parsed = _parse_feed_file(path)
            if parsed is None:
                continue
            changed = True
        new_cache[path.name] = {"sig": sig, "components": parsed}
        components.extend(parsed)
    if set(old_cache.keys()) != set(new_cache.keys()):
        changed = True
    if changed or not cache_path.exists():
        _save_feed_cache(cache_path, new_cache)
    return components


def _collect_scanned_components() -> list[dict[str, str]]:
    # 首选 Go 扫描写出的共享 feed；仅当 feed 为空时回退 legacy scan_results.json（兼容历史扫描）。
    fed_components = _collect_from_feeds()
    if fed_components:
        return fed_components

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
