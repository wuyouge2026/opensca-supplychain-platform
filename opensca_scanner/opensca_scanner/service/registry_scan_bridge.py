"""私有仓库扫描桥（Phase 3l：供 opensca-go 定时/命令调用，替代旧 Celery scan_registries_task）。

与旧任务同口径：get_registry_configs_for_celery() -> private_registry.scan_registry()
-> registry_firewall.evaluate_admission()；结果写 --out JSON 文件。
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import logging
import os
import sys
import tempfile
import time
import traceback
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _history_path() -> Path:
    explicit = (os.getenv("OPENSCA_REGISTRY_HISTORY_FILE") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.getenv("DATA_DIR") or "/app/data").strip() or "/app/data"
    return Path(data_dir) / "registry_scan_history.json"


@contextlib.contextmanager
def _history_file_lock(path: Path, timeout: float = 3.0):
    lock_dir = Path(str(path) + ".lock")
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
                raise RuntimeError("获取私有仓库历史写锁超时")
            time.sleep(0.02)
    try:
        yield
    finally:
        try:
            os.rmdir(lock_dir)
        except OSError:
            pass


def _append_history(entry: dict[str, Any]) -> None:
    """持久化扫描历史（与 Go /api/registries/{id}/history 共享文件）。"""
    path = _history_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _history_file_lock(path):
            entries: list[dict[str, Any]] = []
            if path.exists():
                raw = path.read_text(encoding="utf-8").strip()
                if raw:
                    payload = json.loads(raw)
                    if isinstance(payload, dict) and isinstance(payload.get("entries"), list):
                        entries = [e for e in payload["entries"] if isinstance(e, dict)]
            entries.append(entry)
            if len(entries) > 500:
                entries = entries[-500:]
            tmp_name = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=str(path.parent),
                    prefix=".registry_history-",
                    suffix=".tmp",
                    delete=False,
                ) as fh:
                    tmp_name = fh.name
                    os.chmod(tmp_name, 0o600)
                    json.dump({"version": 1, "entries": entries}, fh, ensure_ascii=False, indent=2)
                os.replace(tmp_name, path)
                os.chmod(path, 0o600)
            finally:
                if tmp_name and os.path.exists(tmp_name):
                    try:
                        os.remove(tmp_name)
                    except OSError:
                        pass
    except Exception as exc:  # noqa: BLE001 - 历史写入失败不阻断扫描
        print(f"registry_scan_bridge write history failed: {exc}", file=sys.stderr)


def _load_configs(config_id: str | None = None) -> list[dict[str, Any]]:
    from opensca_scanner.service.registry import _load_registry_configs

    configs = _load_registry_configs()
    if config_id:
        cfg = configs.get(config_id)
        if not cfg:
            raise ValueError(f"仓库配置不存在: {config_id}")
        return [cfg]
    return [cfg for _, cfg in sorted(configs.items()) if cfg.get("enabled", True)]


def _record_history(config_id: str, scanned_at: str, components_found: int, new_components: int, status: str, error: str = "") -> None:
    entry: dict[str, Any] = {
        "scan_id": uuid.uuid4().hex[:8],
        "config_id": config_id,
        "scanned_at": scanned_at or datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "components_found": components_found,
        "new_components": new_components,
        "status": status,
    }
    if error:
        entry["error"] = error
    _append_history(entry)


def run_scan(config_id: str | None = None) -> list[dict]:
    configs = _load_configs(config_id)
    results: list[dict] = []
    for cfg in configs:
        try:
            from opensca_scanner.core.engines.private_registry import scan_registry

            result = scan_registry(
                registry_type=cfg["registry_type"],
                url=cfg["url"],
                username=cfg.get("username", ""),
                password=cfg.get("password", ""),
                token=cfg.get("token", ""),
                repository=cfg.get("repository", ""),
                registry_id=cfg.get("id", ""),
            )
            from opensca_scanner.core import runtime_mode
            from opensca_scanner.core.engines.registry_firewall import evaluate_admission

            admission = evaluate_admission(
                result.get("components") or [],
                libpack_root=str(runtime_mode.libpack_root() or ""),
            )
            denied = [d for d in admission["decisions"] if d["decision"] == "deny"]
            if denied:
                logger.warning(
                    "仓库防火墙拦截 %d 个组件（registry=%s）: %s",
                    len(denied),
                    cfg.get("id"),
                    ", ".join(f"{d['name']}@{d['version']}({d['rule']})" for d in denied[:5]),
                )
            results.append(
                {
                    "config_id": cfg.get("id"),
                    "status": "ok",
                    "components": result.get("new_components", 0),
                    "components_found": result.get("components_found", 0),
                    "new_components": result.get("new_components", 0),
                    "total_scanned": result.get("total_scanned", 0),
                    "scanned_at": result.get("scanned_at", ""),
                    "admission": admission["summary"],
                    "denied": [
                        {"name": d["name"], "version": d["version"], "rule": d["rule"]}
                        for d in denied[:50]
                    ],
                }
            )
            _record_history(
                cfg.get("id", ""),
                result.get("scanned_at", ""),
                int(result.get("components_found", 0) or 0),
                int(result.get("new_components", 0) or 0),
                "completed",
            )
        except Exception as exc:  # noqa: BLE001 - 单仓库失败不阻断其余
            results.append({"config_id": cfg.get("id"), "status": "error", "error": str(exc)})
            _record_history(
                cfg.get("id", ""),
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                0,
                0,
                "error",
                str(exc),
            )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSCA registry scan bridge")
    parser.add_argument("--out", required=True)
    parser.add_argument("--config-id", default="", help="仅扫描指定仓库配置（手动扫描）")
    args = parser.parse_args(argv)
    out_path = Path(args.out)
    payload: dict[str, object]
    try:
        # 桥接进程不提供 HTTP 鉴权：避免 service.registry 导入 auth 时因缺 JWT 密钥 fail-fast
        os.environ.setdefault("OPENSCA_REQUIRE_AUTH", "false")
        results = run_scan(args.config_id or None)
        payload = {"ok": True, "result": results}
    except Exception as exc:  # noqa: BLE001
        payload = {"ok": False, "error": str(exc)}
        print(f"registry_scan_bridge failed: {exc}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
    try:
        out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        print(f"registry_scan_bridge write result failed: {exc}", file=sys.stderr)
        return 1
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
