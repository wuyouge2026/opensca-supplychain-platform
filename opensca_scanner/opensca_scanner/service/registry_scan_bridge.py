"""私有仓库扫描桥（Phase 3l：供 opensca-go 定时/命令调用，替代旧 Celery scan_registries_task）。

与旧任务同口径：get_registry_configs_for_celery() -> private_registry.scan_registry()
-> registry_firewall.evaluate_admission()；结果写 --out JSON 文件。
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import traceback
from pathlib import Path

logger = logging.getLogger(__name__)


def run_scan() -> list[dict]:
    from opensca_scanner.service.registry import get_registry_configs_for_celery

    configs = get_registry_configs_for_celery()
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
                    "admission": admission["summary"],
                    "denied": [
                        {"name": d["name"], "version": d["version"], "rule": d["rule"]}
                        for d in denied[:50]
                    ],
                }
            )
        except Exception as exc:  # noqa: BLE001 - 单仓库失败不阻断其余
            results.append({"config_id": cfg.get("id"), "status": "error", "error": str(exc)})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSCA registry scan bridge")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    out_path = Path(args.out)
    payload: dict[str, object]
    try:
        # 桥接进程不提供 HTTP 鉴权：避免 service.registry 导入 auth 时因缺 JWT 密钥 fail-fast
        os.environ.setdefault("OPENSCA_REQUIRE_AUTH", "false")
        results = run_scan()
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
