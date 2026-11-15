"""RuleHub 客户端 CLI。

用法（--hub/--token/--root 可放在子命令前后任意位置）：
  python -m rulehub_client status  --hub http://127.0.0.1:8300 --token <reader> --root ./libpack
  python -m rulehub_client update  --hub http://127.0.0.1:8300 --token <reader> --root ./libpack
                                   [--channels platform,trivy-db] [--force]
  python -m rulehub_client daemon  --hub ... --token ... --root ... --interval 3600
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time

from .updater import HubClient, Updater


def _common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hub", required=True, help="RuleHub 服务地址")
    parser.add_argument("--token", required=True, help="reader Token")
    parser.add_argument("--root", default="./libpack",
                        help="libpack 根目录（OPENSCA_LIBPACK_ROOT 指向的同一路径）")


def _build(args) -> Updater:
    hub = HubClient(args.hub, args.token)
    return Updater(hub, args.root)


def cmd_status(args) -> int:
    updater = _build(args)
    health = updater.hub.health()
    print(f"RuleHub {health.get('version')} @ {args.hub} — {health.get('status')}")
    applied = updater.applied_versions()
    if not applied:
        print("本地尚无已应用版本（执行 update 后生成）")
    for ch, ver in sorted(applied.items()):
        print(f"  {ch:<20} {ver}")
    return 0


def cmd_update(args) -> int:
    updater = _build(args)
    channels = [c.strip() for c in args.channels.split(",") if c.strip()] if args.channels else None
    results = updater.update(channels, force=args.force)
    if args.json:
        # 结构化输出（平台 rulehub_tasks 解析用； human 可读文本仍保留在 stderr/日志）
        print(json.dumps(results, ensure_ascii=False))
        return 1 if any(r.get("action") == "failed" for r in results) else 0
    failed = 0
    for r in results:
        if r.get("action") == "failed":
            failed += 1
            print(f"[FAIL] {r['channel']}: {r.get('error')}")
        elif r.get("action") == "no-version":
            print(f"[SKIP] {r['channel']}: 服务端尚无版本")
        else:
            print(f"[OK]   {r['channel']}: {r.get('action')} -> {r.get('version')}"
                  + (f" ({r['kind']})" if r.get("kind") else ""))
    return 1 if failed else 0


def cmd_daemon(args) -> int:
    updater = _build(args)
    print(f"常驻模式：每 {args.interval}s 检查一次；Ctrl+C 退出")
    while True:
        try:
            updater.update(force=args.force)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # noqa: BLE001 - 常驻进程需吞掉单轮异常保活
            print(f"[WARN] 本轮更新异常: {exc}", file=sys.stderr)
        time.sleep(args.interval)


def main() -> None:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    parser = argparse.ArgumentParser(prog="rulehub_client",
                                     description="RuleHub 规则库/特征库更新客户端")
    sub = parser.add_subparsers(dest="cmd")

    status = sub.add_parser("status", help="查看本地已应用版本")
    _common_options(status)

    up = sub.add_parser("update", help="检查并应用最新规则")
    _common_options(up)
    up.add_argument("--channels", default="", help="逗号分隔通道名，缺省全部")
    up.add_argument("--force", action="store_true", help="版本一致也重新应用")
    up.add_argument("--json", action="store_true",
                    help="以 JSON 输出每通道结果（供程序化调用解析）")

    da = sub.add_parser("daemon", help="常驻定时更新")
    _common_options(da)
    da.add_argument("--interval", type=int, default=3600, help="检查间隔秒数")
    da.add_argument("--channels", default="")
    da.add_argument("--force", action="store_true")

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return
    handlers = {"status": cmd_status, "update": cmd_update, "daemon": cmd_daemon}
    sys.exit(handlers[args.cmd](args))


if __name__ == "__main__":
    main()
