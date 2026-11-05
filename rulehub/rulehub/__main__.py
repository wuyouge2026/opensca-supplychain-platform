"""RuleHub 服务入口。

用法：
  python -m rulehub serve                        # 前台启动（默认 0.0.0.0:8300）
  python -m rulehub worker                       # 启动 Celery 同步 worker
                                                 # （需 RULEHUB_BROKER_URL，与 API 共享数据卷）
  RULEHUB_DATA_DIR=/data python -m rulehub serve
"""

from __future__ import annotations

import argparse
import sys

import uvicorn

from .config import load_settings


def main() -> None:
    settings = load_settings()
    parser = argparse.ArgumentParser(prog="rulehub",
                                     description="规则库/特征库中心服务")
    sub = parser.add_subparsers(dest="cmd")
    srv = sub.add_parser("serve", help="启动 HTTP 服务")
    srv.add_argument("--host", default=settings.host)
    srv.add_argument("--port", type=int, default=settings.port)
    sub.add_parser("worker", help="启动 Celery 同步 worker（需 RULEHUB_BROKER_URL）")
    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return
    if args.cmd == "worker":
        _run_worker()
        return

    from .app import create_app  # 延迟导入：保证 --help 不触发建库
    app = create_app(settings)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


def _run_worker() -> None:
    """启动同步任务 worker（与 API 共享 RULEHUB_DATA_DIR 数据卷）。"""
    from .worker import celery_app

    celery_app.worker_main(argv=["worker", "--loglevel=info", "--concurrency=1",
                                 "-Q", "rulehub"])


if __name__ == "__main__":
    sys.exit(main())
