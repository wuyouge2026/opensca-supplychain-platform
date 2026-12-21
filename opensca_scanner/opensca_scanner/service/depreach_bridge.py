"""DepReach 执行桥（由 opensca-ai sidecar 以子进程运行）。

为什么是独立子进程：
  - DepReach 运行期会向 stdout 打印 logo / 表格，且在 CWD 生成 `reports/<project>/`
    与 `depreach.log`；sidecar 需要干净的结构化结果与可超时终止的隔离进程；
  - 在临时 CWD 中运行，任务结束即清理副作用，避免并发任务互相覆盖 `reports/`。

输出（--out 指定的 JSON）：
  {"findings": [...], "skipped_reason": "", "elapsed_ms": 123}
  findings 为 `DepReachEngine._normalize` 标准化后的条目（与 Python scanner 输出同构）。
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import time
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSCA DepReach bridge")
    parser.add_argument("--project", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--depreach-path", default="")
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--skip-update", action="store_true")
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    payload: dict[str, object] = {"findings": [], "skipped_reason": ""}
    started = time.time()
    try:
        # DepReach（rich console）会往 stdout 输出；全部转到 stderr，结果只走 --out 文件。
        with contextlib.redirect_stdout(sys.stderr):
            from opensca_scanner.core.engines.depreach_engine import DepReachEngine

            engine = DepReachEngine(
                depreach_path=args.depreach_path,
                skip_update=bool(args.skip_update),
                jobs=args.jobs if args.jobs > 0 else 6,
            )
            if not engine.is_available():
                payload["skipped_reason"] = (
                    f"DepReach 模块不可用: {args.depreach_path or '自动发现失败'}"
                )
            else:
                findings = engine.scan(args.project)
                payload["findings"] = findings if isinstance(findings, list) else []
    except SystemExit as exc:  # 防御：DepReach 内部可能 sys.exit(1)
        payload["skipped_reason"] = f"DepReach 分析退出（exit={exc.code}），本次结果不含可达性数据"
    except Exception as exc:  # noqa: BLE001 - 失败原因如实回传，由 sidecar/Go 记降级
        payload["skipped_reason"] = f"DepReach 扫描失败: {exc}"
    finally:
        payload["elapsed_ms"] = int((time.time() - started) * 1000)
        try:
            out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print(f"depreach bridge: 写入结果失败: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
