"""二进制上传分析桥（Phase 3k：供 opensca-go /api/binary/upload 过渡期调用）。

参数：--file <临时文件路径> --filename <原始文件名> [--project-id <id>] --out <结果 JSON 路径>
输出：{"ok": true, "result": {...}} 或 {"ok": false, "error": "...", "status": 400/413/500}
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSCA binary upload bridge")
    parser.add_argument("--file", required=True)
    parser.add_argument("--filename", required=True)
    parser.add_argument("--project-id", default="")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    payload: dict[str, object]
    status = 200
    try:
        # 桥接进程不对外提供 HTTP 鉴权；service.binary 导入 auth 时不应因缺少 JWT 密钥 fail-fast。
        os.environ.setdefault("OPENSCA_REQUIRE_AUTH", "false")
        from opensca_scanner.service.binary_analyze import (
            BinaryUploadError,
            analyze_binary_bytes,
        )

        content = Path(args.file).read_bytes()
        try:
            result = analyze_binary_bytes(content, args.filename, args.project_id)
            payload = {"ok": True, "result": result}
        except BinaryUploadError as exc:
            status = exc.status_code
            payload = {"ok": False, "error": exc.detail, "status": status}
    except Exception as exc:  # noqa: BLE001 - 失败原因回传 Go 侧
        status = 500
        payload = {"ok": False, "error": str(exc), "status": status}
        print(f"binary_bridge failed: {exc}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
    try:
        out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        print(f"binary_bridge write result failed: {exc}", file=sys.stderr)
        return 1
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
