#!/usr/bin/env python3
"""把「依赖类规则的元数据」打成 libpack 包（复用既有 apply 与版本可见性）。

**为什么需要它**：许可证 / EOL 这两类元数据的取数口已经在代码里通了
（`rules_dir()` → `platform/`、`OPENSCA_LICENSE_SNAPSHOT` / libpack 根快照），
但**没有任何脚本把它们组装成一个可校验、可原子切换、可回滚的库包** ——
于是断网现场只能手工拷文件，既没有 `sha256` 校验，也没有「数据日期」可查。

为什么走 libpack 而不是塞进镜像：与 `pack_binary_fingerprints_libpack.py` 同一理由 ——
数据更新不该触发镜像发版；且 libpack 已有「校验先行 + 原子切换 + 应用历史 + 版本可见性」
（`scripts/apply-libpack.sh` + `docs/offline-deployment-checklist.md §12`）。

产出结构（与既有 libpack 完全一致，可直接被 `apply-libpack.sh` 校验与切换）：

    <out>/
      manifest.json
      platform/spdx-license-list.json     # SPDX ID 清单（端点与策略校验用）
      platform/eol-db.json                # EOL 日历（组件生命周期规则用）
      license-snapshot.json               # 许可证快照（可缺省；见 --license-snapshot）
      platform/activity-snapshot.json     # 活跃度快照（可缺省；见 --activity-snapshot）

`manifest.json` 的 `components[]` 每项含 `{name, version, dataDate, path, sha256}` ——
`apply-libpack.sh` 按 `sha256` 逐条强校验，`LibpackService` 按 `version`/`dataDate` 展示。

**数据来源与可核验性**（本脚本不联网、不编造上游）：
- `eol-db.json`：由扫描器内置表 `BUILTIN_EOL_DB` 导出（离线可复现）；
  若你已从上游（如 endoflife.date）另行采集，用 `--eol-db` 覆盖 —— 其再分发许可需自行确认。
- `spdx-license-list.json`：默认取仓库内既有 SPDX 官方清单快照（文件头自带
  `generatedFrom` / `licenseListVersion` 出处），也可用 `--spdx-list` 覆盖。
- `license-snapshot.json`：由**联网环境**用 `--license-snapshot` 传入（或在库内已有时复用）。
  采集可复用 `core/license_resolver` 的注册表通道（`OPENSCA_NPM_REGISTRY` /
  `OPENSCA_PYPI_MIRROR` / `OPENSCA_MAVEN_MIRROR` 可指向内网镜像）。

用法示例：
    # 最小包：SPDX 清单 + 内置 EOL 表（无需联网）
    python scripts/pack_dependency_metadata_libpack.py \
        --out dist/libpack-dependency-metadata --package-version 2026.09.25-1

    # 带许可证快照（快照需在联网环境预先采集）
    python scripts/pack_dependency_metadata_libpack.py \
        --out dist/libpack-dependency-metadata --license-snapshot artifacts/license-snapshot.json

    # 只校验不写盘（CI 里先跑一遍）
    python scripts/pack_dependency_metadata_libpack.py --out /tmp/whatever --dry-run

落地：`scripts/apply-libpack.sh <包目录> --dry-run` 先校验 → `apply-libpack.sh <包目录>`。
⚠️ 不要单独 apply 一个只含本包内容的目录：apply 会把 `current` 指向该包，包里没有的
   payload（trivy/ osv/ 等）会整体「消失」—— 新增条目应并入完整离线包后再 apply。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import date, datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCANNER_PKG = REPO_ROOT / "opensca_scanner"
sys.path.insert(0, str(SCANNER_PKG))

# 少于该条数拒绝打包：把空表/裁剪残表当正式包发出去，会让「EOL 规则 0 产出」
# 变成极难查的静默故障（与 pack_binary_fingerprints_libpack.py 的 --min-records 同一思路）
DEFAULT_MIN_EOL_ENTRIES = 20


def sha256_file(path: Path) -> str:
    """计算文件 sha256（apply-libpack.sh 用它做强校验）。"""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def load_builtin_eol_db() -> list[dict]:
    """从扫描器内置表导出 EOL 数据（离线可复现，不联网）。"""
    from opensca_scanner.core.rules.component_lifecycle import BUILTIN_EOL_DB

    return [dict(entry) for entry in BUILTIN_EOL_DB]


def default_spdx_list_path() -> Path:
    """仓库内既有的 SPDX 官方清单离线快照。"""
    return SCANNER_PKG / "opensca_scanner" / "rules" / "spdx-license-list.json"


def normalize_snapshot(payload: object) -> list[dict]:
    """把许可证快照归一为 ``[{ecosystem, name, version, license}]``。

    解析侧（`license_resolver.load_license_snapshot`）同时接受
    ``{"eco|name@version": "SPDX"}`` 与数组两种写法；打包时统一成数组，
    理由：自带 ecosystem/version 字段，便于统计覆盖度与回溯。
    """
    if isinstance(payload, dict):
        items = []
        for key, value in payload.items():
            eco, _, rest = str(key).partition("|")
            name, _, version = rest.rpartition("@")
            if not name:
                continue
            items.append(
                {"ecosystem": eco, "name": name, "version": version, "license": str(value)}
            )
        return items
    if isinstance(payload, list):
        return [dict(item) for item in payload if isinstance(item, dict)]
    return []


def build_package(args: argparse.Namespace) -> tuple[list[dict], dict[str, int]]:
    """组装包内容；返回 ``(manifest components, 统计)``。"""
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    components: list[dict] = []
    stats = {"eol_entries": 0, "license_snapshot_entries": 0, "activity_snapshot_repos": 0}

    # 1) EOL 日历
    eol_source = Path(args.eol_db).resolve() if args.eol_db else None
    eol_entries = _load_json(eol_source) if eol_source else load_builtin_eol_db()
    if not isinstance(eol_entries, list):
        raise SystemExit(f"EOL 数据格式异常（期望 JSON 数组）: {eol_source or '内置表'}")
    if len(eol_entries) < args.min_eol_entries:
        raise SystemExit(
            f"EOL 条目只有 {len(eol_entries)} 条（< {args.min_eol_entries}）："
            "极可能是空表或裁剪残表，拒绝打包（确认无误可调小 --min-eol-entries）"
        )
    stats["eol_entries"] = len(eol_entries)
    eol_dest = out / "platform" / "eol-db.json"
    eol_dest.parent.mkdir(parents=True, exist_ok=True)
    eol_dest.write_text(json.dumps(eol_entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    components.append(
        {
            "name": "eol-db",
            "version": args.package_version,
            "dataDate": args.data_date,
            "path": "platform/eol-db.json",
            "sha256": sha256_file(eol_dest),
        }
    )

    # 2) SPDX 清单
    spdx_source = Path(args.spdx_list).resolve() if args.spdx_list else default_spdx_list_path()
    if not spdx_source.exists():
        raise SystemExit(f"SPDX 清单不存在: {spdx_source}")
    spdx_payload = _load_json(spdx_source)
    if not isinstance(spdx_payload, dict) or not spdx_payload.get("licenses"):
        raise SystemExit(f"SPDX 清单内容异常（缺少 licenses）: {spdx_source}")
    spdx_dest = out / "platform" / "spdx-license-list.json"
    shutil.copyfile(spdx_source, spdx_dest)
    components.append(
        {
            "name": "spdx-license-list",
            # 用清单自带版本更能说明「这份数据是什么」（如 3.29.0）
            "version": str(spdx_payload.get("licenseListVersion") or args.package_version),
            "dataDate": args.data_date,
            "path": "platform/spdx-license-list.json",
            "sha256": sha256_file(spdx_dest),
        }
    )

    # 3) 许可证快照（可缺省 —— 缺失只是“未命中时无法离线补全”，不是错误）
    if args.license_snapshot:
        source = Path(args.license_snapshot).resolve()
        if not source.exists():
            raise SystemExit(f"许可证快照不存在: {source}")
        entries = normalize_snapshot(_load_json(source))
        if not entries:
            raise SystemExit(f"许可证快照为空或格式不可识别: {source}")
        stats["license_snapshot_entries"] = len(entries)
        snapshot_dest = out / "license-snapshot.json"
        snapshot_dest.write_text(
            json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        components.append(
            {
                "name": "license-snapshot",
                "version": args.package_version,
                "dataDate": args.data_date,
                "path": "license-snapshot.json",
                "sha256": sha256_file(snapshot_dest),
            }
        )
    else:
        print(
            "WARNING: 未提供 --license-snapshot：该包不含许可证快照。"
            "断网现场若组件本地也没有 LICENSE 文件，许可证将显示为「未声明」",
            file=sys.stderr,
        )

    # 4) 活跃度快照（可缺省 —— 无它时活跃度规则不产出结论，而不是编造分数）
    if args.activity_snapshot:
        source = Path(args.activity_snapshot).resolve()
        if not source.exists():
            raise SystemExit(f"活跃度快照不存在: {source}")
        payload = _load_json(source)
        if not isinstance(payload, dict) or not isinstance(payload.get("repos"), dict):
            raise SystemExit(f"活跃度快照格式异常（期望 {{dataDate, repos:{{}}}}）: {source}")
        snapshot_date = str(payload.get("dataDate") or "")
        if not snapshot_date:
            raise SystemExit("活跃度快照缺少 dataDate：无法判定陈旧度，拒绝打包（活跃度是实时量）")
        stats["activity_snapshot_repos"] = len(payload["repos"])
        activity_dest = out / "platform" / "activity-snapshot.json"
        shutil.copyfile(source, activity_dest)
        components.append(
            {
                "name": "activity-snapshot",
                "version": args.package_version,
                # 用快照自带采集日（而非打包日）：这才是“数据有多新”的真实依据
                "dataDate": snapshot_date,
                "path": "platform/activity-snapshot.json",
                "sha256": sha256_file(activity_dest),
            }
        )

    manifest = {
        "packageVersion": args.package_version,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "generator": "pack_dependency_metadata_libpack.py",
        "note": (
            "依赖类规则元数据包。dataDate 是各数据集的实际采集日，"
            "离线场景以清单里的 dataDate 作为陈旧度依据。"
        ),
        "components": components,
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return components, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把依赖类规则元数据打成 libpack 包")
    parser.add_argument("--out", required=True, help="libpack 包输出目录")
    parser.add_argument("--package-version", default="", help="包版本（缺省用当天日期）")
    parser.add_argument(
        "--data-date",
        default="",
        help="数据采集日（ISO 日期，缺省当天）；离线侧据此判断数据陈旧度，请填真实采集日",
    )
    parser.add_argument("--eol-db", default="", help="外部 EOL 表 JSON（缺省用内置 BUILTIN_EOL_DB）")
    parser.add_argument("--spdx-list", default="", help="SPDX 清单 JSON（缺省用仓库内快照）")
    parser.add_argument(
        "--license-snapshot", default="", help="许可证快照 JSON（联网环境预先采集；缺省则不打入）"
    )
    parser.add_argument(
        "--activity-snapshot",
        default="",
        help="活跃度快照 JSON（联网环境采集，必须含 dataDate；缺省则不打入）",
    )
    parser.add_argument(
        "--min-eol-entries",
        type=int,
        default=DEFAULT_MIN_EOL_ENTRIES,
        help="EOL 条目少于该数拒绝打包（防止把空表/残表当正式包发）",
    )
    parser.add_argument("--dry-run", action="store_true", help="只组装并校验，不落盘到 --out")
    args = parser.parse_args(argv)

    today = date.today().isoformat()
    args.package_version = args.package_version or f"{today}-1"
    args.data_date = args.data_date or today

    if args.dry_run:
        # 干跑也必须真跑一遍组装逻辑（含最小条数等契约校验），只是写到临时目录后丢弃
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            args.out = tmp
            components, stats = build_package(args)
        print(f"[dry-run] 校验通过：components={len(components)} stats={stats}（未落盘）")
        return 0

    components, stats = build_package(args)
    print(f"包已生成: {Path(args.out).resolve()}")
    print(f"packageVersion={args.package_version} dataDate={args.data_date} stats={stats}")
    for item in components:
        print(f"  - {item['name']:<20} {item['path']:<32} sha256={item['sha256'][:12]}…")
    print("下一步: scripts/apply-libpack.sh <包目录> --dry-run  →  apply-libpack.sh <包目录>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
