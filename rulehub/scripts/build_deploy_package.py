#!/usr/bin/env python3
"""RuleHub 独立部署包构建脚本。

从 opensca/rulehub/ 源目录组装可分发的部署包：
  - 白名单复制服务端/客户端/测试/部署物（排除 __pycache__ 等运行时产物）
  - 生成 VERSION / SHA256SUMS.txt
  - 产出 rulehub-deploy-<版本>.zip（Windows 友好）与 .tar.gz（Linux 习惯）

用法（在 opensca/rulehub/ 下执行）：
  python scripts/build_deploy_package.py                       # 输出到 ./dist-deploy/
  python scripts/build_deploy_package.py --out D:/out --formats zip
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parents[1]  # opensca/rulehub/
sys.path.insert(0, str(PKG_ROOT))
from rulehub import __version__  # noqa: E402

# 复制白名单（相对 PKG_ROOT；目录以 / 结尾表示递归整目录）
COPY_ITEMS = [
    "rulehub/",
    "rulehub_client/",
    "tests/",
    "deploy/",
    "scripts/",
    "Dockerfile",
    "docker-compose.rulehub.yml",
    "requirements.txt",
    "pytest.ini",
    "README.md",
    "INSTALL.md",
    "CHANGELOG.md",
    ".env.example",
]
EXCLUDE_DIRS = {"__pycache__", ".pytest_cache", ".ruff_cache", ".venv",
                "data", "dist-deploy", ".pytest_tmp"}
EXCLUDE_SUFFIX = {".pyc", ".pyo", ".log"}


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def collect_files(src: Path) -> list[Path]:
    """递归收集 src 下白名单内的文件（应用排除规则）。"""
    files: list[Path] = []
    for item in COPY_ITEMS:
        p = src / item
        if item.endswith("/"):
            if not p.is_dir():
                raise FileNotFoundError(f"缺少目录: {item}")
            for f in sorted(p.rglob("*")):
                if f.is_file() and not (set(f.parts) & EXCLUDE_DIRS) \
                        and f.suffix not in EXCLUDE_SUFFIX:
                    files.append(f)
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"缺少文件: {item}")
    return files


def build(out_dir: Path, formats: list[str]) -> list[Path]:
    files = collect_files(PKG_ROOT)
    pkg_name = f"rulehub-deploy-{__version__}"
    stage = out_dir / pkg_name
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)

    # 1. 复制文件
    for f in files:
        target = stage / f.relative_to(PKG_ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(f, target)

    # 2. VERSION 文件
    (stage / "VERSION").write_text(__version__ + "\n", encoding="utf-8")

    # 3. SHA256SUMS（覆盖除自身外的全部包内文件）
    pkg_files = sorted(p for p in stage.rglob("*") if p.is_file())
    lines = []
    for p in pkg_files:
        rel = p.relative_to(stage).as_posix()
        lines.append(f"{sha256_of(p)}  {rel}")
    sums = stage / "SHA256SUMS.txt"
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    # 4. 打包
    artifacts: list[Path] = []
    for fmt in formats:
        arc = out_dir / f"{pkg_name}.{fmt}"
        if fmt == "zip":
            with zipfile.ZipFile(arc, "w", zipfile.ZIP_DEFLATED) as zf:
                for p in sorted(stage.rglob("*")):
                    if p.is_file():
                        zf.write(p, p.relative_to(out_dir).as_posix())
        elif fmt == "tar.gz":
            with tarfile.open(arc, "w:gz") as tf:
                tf.add(stage, arcname=pkg_name)
        else:
            raise ValueError(f"不支持的格式: {fmt}")
        artifacts.append(arc)
        print(f"[artifact] {arc.name}  {arc.stat().st_size / 1024:.1f} KB  "
              f"sha256={sha256_of(arc)[:16]}...")

    print(f"[stage]    包内容目录: {stage}")
    print(f"[done]     版本 {__version__}，包内文件 {len(pkg_files) + 1} 个"
          f"（含 SHA256SUMS.txt）")
    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser(description="构建 RuleHub 独立部署包")
    parser.add_argument("--out", default=str(PKG_ROOT / "dist-deploy"),
                        help="产物输出目录（默认 ./dist-deploy）")
    parser.add_argument("--formats", default="zip,tar.gz",
                        help="逗号分隔: zip,tar.gz")
    args = parser.parse_args()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    build(out_dir, formats)
    return 0


if __name__ == "__main__":
    sys.exit(main())
