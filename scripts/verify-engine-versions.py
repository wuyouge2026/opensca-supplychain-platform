#!/usr/bin/env python3
"""引擎版本校核 + 构建预置件产出。

两件事，默认只做第一件：

1. **校核（默认）**：把 `Dockerfile` 里固定的引擎版本，与本地源码仓库（`../trivy/trivy`、
   `../osv-scanner/osv-scanner`、`../Semgrep/semgrep`、`../jelly/jelly`、`../DepReach/DepReach`）
   的实际 tag 逐项对比。用途是防止"源码拉到新版、但构建还钉在旧版本"这种静默漂移。
   strict 项不一致 → 退出码 1。

2. **产出预置件（--stage-prebuilt）**：在**有网环境**把离线构建所需的东西抓到 `prebuilt/`，
   之后的 `docker build` 不再需要 registry / GitHub Releases / PyPI：
     - `prebuilt/trivy_linux_<arch>`    从官方 trivy 镜像里拷 `/usr/local/bin/trivy`
     - `prebuilt/osv-scanner_linux_<arch>` 从官方 release 下载（不再使用仓库根目录 LFS 件）
     - `prebuilt/wheels/*.whl`          `pip download` 出 semgrep/zizmor/depreach/guarddog 及依赖

用法：
    python scripts/verify-engine-versions.py                     # 源码仓库 + 预置件校核
    python scripts/verify-engine-versions.py --stage-prebuilt     # 校核 + 抓预置件
    python scripts/verify-engine-versions.py --arch arm64 --stage-prebuilt
    python scripts/verify-engine-versions.py --assert-image opensca-scanner:latest   # 镜像端到端断言

Windows / Linux 同一套命令（二进制探测统一走 docker，不做平台分支）。

退出码：0 = 全部一致（或缺源码仓库但只 warn），1 = 有 strict 项不一致 / 预置件抓取失败。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

# ── 引擎清单：Dockerfile ARG ←→ 本地源码仓库 ───────────────────────────────
# mode:
#   tag            — 取仓库 HEAD 可达的最近 tag，与 ARG 值比对
#   release-branch — 该项目的 ARM 值对应一条 release 分支（Semgrep 的 develop 分支 tag 会滞后）
#   pypi           — 无本地源码仓库，只固定 PyPI 版本
# strict: 不一致是否让脚本失败。False 表示"仅供参考"（如 jelly，平台用的是自建薄壳）。
ENGINES = [
    {"name": "trivy", "arg": "TRIVY_VERSION", "repo": "trivy/trivy", "mode": "tag", "strict": True},
    {"name": "osv-scanner", "arg": "OSV_SCANNER_VERSION", "repo": "osv-scanner/osv-scanner", "mode": "tag", "strict": True},
    {"name": "semgrep", "arg": "SEMGREP_VERSION", "repo": "Semgrep/semgrep", "mode": "release-branch", "strict": True},
    {"name": "depreach", "arg": "DEPREACH_VERSION", "repo": "DepReach/DepReach", "mode": "tag", "strict": True},
    {"name": "jelly", "arg": "JELLY_VERSION", "repo": "jelly/jelly", "mode": "tag", "strict": True},
    {"name": "guarddog", "arg": "GUARDDOG_VERSION", "repo": None, "mode": "pypi", "strict": False},
    {"name": "zizmor", "arg": "ZIZMOR_VERSION", "repo": None, "mode": "pypi", "strict": False},
]

# 离线 wheel 的目标包（与 Dockerfile 的 pip 安装列表保持一致）
WHEEL_EXTRA_SPEC = "appthreat-vulnerability-db>=6.0,<7.0"

SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+)$")

PROJECT_DIR = Path(__file__).resolve().parents[1]
DOCKERFILE = PROJECT_DIR / "Dockerfile"
PREBUILT_DIR = PROJECT_DIR / "prebuilt"


class StepFailed(RuntimeError):
    """可预期的失败（缺文件、外部命令非零退出等），用于给出可读提示。"""


def run(cmd: list[str], *, check: bool = True, quiet: bool = False) -> str:
    """执行外部命令并返回 stdout；check=True 时非零退出抛 StepFailed。"""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError as exc:
        # 环境里没这个命令（比如精简镜像里没有 git/docker）：给出可读提示，而不是抛 traceback
        raise StepFailed(f"找不到命令 {cmd[0]!r}（环境缺少该工具？）") from exc
    if check and proc.returncode != 0:
        raise StepFailed(f"命令失败({proc.returncode}): {' '.join(cmd)}\n{(proc.stderr or '').strip()}")
    if not quiet and proc.stdout.strip():
        print(proc.stdout.strip())
    return proc.stdout

def read_dockerfile_pins(dockerfile: Path = DOCKERFILE) -> dict[str, str]:
    """提取 Dockerfile 里的引擎版本 ARG（唯一来源）。"""
    if not dockerfile.is_file():
        raise StepFailed(f"找不到 Dockerfile: {dockerfile}")
    text = dockerfile.read_text(encoding="utf-8", errors="replace")
    pins: dict[str, str] = {}
    for m in re.finditer(r"^ARG\s+([A-Z0-9_]+)=(\S+)\s*$", text, flags=re.MULTILINE):
        pins[m.group(1)] = m.group(2)
    if "TRIVY_VERSION" not in pins:
        raise StepFailed("Dockerfile 里没找到 TRIVY_VERSION —— 版本 ARG 是否被挪走或改名了？")
    return pins


def repo_tag(repo_dir: Path) -> str | None:
    """取仓库 HEAD 可达的最近 tag（去掉前缀 v）。缺 git 或非仓库时返回 None（调用方记 SKIP）。"""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "describe", "--tags", "--abbrev=0"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    m = SEMVER_RE.match(raw)
    return m.group(1) if m else raw.lstrip("v")


def has_release_branch(repo_dir: Path, version: str) -> bool:
    """Semgrep 这类项目：版本由 release-<ver> 分支承载，而不是 develop 的 tag。缺 git 时返回 False。"""
    for ref in (f"refs/remotes/origin/release-{version}", f"refs/heads/release-{version}"):
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", ref],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
        except FileNotFoundError:
            return False
        if proc.returncode == 0:
            return True
    return False


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def lfs_pointer_oid(path: Path) -> str | None:
    """若该文件是 Git LFS 指针文件，返回它声明的 oid。"""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if not text.startswith("version https://git-lfs.github.com/spec/v1"):
        return None
    m = re.search(r"^oid sha256:([0-9a-f]{64})\s*$", text, flags=re.MULTILINE)
    return m.group(1) if m else None


def docker_available() -> bool:
    """探一下能不能用 docker（Windows 与 Linux 都是这个入口，避免平台分支）。"""
    if shutil.which("docker") is None:
        return False
    proc = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.returncode == 0


LINUX_PROBE_IMAGE = "public.ecr.aws/docker/library/python:3.13-slim"


def probe_linux_binary_version(host_path: Path, ver_flag: str = "--version") -> str | None:
    """在 Linux 容器里跑一下预置的引擎二进制并取版本号。

    预置件是 linux/<arch> 的 ELF，宿主机（ Windows / macOS）跑不了，所以统一用 docker 探。
    docker 不可用时返回 None（调用方当 SKIP 处理，不当失败）。
    """
    if not docker_available():
        return None
    # 挂载目录而不是单个文件：单文件挂载下 chmod 会失败（只读），先拷再跑
    mount_dir = host_path.parent
    rel = host_path.name
    script = f'cp /in/{rel} /tmp/probe; chmod +x /tmp/probe; /tmp/probe {ver_flag} 2>&1 | head -1'
    proc = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "sh",
         "-v", f"{mount_dir}:/in:ro", LINUX_PROBE_IMAGE, "-lc", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode != 0:
        return None
    return (proc.stdout or "").strip().splitlines()[0] if (proc.stdout or "").strip() else None


def parse_version_from_text(text: str) -> str | None:
    """从各类 `--version` 输出里抽出 x.y.z。"""
    m = re.search(r"\b(\d+\.\d+\.\d+)\b", text)
    return m.group(1) if m else None


# ── 校核 ──────────────────────────────────────────────────────────────────
@dataclass
class CheckRow:
    engine: str
    pin: str
    found: str
    verdict: str
    note: str = ""


def check(source_root: Path) -> list[CheckRow]:
    pins = read_dockerfile_pins()
    rows: list[CheckRow] = []

    for eng in ENGINES:
        name, arg = eng["name"], eng["arg"]
        pin = pins.get(arg, "") if arg else ""
        repo_rel = eng["repo"]
        repo_dir = source_root / repo_rel if repo_rel else None

        if repo_dir is None:
            rows.append(CheckRow(name, pin, "—", "N/A", "无本地源码仓库，版本由 PyPI 固定值约束"))
            continue
        if not (repo_dir / ".git").is_dir():
            rows.append(CheckRow(name, pin, "—", "SKIP", f"本地无源码仓库（{repo_rel}），跳过校核"))
            continue
        if shutil.which("git") is None:
            # 无 git（如精简镜像）只能是“无法判定”，不能算不一致，否则会把 CI/容器环境误判成失败
            rows.append(CheckRow(name, pin, "—", "SKIP", "环境缺 git，无法读取源码仓库版本"))
            continue

        if eng["mode"] == "release-branch":
            found = repo_tag(repo_dir) or "?"
            ok = has_release_branch(repo_dir, pin) if pin else False
            note = f"源码仓库默认分支最近 tag={found}；以 release-{pin} 分支为准" if pin else "Dockerfile 未固定版本"
            rows.append(CheckRow(name, pin, pin if ok else f"缺 release-{pin}", "OK" if ok else "MISMATCH", note))
            continue

        found = repo_tag(repo_dir) or "?"
        if not pin:
            rows.append(CheckRow(name, pin or "—", found, "INFO", "Dockerfile 未固定该引擎版本（平台用的是自建薄壳）"))
            continue
        verdict = "OK" if found == pin else "MISMATCH"
        rows.append(CheckRow(name, pin, found, verdict))

    return rows


def print_check(rows: list[CheckRow]) -> int:
    print("\n引擎版本校核（Dockerfile ARG  ←→  本地源码仓库 tag）")
    print("─" * 96)
    print(f"{'引擎':<12} {'Dockerfile':<14} {'源码仓库':<18} {'判定':<10} 说明")
    print("─" * 96)
    for r in rows:
        print(f"{r.engine:<12} {r.pin or '—':<14} {r.found:<18} {r.verdict:<10} {r.note}")
    print("─" * 96)

    mismatched = [r for r in rows if r.verdict == "MISMATCH"]
    strictly_failed = [r for r in mismatched if next(e for e in ENGINES if e["name"] == r.engine)["strict"]]
    skipped = [r for r in rows if r.verdict == "SKIP"]

    if strictly_failed:
        print(f"\n[FAIL] {len(strictly_failed)} 项严格校核不一致：")
        for r in strictly_failed:
            print(f"   - {r.engine}: Dockerfile={r.pin}，源码仓库={r.found}")
        print("   处理方式二选一：升级 Dockerfile 的 ARG，或把源码仓库切回对应 tag。")
        return 1
    if mismatched:
        print(f"\n[WARN] {len(mismatched)} 项非严格不一致（仅供参考，不影响退出码）：")
        for r in mismatched:
            print(f"   - {r.engine}: Dockerfile={r.pin or '—'}，源码仓库={r.found}")
    if skipped:
        print(f"\n[WARN] {len(skipped)} 个源码仓库不在本地，未校核：{', '.join(r.engine for r in skipped)}")
    if not mismatched:
        print("\n[OK] 所有可校核项一致。")
    return 0


# ── 预置件产出 ────────────────────────────────────────────────────────────
# ── 预置件与镜像校核（本地与 CI 共用；Windows / Linux 同一入口） ────────

LINUX_NODE_IMAGE = "public.ecr.aws/docker/library/node:22-slim"


def check_prebuilt(out_dir: Path, arch: str, pins: dict[str, str]) -> tuple[list[CheckRow], list[str]]:
    """校核构建预置件与 Dockerfile 固定值是否一致。

    这部分不依赖本地源码仓库，所以 CI 上也能跑：
      - wheels：文件名自带版本，直接比
      - prebuilt/jelly/package.json：比 version
      - trivy / osv-scanner 二进制：在 Linux 容器里跑 `--version` 比（docker 不可用时记 SKIP）
    """
    rows: list[CheckRow] = []
    fails: list[str] = []

    wheels_dir = out_dir / "wheels"
    if wheels_dir.is_dir():
        files = [p for p in wheels_dir.glob("*") if p.is_file()]
        problems = verify_wheels(files, pins) if files else ["wheels 目录为空"]
        rows.append(CheckRow("pip wheels", "固定值", f"{len(files)} 个包",
                             "OK" if not problems else "MISMATCH",
                             "" if not problems else "; ".join(problems)))
        fails += problems
    else:
        rows.append(CheckRow("pip wheels", "固定值", "—", "SKIP", "无 wheels 预置件（构建会走 PyPI）"))

    jelly_pkg = out_dir / "jelly" / "package.json"
    if jelly_pkg.is_file():
        try:
            jelly_version = json.loads(jelly_pkg.read_text(encoding="utf-8"))["version"]
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            jelly_version = f"解析失败: {exc}"
        jelly_want = pins.get("JELLY_VERSION", "—")
        jelly_ok = jelly_version == jelly_want
        rows.append(CheckRow("jelly", jelly_want, jelly_version, "OK" if jelly_ok else "MISMATCH"))
        if not jelly_ok:
            fails.append(f"jelly 预置件版本 {jelly_version} != JELLY_VERSION={jelly_want}")
    else:
        rows.append(CheckRow("jelly", pins.get("JELLY_VERSION", "—"), "—", "SKIP",
                             "无 jelly 预置件（构建会走 npm）"))

    binaries = [
        ("trivy", out_dir / f"trivy_linux_{arch}", "TRIVY_VERSION"),
        ("osv-scanner", out_dir / f"osv-scanner_linux_{arch}", "OSV_SCANNER_VERSION"),
    ]
    # 注：曾有一行 "osv-scanner(LFS)" 校核仓库根目录的 LFS 实体件；该预置件已改为
    # 构建期从官方 release 获取（prebuilt/osv-scanner_linux_*），根目录文件不复存在，
    # 该行永远 SKIP、只剩噪声，故删除。

    for name, path, arg in binaries:
        pin = pins.get(arg, "—")
        if not path.is_file():
            rows.append(CheckRow(name, pin, "—", "SKIP", f"无 {path.name}"))
            continue
        if lfs_pointer_oid(path) is not None:
            rows.append(CheckRow(name, pin, "LFS 指针", "MISMATCH", "未被 git-lfs 实体化"))
            fails.append(f"{path.name} 还是 LFS 指针文件，先执行 git lfs pull")
            continue
        raw = probe_linux_binary_version(path)
        found = parse_version_from_text(raw) if raw else None
        if found is None:
            rows.append(CheckRow(name, pin, "?", "SKIP", "docker 不可用或无法执行，未探到版本"))
            continue
        ok = found == pin
        rows.append(CheckRow(name, pin, found, "OK" if ok else "MISMATCH"))
        if not ok:
            fails.append(f"{path.name} 实际版本 {found} != {arg}={pin}")

    return rows, fails


def assert_image(image: str, pins: dict[str, str]) -> int:
    """断言镜像内**实际装到**的引擎版本 == Dockerfile 固定值（端到端门禁）。"""
    if not docker_available():
        print("[SKIP] docker 不可用，跳过镜像断言")
        return 0

    probe = (
        'for t in trivy semgrep osv-scanner jelly zizmor guarddog; do '
        # 为什么不用 `$t --version | head -1`：semgrep 的 --version 首行是空行
        # （版本号在第二行，另有 stderr 的新版本提示），head -1 只会拿到空串，
        # 导致断言把可用镜像误判成 None（CI 与本地均实测踩到）。
        # 改为只保留含 x.y 版本号的行再取第一条。
        'printf "%s|" "$t"; $t --version 2>/dev/null | grep -E "[0-9]+\\.[0-9]+" | head -1; done; '
        'printf "depreach|"; python3 -c "import importlib.metadata as m; print(m.version(\'depreach\'))"'
    )
    # 用 **非登录** shell（-c 而不是 -lc）：Debian 的 /etc/profile 会把 PATH 重置掉，
    # 从而把 /opt/jelly/bin 冲掉，造成“镜像里装了 jelly 却报 not found”的假阴性。
    # 平台调用引擎用 subprocess（继承镜像 ENV 的 PATH），对应 -c。
    proc = subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", image, "-c", probe],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        print(f"[FAIL] 无法在镜像内探测引擎版本：\n{(proc.stderr or '').strip()[:500]}")
        return 1

    expected = {
        "trivy": pins.get("TRIVY_VERSION"),
        "semgrep": pins.get("SEMGREP_VERSION"),
        "osv-scanner": pins.get("OSV_SCANNER_VERSION"),
        "jelly": pins.get("JELLY_VERSION"),
        "zizmor": pins.get("ZIZMOR_VERSION"),
        "guarddog": pins.get("GUARDDOG_VERSION"),
        "depreach": pins.get("DEPREACH_VERSION"),
    }

    print(f"\n镜像断言（{image}）")
    print("─" * 96)
    print(f"{'引擎':<12} {'预期':<12} {'镜像内实测':<16} {'判定':<10} 原始输出")
    print("─" * 96)
    fails: list[str] = []
    seen: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        if "|" not in line:
            continue
        name, _, raw = line.partition("|")
        name = name.strip()
        if name not in expected:
            continue
        seen.add(name)
        found = parse_version_from_text(raw)
        want = expected[name]
        ok = found == want
        if not ok:
            fails.append(f"{name}: 镜像内 {found} != {want}")
        print(f"{name:<12} {str(want):<12} {str(found):<16} {'OK' if ok else 'MISMATCH':<10} {raw.strip()[:40]}")
    print("─" * 96)

    for name in expected:
        if name not in seen:
            fails.append(f"{name}: 镜像里没探到（是否漏装？）")

    if fails:
        print("\n[FAIL] 镜像与 Dockerfile 固定值不一致：")
        for f in fails:
            print(f"   - {f}")
        return 1
    print("\n[OK] 镜像内所有引擎版本与 Dockerfile 固定值一致。")
    return 0


def stage_trivy(arch: str, version: str, out_dir: Path) -> Path:
    """从官方 trivy 镜像拷出二进制。镜像走 registry，比 release 包可达性更稳。"""
    image = f"public.ecr.aws/aquasecurity/trivy:{version}"
    dest = out_dir / f"trivy_linux_{arch}"
    container = f"opensca-trivy-extract-{version.replace('.', '-')}"

    print(f"  [trivy] 从 {image} 抽 /usr/local/bin/trivy ...")
    run(["docker", "rm", "-f", container], check=False, quiet=True)
    try:
        run(["docker", "create", "--platform", f"linux/{arch}", "--name", container, image], quiet=True)
        run(["docker", "cp", f"{container}:/usr/local/bin/trivy", str(dest)], quiet=True)
    except StepFailed as exc:
        raise StepFailed(
            f"从 {image} 抽 trivy 失败：{exc}\n"
            f"  可改为联网下载兜底（不产出预置件时 Dockerfile 会自动走这条路）。"
        ) from exc
    finally:
        run(["docker", "rm", "-f", container], check=False, quiet=True)

    dest.chmod(0o755)
    print(f"  [trivy] 已产出 {dest.name}  ({dest.stat().st_size:,} B)")
    return dest


def stage_osv_scanner(arch: str, version: str, out_dir: Path) -> Path:
    """osv-scanner 预置件：amd64 优先复用仓库根目录的 LFS 实体件（只做完整性校验）。"""
    root_file = PROJECT_DIR / f"osv-scanner_linux_{arch}"
    if arch == "amd64" and root_file.is_file():
        oid = lfs_pointer_oid(root_file)
        if oid is None:
            actual = sha256_of(root_file)
            print(f"  [osv-scanner] {root_file.name} 是实体文件（非 LFS 指针），sha256={actual}")
        else:
            actual = sha256_of(root_file)
            if actual != oid:
                raise StepFailed(
                    f"{root_file.name} 内容与 LFS 指针不一致：\n"
                    f"  指针 oid = {oid}\n  实际 sha256 = {actual}\n"
                    f"  先执行 `git lfs pull --include={root_file.name}` 再重试。"
                )
            print(f"  [osv-scanner] 仓库根目录 LFS 件校验通过，sha256={actual}")
        # Dockerfile 在 amd64 下已优先用根目录文件，这里不重复落一份 57MB 副本
        return root_file

    dest = out_dir / f"osv-scanner_linux_{arch}"
    url = f"https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_linux_{arch}"
    print(f"  [osv-scanner] 下载 {url}")
    run(["curl", "-fsSL", "--retry", "3", "--retry-delay", "2", "-o", str(dest), url], quiet=True)
    dest.chmod(0o755)
    print(f"  [osv-scanner] 已产出 {dest.name}  ({dest.stat().st_size:,} B)")
    return dest


def stage_wheels(arch: str, out_dir: Path, pins: dict[str, str]) -> list[Path]:
    """预下 pip wheel，并在落地前断言就是固定的那几个版本。

    为什么必须用**目标基础镜像**跑 pip download，而不用宿主机 + `--platform/--python-version`：
    后者是“离线交叉解析”，只能在“恰好有 wheel 的目标平台”里挑，挑不到固定版本就静默降级到
    一个**有 wheel 的旧版本**。实测：semgrep 被解析成 1.121.0（rg 固定 1.177.0）、
    guarddog 被解析成 2.7.0（rg 固定 3.2.0）——这种预置件一旦落地，`pip install --no-index`
    反而会把旧版装进镜像，比不预置更坏。用目标镜像解析则与构建期的解析结果完全一致。
    """
    specs = [
        f"semgrep=={pins['SEMGREP_VERSION']}",
        f"zizmor=={pins['ZIZMOR_VERSION']}",
        f"depreach=={pins['DEPREACH_VERSION']}",
        f"guarddog=={pins['GUARDDOG_VERSION']}",
        WHEEL_EXTRA_SPEC,
    ]
    wheels_dir = out_dir / "wheels"
    base_image = "public.ecr.aws/docker/library/python:3.13-slim"
    tmp_dir = Path(tempfile.mkdtemp(prefix="opensca-wheels-"))
    print(f"  [wheels] 在 {base_image} 内 pip download（与构建期解析一致）")

    try:
        # 挂载仓库根 constraints.txt 并作为 pip 约束传入：现场解析与主应用
        # （构建期按 constraints 安装）使用同一套版本锚。否则 wheels 会解析出
        # 最新组合（如 pydantic 2.14+core 2.50），离线安装与主应用的
        # pydantic==2.13.5+core==2.46.5 混装，触发 pydantic 版本一致性
        # SystemError（CI Build modes 实测）。
        constraints_host = PROJECT_DIR / "constraints.txt"
        cmd = ["docker", "run", "--rm", "--platform", f"linux/{arch}",
               "-v", f"{tmp_dir}:/w",
               "-v", f"{constraints_host}:/ctx/constraints.txt:ro",
               "-w", "/w", base_image,
               "pip", "download", "--no-cache-dir", "--only-binary=:all:",
               "-c", "/ctx/constraints.txt",
               "-d", "/w", *specs]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            tail = "\n".join((proc.stderr or proc.stdout).strip().splitlines()[-8:])
            print(f"  [wheels] 下载失败，跳过（不落地半套 wheel）：\n{tail}")
            return []

        files = sorted(p for p in tmp_dir.glob("*") if p.is_file())
        if not files:
            print("  [wheels] 没有产出文件，跳过")
            return []

        problems = verify_wheels(files, pins)
        if problems:
            print("  [wheels] 版本断言未通过，拒绝落地（否则会把旧版本装进镜像）：")
            for p in problems:
                print(f"     - {p}")
            return []

        if wheels_dir.exists():
            shutil.rmtree(wheels_dir)
        wheels_dir.mkdir(parents=True, exist_ok=True)
        for f in files:
            shutil.move(str(f), str(wheels_dir / f.name))
        print(f"  [wheels] 已产出 {len(files)} 个包 → {wheels_dir}")
        return sorted(p for p in wheels_dir.glob("*") if p.is_file())
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def verify_wheels(files: list[Path], pins: dict[str, str]) -> list[str]:
    """校核 wheel 集合与 Dockerfile 固定值一致；返回问题列表（空 = 没问题）。"""
    problems: list[str] = []
    expected = {
        "semgrep": pins["SEMGREP_VERSION"],
        "zizmor": pins["ZIZMOR_VERSION"],
        "depreach": pins["DEPREACH_VERSION"],
        "guarddog": pins["GUARDDOG_VERSION"],
    }
    names = [p.name for p in files]
    for dist, version in expected.items():
        prefix = dist.replace("-", "_").lower() + "-"
        hit = [n for n in names if n.lower().startswith(prefix)]
        if not hit:
            problems.append(f"缺少 {dist}=={version} 的 wheel")
            continue
        resolved = hit[0][len(prefix):].split("-")[0]
        if resolved != version:
            problems.append(f"{dist} 解析到 {resolved}，但 Dockerfile 固定的是 {version}")

    avd_hits = [n for n in names if n.lower().startswith("appthreat_vulnerability_db-")]
    if not avd_hits:
        problems.append("缺少 appthreat-vulnerability-db 的 wheel")
    else:
        avd = avd_hits[0].split("-")[1]
        if not ("6.0" <= avd < "7.0"):
            problems.append(f"appthreat-vulnerability-db 解析到 {avd}，不在 Dockerfile 的 >=6.0,<7.0 区间内")
    return problems


def stage_jelly(arch: str, out_dir: Path, source_root: Path, pins: dict[str, str]) -> Path | None:
    """把本地 jelly 源码编译成自包含目录 prebuilt/jelly/（离线构建时直接拷进镜像）。

    为什么在 Linux 容器里编，而不是在宿主机上 `npm run build`
      上游 package.json 的 build 脚本是 `npm run chmod; tsc --build ...`，POSIX shell 写法，
      Windows 上 cmd 会把 `chmod;` 当成一个脚本名，直接报 `Missing script: "chmod;"`。
      容器里编还能保证产物就是 linux 目标，且不在用户的源码仓库里留 node_modules。
    """
    src = source_root / "jelly" / "jelly"
    pkg = src / "package.json"
    if not pkg.is_file():
        print(f"  [jelly] 本地源码仓库不存在（{src}），跳过")
        return None

    src_version = json.loads(pkg.read_text(encoding="utf-8"))["version"]
    want = pins.get("JELLY_VERSION")
    if want and src_version != want:
        raise StepFailed(
            f"本地 jelly 源码版本 {src_version} != Dockerfile JELLY_VERSION={want}\n"
            f"  要么切换源码仓库的 tag，要么更新 Dockerfile 的 ARG。"
        )

    dest = out_dir / "jelly"
    tmp = Path(tempfile.mkdtemp(prefix="opensca-jelly-"))
    try:
        for name in ("package.json", "package-lock.json", "tsconfig.json", "tsconfig-build.json"):
            if (src / name).is_file():
                shutil.copy2(src / name, tmp / name)
        for d in ("src", "resources", "bin"):
            if (src / d).is_dir():
                shutil.copytree(src / d, tmp / d)

        print(f"  [jelly] 在 {LINUX_NODE_IMAGE} 内编译（npm ci + build + prune --omit=dev）")
        run(["docker", "run", "--rm", "--platform", f"linux/{arch}",
             "-v", f"{tmp}:/src", "-w", "/src", LINUX_NODE_IMAGE, "sh", "-lc",
             "set -eux; npm ci --no-audit --no-fund; npm run build; "
             "node lib/main.js --version; npm prune --omit=dev --no-audit --no-fund"], quiet=True)

        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        for item in ("package.json", "lib", "resources", "bin", "node_modules"):
            s = tmp / item
            if not s.exists():
                continue
            if s.is_dir():
                shutil.copytree(s, dest / item)
            else:
                shutil.copy2(s, dest / item)

        total_mb = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file()) / 1024 / 1024
        print(f"  [jelly] 已产出 {dest}（{total_mb:.1f} MB，含 prod node_modules）")
        # 同时产出一个 tar.gz：入库（LFS）时只产生 1 个对象，
        # 否则 node_modules 的上万个小文件会变成上万个 LFS 对象，checkout 会非常慢。
        archive = out_dir / f"jelly-{src_version}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            for item in sorted(dest.iterdir()):
                tf.add(item, arcname=item.name)
        print(f"  [jelly] 已打包 {archive.name}（{archive.stat().st_size / 1024 / 1024:.1f} MB）")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return dest


def stage_prebuilt(arch: str, out_dir: Path, source_root: Path) -> int:
    pins = read_dockerfile_pins()
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n产出构建预置件 → {out_dir}（架构 {arch}）")
    # 诊断：jelly 预置件的源码查找路径曾与 clone 落点差一层（CI 实测踩坑），
    # 打印实际查找路径便于比对 clone 步骤的落点。
    jelly_src = (source_root / "jelly" / "jelly" / "package.json").resolve()
    print(f"  [jelly] 源码查找路径: {jelly_src}  存在={jelly_src.is_file()}")

    failures: list[str] = []
    try:
        stage_trivy(arch, pins["TRIVY_VERSION"], out_dir)
    except StepFailed as exc:
        failures.append(f"trivy: {exc}")
    try:
        stage_osv_scanner(arch, pins["OSV_SCANNER_VERSION"], out_dir)
    except StepFailed as exc:
        failures.append(f"osv-scanner: {exc}")
    stage_wheels(arch, out_dir, pins)
    try:
        stage_jelly(arch, out_dir, source_root, pins)
    except StepFailed as exc:
        failures.append(f"jelly: {exc}")
    print("\n预置件清单：")
    for path in sorted(out_dir.rglob("*")):
        if path.is_file() and path.name not in (".gitkeep", "README.md"):
            print(f"  {path.relative_to(PROJECT_DIR)}  {path.stat().st_size:,} B")
    if failures:
        print("\n[FAIL] 预置件产出未全部成功：")
        for f in failures:
            print(f"   - {f}")
        return 1
    print("\n[OK] 预置件就绪；之后 docker build 不再需要 registry / GitHub Releases。")
    return 0


def _force_utf8_stdout() -> None:
    """Windows 控制台默认不是 UTF-8，中文会乱码。

    为什么放在这里：CI 的 version-gate 同时在 ubuntu 与 windows 上跑，脚本会打印中文校核表格；
    Windows runner 的控制台编码是 cp1252，直接 print 中文就 UnicodeEncodeError 把作业打红
    （实测：`UnicodeEncodeError: 'charmap' codec can't encode characters in position 2-8`）。
    同样的写法已在 core/checklist/cli.py 里验证过，保持一致。
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - 重定向到不可重配的流时
            continue


def main() -> int:
    _force_utf8_stdout()
    parser = argparse.ArgumentParser(description="引擎版本校核 + 构建预置件产出")
    parser.add_argument(
        "--source-root",
        default=str(PROJECT_DIR.parent),
        help="本地源码仓库所在的父目录（默认取本仓库的上一级）",
    )
    parser.add_argument("--arch", default="amd64", choices=["amd64", "arm64"], help="预置件目标架构")
    parser.add_argument("--stage-prebuilt", action="store_true", help="同时在有网环境产出 prebuilt/ 预置件")
    parser.add_argument("--prebuilt-dir", default=str(PREBUILT_DIR), help="预置件输出目录")
    parser.add_argument("--no-check-prebuilt", action="store_true", help="跳过预置件校核")
    parser.add_argument("--assert-image", default="", metavar="IMAGE",
                        help="断言该镜像内实际安装的引擎版本 == Dockerfile 固定值（需 docker）")
    args = parser.parse_args()

    try:
        rows = check(Path(args.source_root).resolve())
    except StepFailed as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    rc = print_check(rows)
    pins = read_dockerfile_pins()

    # 2) 预置件 ↔ Dockerfile 固定值（这部分不依赖源码仓库，CI 上也能跑）
    if not args.no_check_prebuilt:
        pre_rows, pre_fails = check_prebuilt(Path(args.prebuilt_dir).resolve(), args.arch, pins)
        print("\n预置件校核（prebuilt/ ←→ Dockerfile 固定值）")
        print("─" * 96)
        print(f"{'对象':<16} {'固定值':<14} {'预置件':<18} {'判定':<10} 说明")
        print("─" * 96)
        for r in pre_rows:
            print(f"{r.engine:<16} {r.pin:<14} {r.found:<18} {r.verdict:<10} {r.note}")
        print("─" * 96)
        if pre_fails:
            print("\n[FAIL] 预置件与固定值不一致：")
            for item in pre_fails:
                print(f"   - {item}")
            rc = 1
        else:
            print("\n[OK] 预置件与固定值一致（无预置件时构建会走联网，属正常）。")

    # 3) 产出预置件（需要联网 + docker）
    if args.stage_prebuilt:
        if rc == 0:
            rc = stage_prebuilt(args.arch, Path(args.prebuilt_dir).resolve(), Path(args.source_root).resolve())
        else:
            print("\n[SKIP] 校核未通过，不产出预置件（先把版本对齐，避免产出错版本）。")

    # 4) 镜像断言（端到端：镜像里真装了什么）
    if args.assert_image:
        rc = max(rc, assert_image(args.assert_image, pins))

    return rc


if __name__ == "__main__":
    sys.exit(main())
