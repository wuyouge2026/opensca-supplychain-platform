#!/usr/bin/env python3
"""二进制指纹采集器（P1 ③ 第一步）。

**这个脚本只做一件事**：从公开发行渠道下载**真实制品**，解包，对其中"指纹文件"
（二进制/字节码）逐条计算 sha256，产出一份**可复核**的指纹库 JSON。

为什么强调"只做这一件事"：指纹库的价值不在字段多全，而在**每条记录都能被第三方独立复核**。
仓库里已经有一个反面教材（`core/engines/fingerprint_db.json`：键是许可证名、值是
`[23456789, 34567890, ...]` 这样的整数序列，全是构造数据）——它带来的不是"识别率低"，
而是"结果不可信且无法追责"。因此本脚本：**不生成、不推断、不补全**任何数据；
拿不到就把原因写进 `skipped[]`。

契约见 `.project/specs/binary-fingerprint-contract.md`；
本脚本内置同一套校验（`validate_payload`），**写盘前自检不通过就报错退出**。

用法：
    python scripts/collect_binary_fingerprints.py \
        --targets scripts/binary-fingerprint-targets.json \
        --out opensca_scanner/opensca_scanner/rules/binary-fingerprints.seed.json \
        --report artifacts/binary-fingerprints/collect-report.md
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# 判定口径必须与运行期（匹配器）**同一份实现**，否则采到的和查到的会悄悄错开。
# 因此这里直接引用包内模块；脚本要求从仓库根运行（python scripts/collect_binary_fingerprints.py）。
from opensca_scanner.core.analysis.binary_fingerprint import (  # noqa: E402
    has_binary_magic,
    is_fingerprint_worthy,
    is_native_binary,
    sha256_bytes,
)

SCHEMA_VERSION = "1.0"
GENERATOR = "collect_binary_fingerprints.py"
SOURCE_NOTE = "从公开发行渠道下载真实制品并逐文件计算 sha256；不含任何构造/随机数据"
USER_AGENT = "OpenSCA-fingerprint-collector/1.0 (+offline supply-chain assessment)"

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

#: PyPI wheel 选择优先级（当前解释器 3.12；依次回退，全都要求 x86_64 或 pure-python）
PYPI_TAG_PREFERENCE = ("cp312-manylinux", "cp311-manylinux", "cp310-manylinux", "manylinux", "py3-none-any")


def sha256_hex(data: bytes) -> str:
    """与运行期共用同一实现（见 binary_fingerprint.sha256_bytes），避免两边口径漂移。"""
    return sha256_bytes(data)


def normalize_member_path(path: str, strip_prefix: str = "") -> str:
    """把归档内路径规范成契约要求的形态（相对、`/` 分隔、不含 `..`）。"""
    cleaned = path.replace("\\", "/").lstrip("./")
    if strip_prefix and cleaned.startswith(strip_prefix):
        cleaned = cleaned[len(strip_prefix):]
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return ""
    return "/".join(parts)


def iter_archive_files(data: bytes, ecosystem: str) -> Iterator[tuple[str, bytes]]:
    """遍历制品内的文件。

    按魔数识别容器（不信任文件后缀）：ZIP（wheel/jar/npm 某些包）或 tar.gz（npm tarball/sdist）。
    """
    strip_prefix = "package/" if ecosystem == "npm" else ""
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                path = normalize_member_path(info.filename, strip_prefix)
                if not path:
                    continue
                try:
                    yield path, archive.read(info)
                except (zipfile.BadZipFile, OSError, RuntimeError):
                    continue  # 单个成员坏了不该让整条记录失败
        return

    if data[:2] == b"\x1f\x8b":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                path = normalize_member_path(member.name, strip_prefix)
                if not path:
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                yield path, handle.read()
        return

    raise ValueError("无法识别的制品容器（既不是 ZIP 也不是 tar.gz）")


def build_record(
    ecosystem: str,
    component: str,
    version: str,
    purl: str,
    provenance: dict[str, Any],
    files: Iterator[tuple[str, bytes]],
    max_files: int,
) -> tuple[dict[str, Any] | None, str | None]:
    """组装一条记录。

    Returns:
        (record, skip_reason)。两个返回值恰有一个非空：
        - 文件里没有任何"指纹文件" → (None, "no_fingerprint_files")：如实体现"该组件不提供二进制证据"，
          **不给一条空记录充数**；
        - 超过 `max_files` → 仍产出记录，但 `truncated=true` 且把被截数量写进 `filesTruncated`
          （静默截断会把"没采全"伪装成"采全了"）。
    一条记录最多收录 `max_files` 个文件；超过时**先按"原生库优先"排序再截断**——
    ```text
    为什么不能只按路径截断：一个 jar 里有 2000 个 .class 和 1 个 .so，
    按路径截断很可能把那个唯一的原生库切掉，恰好丢掉最有价值的证据。
    ```
    """
    entries: list[dict[str, Any]] = []
    for path, content in files:
        # 扩展名 或 内容魔数 —— 二者之一成立即视为二进制/字节码
        if not (is_fingerprint_worthy(path) or has_binary_magic(content)):
            continue
        entries.append({"path": path, "bytes": len(content), "sha256": sha256_hex(content)})

    if not entries:
        return None, "no_fingerprint_files"

    # 原生库优先，其次字节码；同组内按路径升序（结果可复现，不受归档遍历顺序影响）
    entries.sort(key=lambda item: (0 if is_native_binary(item["path"]) else 1, item["path"]))
    truncated = max(0, len(entries) - max_files)
    entries = entries[:max_files]

    record = {
        "ecosystem": ecosystem,
        "component": component,
        "version": version,
        "purl": purl,
        "provenance": provenance,
        "files": entries,
        "truncated": truncated > 0,
        "filesTruncated": truncated,
    }
    return record, None


def validate_payload(payload: dict[str, Any]) -> list[str]:
    """按契约自检，返回问题列表（空列表 = 通过）。

    这里刻意不依赖 jsonschema：采集脚本要能在最裸的环境里跑（离线包交付场景），
    校验规则必须自带、可读、可测。
    """
    problems: list[str] = []

    if payload.get("schemaVersion") != SCHEMA_VERSION:
        problems.append(f"schemaVersion 必须是 {SCHEMA_VERSION}")
    if not _TS.match(str(payload.get("generatedAt", ""))):
        problems.append("generatedAt 必须是 UTC 秒级 ISO8601（YYYY-MM-DDTHH:MM:SSZ）")
    for key in ("generator", "sourceNote"):
        if not str(payload.get(key, "")).strip():
            problems.append(f"{key} 不能为空")

    limits = payload.get("limits") or {}
    for key in ("maxArchiveBytes", "maxFilesPerRecord"):
        if not isinstance(limits.get(key), int) or limits[key] <= 0:
            problems.append(f"limits.{key} 必须是正整数")

    records = payload.get("records")
    skipped = payload.get("skipped")
    if not isinstance(records, list) or not isinstance(skipped, list):
        problems.append("records / skipped 必须是数组")
        return problems

    seen: set[tuple[str, str, str]] = set()
    total_files = 0
    total_bytes = 0
    for index, record in enumerate(records):
        where = f"records[{index}]"
        key = (record.get("ecosystem"), record.get("component"), record.get("version"))
        if not all(isinstance(item, str) and item for item in key):
            problems.append(f"{where}: ecosystem/component/version 不能为空")
            continue
        if record.get("ecosystem") not in ("npm", "pypi", "maven"):
            problems.append(f"{where}: 未知 ecosystem {record.get('ecosystem')}")
        if key in seen:
            problems.append(f"{where}: 记录重复 {key}")
        seen.add(key)
        if not str(record.get("purl", "")).startswith(f"pkg:{record.get('ecosystem')}/"):
            problems.append(f"{where}: purl 与 ecosystem 不一致")

        provenance = record.get("provenance") or {}
        if not str(provenance.get("sourceUrl", "")).startswith("https://"):
            problems.append(f"{where}: provenance.sourceUrl 必填且必须是 https")
        if not _TS.match(str(provenance.get("fetchedAt", ""))):
            problems.append(f"{where}: provenance.fetchedAt 格式错误")
        if not _HEX64.match(str(provenance.get("archiveSha256", ""))):
            problems.append(f"{where}: provenance.archiveSha256 必须是 64 位小写 hex")
        if not isinstance(provenance.get("archiveBytes"), int) or provenance.get("archiveBytes", 0) <= 0:
            problems.append(f"{where}: provenance.archiveBytes 必须是正整数")
        if "license" not in provenance:
            problems.append(f"{where}: provenance.license 必须存在（取不到就空串，不许省略）")
        total_bytes += provenance.get("archiveBytes", 0) if isinstance(provenance.get("archiveBytes"), int) else 0

        files = record.get("files")
        if not isinstance(files, list) or not files:
            problems.append(f"{where}: files 不能为空（空记录不该入库）")
            continue
        for file_index, entry in enumerate(files):
            path = str(entry.get("path", ""))
            if not path or path.startswith("/") or ".." in path.split("/") or "\\" in path:
                problems.append(f"{where}.files[{file_index}]: path 必须是制品内相对路径（/ 分隔）")
            if not _HEX64.match(str(entry.get("sha256", ""))):
                problems.append(f"{where}.files[{file_index}]: sha256 必须是 64 位小写 hex")
            if not isinstance(entry.get("bytes"), int) or entry["bytes"] < 0:
                problems.append(f"{where}.files[{file_index}]: bytes 必须是非负整数")
            total_files += 1
        if not record.get("truncated") and record.get("filesTruncated"):
            problems.append(f"{where}: filesTruncated>0 时 truncated 必须为 true")
        if record.get("truncated") and not record.get("filesTruncated"):
            problems.append(f"{where}: truncated=true 时必须写明被截文件数")

    for index, entry in enumerate(skipped):
        if not str(entry.get("reason", "")).strip():
            problems.append(f"skipped[{index}]: 必须写明原因（禁止静默丢弃）")

    stats = payload.get("stats") or {}
    expected = {
        "records": len(records),
        "skipped": len(skipped),
        "files": total_files,
        "archiveBytes": total_bytes,
        "targets": len(records) + len(skipped),
    }
    for key, value in expected.items():
        if stats.get(key) != value:
            problems.append(f"stats.{key} 与实际不符：声明 {stats.get(key)}，实际 {value}")

    return problems


# ── 网络层（只读、可缓存、失败即如实记录） ─────────────────────────


def http_get(url: str, timeout: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - 固定 https 公开源
        return response.read()


def http_head_size(url: str, timeout: int) -> int | None:
    """用 HEAD 拿声明体积，**下载前**就能判断是否超限。

    为什么要这一步：种子样本里特意放了几个"预期触发体积上限"的目标（prisma 引擎、
    onnxruntime、scipy）。没有预检就要先下 40–70MB 再丢弃，纯浪费；预检失败（服务端不支持 HEAD）
    返回 None，退回下载后再判——**不因为拿不到体积就放行**。
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            length = response.headers.get("Content-Length")
            return int(length) if length and length.isdigit() else None
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError):
        return None


def resolve_target(ecosystem: str, component: str, version: str, timeout: int) -> tuple[str, str, str, str]:
    """把一个 (ecosystem, component, version) 解析成 (下载地址, registry, license, 实际版本)。

    `version="latest"` 表示在**采集时**解析最新版本；这不是"不可复现"——记录里的
    `provenance.sourceUrl` + `archiveSha256` + `fetchedAt` 把这一次采集钉死了。

    许可证只从 registry 元数据取；取不到返回空串（**不猜**，与许可证策略同一口径）。
    """
    if ecosystem == "npm":
        endpoint = f"https://registry.npmjs.org/{component}/latest" if version == "latest" else f"https://registry.npmjs.org/{component}/{version}"
        meta = json.loads(http_get(endpoint, timeout))
        resolved = str(meta.get("version", "")).strip()
        url = (meta.get("dist") or {}).get("tarball", "")
        if not url:
            raise ValueError("npm 元数据里没有 dist.tarball")
        license_value = (meta.get("license") or meta.get("licenses") or "")
        if isinstance(license_value, dict):
            license_value = license_value.get("type", "")
        if isinstance(license_value, list):
            license_value = " OR ".join(str(item.get("type", item)) if isinstance(item, dict) else str(item) for item in license_value)
        return url, "registry.npmjs.org", str(license_value or ""), resolved or version

    if ecosystem == "pypi":
        endpoint = f"https://pypi.org/pypi/{component}/json" if version == "latest" else f"https://pypi.org/pypi/{component}/{version}/json"
        meta = json.loads(http_get(endpoint, timeout))
        resolved = str((meta.get("info") or {}).get("version", "")).strip()
        candidates = [item for item in meta.get("urls", []) if item.get("packagetype") == "bdist_wheel"]
        chosen = None
        for tag in PYPI_TAG_PREFERENCE:
            for item in sorted(candidates, key=lambda entry: entry.get("filename", "")):
                filename = item.get("filename", "")
                if tag in filename and (tag.endswith("any") or "x86_64" in filename):
                    chosen = item
                    break
            if chosen:
                break
        if not chosen:
            sdist = [item for item in meta.get("urls", []) if item.get("packagetype") == "sdist"]
            if not sdist:
                raise ValueError("PyPI 上该版本没有可用 wheel/sdist")
            chosen = sdist[0]
        info = meta.get("info") or {}
        license_value = str(info.get("license") or "").strip()
        if len(license_value) > 120:  # 多数项目这里塞的是整段许可证正文，不是标识符
            classifiers = [c for c in info.get("classifiers", []) if c.startswith("License ::")]
            license_value = classifiers[0].rsplit("::", 1)[-1].strip() if classifiers else ""
        return str(chosen.get("url", "")), "pypi.org", license_value, resolved or version

    if ecosystem == "maven":
        group, _, artifact = component.partition(":")
        if not artifact:
            raise ValueError("maven 坐标必须是 groupId:artifactId")
        resolved = version
        if version == "latest":
            metadata = http_get(
                f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/maven-metadata.xml", timeout
            ).decode("utf-8", "ignore")
            match = re.search(r"<release>(.*?)</release>", metadata) or re.search(r"<latest>(.*?)</latest>", metadata)
            if not match:
                raise ValueError("maven-metadata.xml 里没有 release/latest")
            resolved = match.group(1).strip()
        url = (
            f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{resolved}/"
            f"{artifact}-{resolved}.jar"
        )
        # POM 里的许可证块格式太杂（多许可证/自定义 URL），不解析、不猜，留空
        return url, "repo1.maven.org", "", resolved

    raise ValueError(f"不支持的 ecosystem: {ecosystem}")


def collect_one(
    target: dict[str, Any],
    cache_dir: Path,
    max_archive_bytes: int,
    max_files: int,
    timeout: int,
    require_native: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """采集单个目标 → (record, skipped)。二者恰有一个非空。"""
    ecosystem = target["ecosystem"]
    component = target["component"]
    version = str(target["version"])
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    skip = {"ecosystem": ecosystem, "component": component, "version": version}

    try:
        url, registry, license_value, resolved_version = resolve_target(ecosystem, component, version, timeout)
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, json.JSONDecodeError, TimeoutError) as exc:
        return None, {**skip, "reason": f"resolve_failed: {type(exc).__name__}: {exc}"}

    if not url:
        return None, {**skip, "reason": "resolve_failed: 没有下载地址"}
    if resolved_version != version:
        # 版本在采集时解析得到，记录里用**实际版本**，并把解析前的写法留在 skipped 之外（不是失败）
        version = resolved_version
        skip["version"] = version

    # 带宽守卫：纯 Python 包（py3-none-any wheel）里不可能有原生库，
    # 大规模扫目标时先按文件名判断，直接跳过下载。
    if require_native and ecosystem == "pypi" and "-py3-none-any.whl" in url.rsplit("/", 1)[-1]:
        return None, {**skip, "reason": "not_native: 纯 Python wheel（py3-none-any），不含原生库"}

    declared_bytes = http_head_size(url, timeout)
    if declared_bytes is not None and declared_bytes > max_archive_bytes:
        return None, {
            **skip,
            "reason": (
                f"archive_too_large(declared): {declared_bytes / 1048576:.1f}MB > "
                f"{max_archive_bytes / 1048576:.1f}MB"
            ),
        }

    cache_file = Path(cache_dir) / f"{sha256_hex(url.encode())[:16]}-{url.rsplit('/', 1)[-1]}"
    try:
        if cache_file.exists():
            data = cache_file.read_bytes()
        else:
            data = http_get(url, timeout)
            cache_dir.mkdir(parents=True, exist_ok=True)
            cache_file.write_bytes(data)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        return None, {**skip, "reason": f"download_failed: {type(exc).__name__}: {exc}"}

    if len(data) > max_archive_bytes:
        return None, {
            **skip,
            "reason": f"archive_too_large: {len(data) / 1048576:.1f}MB > {max_archive_bytes / 1048576:.1f}MB",
        }

    purl = (
        f"pkg:npm/{component}@{version}"
        if ecosystem == "npm"
        else f"pkg:pypi/{component}@{version}"
        if ecosystem == "pypi"
        else f"pkg:maven/{component.replace(':', '/')}@{version}"
    )
    provenance = {
        "registry": registry,
        "sourceUrl": url,
        "fetchedAt": stamp,
        "archiveSha256": sha256_hex(data),
        "archiveBytes": len(data),
        "license": license_value,
    }

    try:
        record, reason = build_record(
            ecosystem, component, version, purl, provenance, iter_archive_files(data, ecosystem), max_files
        )
    except (tarfile.TarError, zipfile.BadZipFile, ValueError, OSError) as exc:
        return None, {**skip, "reason": f"extract_failed: {type(exc).__name__}: {exc}"}

    if record is None:
        return None, {**skip, "reason": reason or "unknown"}
    return record, None


def write_report(path: Path, payload: dict[str, Any], targets: int, elapsed: float) -> None:
    records = payload["records"]
    by_ecosystem: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_ecosystem.setdefault(record["ecosystem"], []).append(record)

    lines = [
        "# 二进制指纹采集报告（种子样本）",
        "",
        f"- 采集时间：{payload['generatedAt']}　目标数：{targets}　耗时：{elapsed:.1f}s",
        f"- 产出：**{len(records)} 条记录 / {payload['stats']['files']} 个指纹文件**，"
        f"归档合计 {payload['stats']['archiveBytes'] / 1048576:.1f}MB，跳过 {len(payload['skipped'])} 项",
        "",
        "> **这是种子样本，不是生产指纹库**。生产级全量库由 libpack 的 `platform/binary-fingerprints/` 分发；",
        "> 引用本样本时必须在同一份报告里给出匹配器的**未识别比例**，不得只展示命中项。",
        "",
        "## 分组覆盖",
        "",
        "| 生态 | 记录 | 指纹文件 | 归档体积 |",
        "|---|---|---|---|",
    ]
    for ecosystem in sorted(by_ecosystem):
        group = by_ecosystem[ecosystem]
        files = sum(len(record["files"]) for record in group)
        size = sum(record["provenance"]["archiveBytes"] for record in group) / 1048576
        lines.append(f"| {ecosystem} | {len(group)} | {files} | {size:.1f}MB |")
    lines += ["", "## 跳过明细（不静默丢弃）", "", "| 目标 | 原因 |", "|---|---|"]
    if payload["skipped"]:
        for entry in payload["skipped"]:
            lines.append(f"| {entry['ecosystem']} {entry['component']}@{entry['version']} | {entry['reason']} |")
    else:
        lines.append("| —— | 无 |")

    # 把"没采到"的原因讲清楚——这直接决定了匹配器的未识别比例能压到多低
    meaning = {
        "no_fingerprint_files": "制品内没有二进制/字节码：多是安装时另下预编译产物（prebuild-install/node-pre-gyp），或把二进制放在可选平台子包",
        "archive_too_large": "归档实测超过体积上限",
        "archive_too_large(declared)": "按 HEAD 声明体积预判超限，未下载",
        "resolve_failed": "registry 元数据里找不到该版本/坐标",
        "download_failed": "下载失败（网络/源不可达）",
        "extract_failed": "解包失败（归档损坏或不支持的容器）",
    }
    reason_groups: dict[str, int] = {}
    for entry in payload["skipped"]:
        key = entry["reason"].split(":")[0].strip()
        reason_groups[key] = reason_groups.get(key, 0) + 1
    lines += ["", "## 覆盖边界（为什么有些组件没进来）", "", "| 跳过类型 | 数量 | 含义 |", "|---|---|---|"]
    for key, count in sorted(reason_groups.items(), key=lambda item: -item[1]):
        lines.append(f"| {key} | {count} | {meaning.get(key, '—')} |")
    npm_missing = sum(
        1 for entry in payload["skipped"] if entry["ecosystem"] == "npm" and entry["reason"] == "no_fingerprint_files"
    )
    if npm_missing:
        lines += [
            "",
            f"> 注意：跳过里 {npm_missing} 项是 npm 的「制品内无二进制」。npm 生态的预编译产物通常"
            "由安装脚本另行下载，或放在 `*-linux-x64-*` 这类可选平台子包中——**这类组件的二进制无法用"
            "「主包指纹」覆盖**。后续要么把采集目标扩展到平台子包，要么在匹配器里对这些包明确输出"
            "「无指纹可用」而不是计入未识别，否则未识别比例会被系统性高估。",
        ]

    lines += [
        "",
        "## 复核方式（契约红线）",
        "",
        "每条记录都带 `sourceUrl` + `fetchedAt` + `archiveSha256`：重新下载 `sourceUrl`，",
        "校验归档 sha256 是否一致，再解包比对文件级 sha256，即可独立验证本样本未被篡改、未被构造。",
        "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="按契约采集二进制指纹（真实制品，逐文件 sha256）")
    parser.add_argument("--targets", required=True, help="目标清单 JSON：{targets:[{ecosystem,component,version}]}")
    parser.add_argument("--out", required=True, help="产出指纹库 JSON 路径")
    parser.add_argument("--report", default="", help="采集报告 Markdown 路径（可选）")
    parser.add_argument("--cache", default=".cache/binary-fingerprints", help="制品缓存目录（可重复运行）")
    parser.add_argument("--max-archive-mb", type=float, default=25.0, help="单个制品体积上限（MB）")
    parser.add_argument("--max-files-per-record", type=int, default=200, help="单条记录最多收录文件数")
    parser.add_argument("--timeout", type=int, default=30, help="单次 HTTP 超时（秒）")
    parser.add_argument("--only", default="", help="只采某个生态（npm/pypi/maven），便于分批跑")
    parser.add_argument("--limit", type=int, default=0, help="最多采多少个目标（分批跑批用；0=不限制）")
    parser.add_argument(
        "--require-native",
        action="store_true",
        help="只采「含平台原生产物」的制品：先看元数据（PyPI wheel 标签），纯 Python 包直接跳过、"
        "**不下载**——大规模扫目标时省带宽的关键开关",
    )
    parser.add_argument(
        "--merge-into",
        default="",
        help="把本次结果合并进已有库（分批采集用）：按 (ecosystem, component, version) 去重，"
        "重复的记入 skipped 并说明原因，合并后重新做契约自检",
    )
    args = parser.parse_args(argv)

    target_file = Path(args.targets)
    raw = json.loads(target_file.read_text(encoding="utf-8"))
    targets = [item for item in raw.get("targets", []) if item.get("ecosystem") and item.get("component")]
    if args.only:
        targets = [item for item in targets if item["ecosystem"] == args.only]
    if args.limit:
        targets = targets[: args.limit]
    if not targets:
        print("没有可用目标", file=sys.stderr)
        return 2

    cache_dir = Path(args.cache)
    max_archive_bytes = int(args.max_archive_mb * 1048576)
    started = time.time()
    records: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for index, target in enumerate(targets, start=1):
        record, skip = collect_one(
            target,
            cache_dir,
            max_archive_bytes,
            args.max_files_per_record,
            args.timeout,
            require_native=args.require_native,
        )
        label = f"{target['ecosystem']}/{target['component']}@{target['version']}"
        if record:
            records.append(record)
            print(f"[{index}/{len(targets)}] OK   {label} ({len(record['files'])} files)")
        else:
            skipped.append(skip)
            print(f"[{index}/{len(targets)}] SKIP {label} -> {skip['reason']}")

    payload = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": GENERATOR,
        "sourceNote": SOURCE_NOTE,
        "limits": {"maxArchiveBytes": max_archive_bytes, "maxFilesPerRecord": args.max_files_per_record},
        "stats": {
            "targets": len(records) + len(skipped),
            "records": len(records),
            "skipped": len(skipped),
            "files": sum(len(record["files"]) for record in records),
            "archiveBytes": sum(record["provenance"]["archiveBytes"] for record in records),
        },
        "records": records,
        "skipped": skipped,
    }

    problems = validate_payload(payload)

    # 分批采集：把本次结果合并进已有库（同一生态同一坐标去重）
    merged_from = ""
    if args.merge_into:
        existing_path = Path(args.merge_into)
        if existing_path.exists():
            existing = json.loads(existing_path.read_text(encoding="utf-8"))
            seen = {(item["ecosystem"], item["component"], item["version"]) for item in existing.get("records", [])}
            for record in records:
                key = (record["ecosystem"], record["component"], record["version"])
                if key in seen:
                    skipped.append(
                        {
                            "ecosystem": record["ecosystem"],
                            "component": record["component"],
                            "version": record["version"],
                            "reason": "duplicate_of_existing: 已有库中已存在该坐标",
                        }
                    )
                    continue
                seen.add(key)
                existing.setdefault("records", []).append(record)
            existing.setdefault("skipped", []).extend(skipped)
            existing["generatedAt"] = payload["generatedAt"]
            existing["stats"] = {
                "targets": len(existing["records"]) + len(existing["skipped"]),
                "records": len(existing["records"]),
                "skipped": len(existing["skipped"]),
                "files": sum(len(item["files"]) for item in existing["records"]),
                "archiveBytes": sum(item["provenance"]["archiveBytes"] for item in existing["records"]),
            }
            payload = existing
            merged_from = str(existing_path)
            problems = validate_payload(payload)

    if problems:
        print("契约自检未通过，不写盘：", file=sys.stderr)
        for problem in problems[:20]:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    elapsed = time.time() - started
    print(f"\n本次采到 {len(records)} 条 / 跳过 {len(skipped)} 项"
          + (f"；合并自 {merged_from}" if merged_from else ""))
    print(f"库现状：记录 {payload['stats']['records']} 条 / 指纹文件 {payload['stats']['files']} 个 "
          f"/ 归档 {payload['stats']['archiveBytes'] / 1048576:.1f}MB → {out_path}（{elapsed:.1f}s）")

    if args.report:
        write_report(Path(args.report), payload, len(targets), elapsed)
        print(f"报告 → {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())