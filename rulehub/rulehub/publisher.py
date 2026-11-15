"""版本发布与更新包管理。

职责：
1. 把 staging 目录发布为通道新版本（内容哈希幂等、生成全量包、清理旧版本）；
2. 按需生成并缓存相对历史版本的增量更新包。

对象存储布局（``settings.objects_dir`` 下）：
  {channel}/v-{version}/          版本完整内容
  {channel}/packages/full-{version}.tar.gz
  {channel}/packages/incr-{since}-to-{version}.tar.gz
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import threading
import time
from pathlib import Path

from .config import Settings
from .packaging import build_full_package, build_incremental_package, compute_manifest
from .store import Store

logger = logging.getLogger(__name__)

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# 版本目录/包名安全校验：防止路径穿越（外部输入 version / channel 时强制校验）


def validate_name(name: str, what: str = "标识") -> str:
    """校验通道名 / 版本号字符集（字母数字._-，防路径注入）。"""
    if not _SAFE_NAME.match(name or ""):
        raise ValueError(f"{what}仅允许字母数字与 . _ - （1~64 位）: {name!r}")
    return name


class Publisher:
    """版本发布器。多实例并发发布同一通道由进程内互斥锁保护。"""

    def __init__(self, store: Store, settings: Settings):
        self.store = store
        self.settings = settings
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def _channel_lock(self, channel: str) -> threading.Lock:
        with self._locks_guard:
            if channel not in self._locks:
                self._locks[channel] = threading.Lock()
            return self._locks[channel]

    def channel_dir(self, channel: str) -> Path:
        return self.settings.objects_dir / channel

    def version_dir(self, channel: str, version: str) -> Path:
        return self.channel_dir(channel) / f"v-{version}"

    def packages_dir(self, channel: str) -> Path:
        return self.channel_dir(channel) / "packages"

    # ── 发布 ──────────────────────────────────────────────────

    def publish_from_dir(self, channel: str, source_dir: Path, notes: str = "",
                         version: str = "", preserve_previous: bool = False) -> dict:
        """把目录内容发布为通道新版本。

        幂等：内容哈希与最新版本一致时直接返回已存在版本，不重复发布。

        Args:
            preserve_previous: **同步发布专用**——把上一版本中本次同步未覆盖的文件
                保留进新版本（sync 语义 = 只更新受管文件，不冲掉手动上传的
                平台自有规则，如 cn_vuln_db.json）；上传发布用 False（全量替换）。

        Returns:
            {"channel","version","created":bool,"file_count","total_size"}
        """
        validate_name(channel, "通道名")
        with self._channel_lock(channel):
            if preserve_previous:
                latest = self.store.latest_version(channel)
                if latest:
                    prev_dir = self.version_dir(channel, latest)
                    if prev_dir.is_dir():
                        merged = 0
                        for p in prev_dir.rglob("*"):
                            if not p.is_file():
                                continue
                            rel = p.relative_to(prev_dir)
                            if not (Path(source_dir) / rel).exists():
                                (Path(source_dir) / rel).parent.mkdir(parents=True,
                                                                      exist_ok=True)
                                shutil.copy2(p, Path(source_dir) / rel)
                                merged += 1
                        if merged:
                            logger.info("通道 %s 同步合并保留 %d 个非受管文件",
                                        channel, merged)
            manifest = compute_manifest(source_dir)
            content_hash = hashlib.sha256(
                json.dumps([f["sha256"] for f in manifest["files"]],
                           sort_keys=True).encode()).hexdigest()[:8]
            latest = self.store.latest_version(channel)
            if latest and latest.rsplit("-", 1)[-1] == content_hash:
                return {"channel": channel, "version": latest, "created": False,
                        "file_count": manifest["file_count"],
                        "total_size": manifest["total_size"]}
            if version:
                validate_name(version, "版本号")
                if self.store.get_version(channel, version):
                    raise ValueError(f"版本已存在: {channel}@{version}")
            else:
                version = f"{time.strftime('%Y%m%d-%H%M%S')}-{content_hash}"

            # 同秒同内容的历史版本冲突兜底：version 号相同即视为同一版本（幂等）
            if self.store.get_version(channel, version):
                return {"channel": channel, "version": version, "created": False,
                        "file_count": manifest["file_count"],
                        "total_size": manifest["total_size"]}
            version_target = self.version_dir(channel, version)
            version_target.parent.mkdir(parents=True, exist_ok=True)
            pkg_path = self.packages_dir(channel) / f"full-{version}.tar.gz"
            pkg = build_full_package(source_dir, pkg_path, channel, version, notes)
            # 打包成功后再落内容目录，保证入库版本一定可服务
            shutil.copytree(source_dir, version_target, dirs_exist_ok=True)
            self.store.publish_version(channel, version, pkg["manifest"], notes)
            self._prune_old_versions(channel)
            logger.info("通道 %s 发布版本 %s（%d 个文件, %.1f KB）",
                        channel, version, manifest["file_count"],
                        manifest["total_size"] / 1024)
            return {"channel": channel, "version": version, "created": True,
                    "file_count": manifest["file_count"],
                    "total_size": manifest["total_size"]}

    # ── 增量包 ────────────────────────────────────────────────

    # 增量包占比超过全量包该阈值时视为"增量无益"（如 trivy-db 这类单一大文件库，
    # 版本间差异即整个文件），拒绝生成并引导客户端回退全量，避免双倍传输与存储。
    INCREMENTAL_WORTH_RATIO = 0.8

    def get_incremental(self, channel: str, version: str, since: str) -> dict:
        """获取增量包（相对 since 版本），按需生成并缓存。"""
        validate_name(channel, "通道名")
        validate_name(version, "版本号")
        validate_name(since, "基准版本号")
        cached = self.store.get_package(channel, version, "incremental", since)
        cached_path = self.packages_dir(channel) / cached["filename"] if cached else None
        if cached and cached_path and cached_path.is_file():
            return cached
        base_dir = self.version_dir(channel, since)
        target_dir = self.version_dir(channel, version)
        if not base_dir.is_dir():
            raise FileNotFoundError(f"基准版本内容不存在（可能已按保留策略清理）: {since}，"
                                    f"请改用全量包")
        if not target_dir.is_dir():
            raise FileNotFoundError(f"目标版本内容不存在: {version}")
        incr_name = f"incr-{since}-to-{version}.tar.gz"
        pkg = build_incremental_package(base_dir, target_dir,
                                        self.packages_dir(channel) / incr_name,
                                        channel, version, since)
        # 增量无益护栏（按压缩前内容体积比，避免 gzip 压缩率失真）：
        # 变更内容超过目标内容总量一半时（单一大文件库的版本差异即整个文件），
        # 删除生成的包并引导客户端回退全量，避免双倍传输与存储。
        diff_total = sum(f["size"] for f in pkg["manifest"].get("files", []))
        target_total = pkg["manifest"].get("target_total_size", 0)
        if target_total and diff_total > target_total * self.INCREMENTAL_WORTH_RATIO:
            (self.packages_dir(channel) / incr_name).unlink(missing_ok=True)
            raise ValueError(
                f"变更内容({diff_total // 1024 // 1024}MB)超过目标内容"
                f"({target_total // 1024 // 1024}MB)的一半，增量无益，请使用全量包")
        self.store.register_package(channel, version, "incremental", since,
                                    pkg["filename"], pkg["sha256"], pkg["size"])
        return {"filename": pkg["filename"], "sha256": pkg["sha256"], "size": pkg["size"]}

    def package_path(self, channel: str, filename: str) -> Path:
        """更新包磁盘路径（文件名白名单校验，防路径穿越）。"""
        if not re.match(r"^(full|incr)-[A-Za-z0-9._-]+\.tar\.gz$", filename):
            raise ValueError(f"非法包文件名: {filename}")
        path = self.packages_dir(channel) / filename
        if not path.is_file():
            raise FileNotFoundError(f"更新包不存在: {filename}")
        return path

    # ── 清理 ──────────────────────────────────────────────────

    def _prune_old_versions(self, channel: str) -> None:
        """按保留策略清理旧版本内容目录与全量包（保留 KEEP_VERSIONS 个）。"""
        keep = int(self.settings.keep_versions)
        max_id = self.store.max_version_id(channel)
        stale = self.store.list_versions_before(channel, max_id, keep)
        for version in stale:
            vdir = self.version_dir(channel, version)
            if vdir.is_dir():
                shutil.rmtree(vdir, ignore_errors=True)
            pkg = self.store.get_package(channel, version, "full", "")
            if pkg:
                old = self.packages_dir(channel) / pkg["filename"]
                old.unlink(missing_ok=True)
            logger.info("清理通道 %s 旧版本 %s", channel, version)
