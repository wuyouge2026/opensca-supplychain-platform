"""SQLite 元数据存储。

KISS：单文件 SQLite（WAL），每次操作独立短连接，跨线程安全。
对象（更新包 / 版本内容目录）落 ``settings.objects_dir``，元数据只记路径与校验和。
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS channels (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL DEFAULT 'upload',   -- upload / sync
    upstream    TEXT NOT NULL DEFAULT '',          -- 同步源配置(JSON)
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    channel       TEXT NOT NULL,
    version       TEXT NOT NULL,
    file_count    INTEGER NOT NULL DEFAULT 0,
    total_size    INTEGER NOT NULL DEFAULT 0,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    notes         TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(channel, version)
);
CREATE TABLE IF NOT EXISTS packages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    channel      TEXT NOT NULL,
    version      TEXT NOT NULL,
    kind         TEXT NOT NULL,                    -- full / incremental
    base_version TEXT NOT NULL DEFAULT '',
    filename     TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(channel, version, kind, base_version)
);
CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    channel     TEXT NOT NULL DEFAULT '',
    job_type    TEXT NOT NULL,                     -- sync / publish
    status      TEXT NOT NULL DEFAULT 'running',   -- running / done / failed
    detail      TEXT NOT NULL DEFAULT '',
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_versions_channel ON versions(channel, id DESC);
CREATE INDEX IF NOT EXISTS idx_packages_channel ON packages(channel, id DESC);
"""


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {k: row[k] for k in row.keys()}


class Store:
    """RuleHub 元数据存储（channels / versions / packages / jobs）。"""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    # ── channels ──────────────────────────────────────────────

    def create_channel(self, name: str, kind: str, upstream: str, description: str) -> dict[str, Any]:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO channels(name, kind, upstream, description) VALUES(?,?,?,?)",
                (name, kind, upstream, description),
            )
            return self.get_channel(name) if cur.rowcount else {}

    def get_channel(self, name: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM channels WHERE name=?", (name,)).fetchone()
            return _row_to_dict(row) if row else {}

    def list_channels(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM channels ORDER BY name").fetchall()
            out = []
            for r in rows:
                d = _row_to_dict(r)
                latest = conn.execute(
                    "SELECT version, created_at, file_count, total_size FROM versions "
                    "WHERE channel=? ORDER BY id DESC LIMIT 1", (d["name"],)).fetchone()
                d["latest_version"] = latest["version"] if latest else ""
                d["latest_created_at"] = latest["created_at"] if latest else ""
                d["version_count"] = conn.execute(
                    "SELECT COUNT(*) c FROM versions WHERE channel=?", (d["name"],)).fetchone()["c"]
                out.append(d)
            return out

    def update_channel_upstream(self, name: str, upstream: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE channels SET upstream=? WHERE name=?", (upstream, name))

    def update_channel_description(self, name: str, description: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE channels SET description=? WHERE name=?",
                         (description, name))

    def delete_channel(self, name: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM versions WHERE channel=?", (name,))
            conn.execute("DELETE FROM packages WHERE channel=?", (name,))
            cur2 = conn.execute("DELETE FROM channels WHERE name=?", (name,))
            return cur.rowcount + cur2.rowcount > 0

    # ── versions ──────────────────────────────────────────────

    def publish_version(self, channel: str, version: str, manifest: dict[str, Any],
                        notes: str = "") -> dict[str, Any]:
        """发布新版本（写 versions + full 包记录）。"""
        files = manifest.get("files", [])
        full_pkg = manifest.get("full_package", {})
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO versions(channel, version, file_count, total_size, manifest_json, notes) "
                "VALUES(?,?,?,?,?,?)",
                (channel, version, len(files), manifest.get("total_size", 0),
                 json.dumps(manifest, ensure_ascii=False), notes))
            if full_pkg:
                conn.execute(
                    "INSERT INTO packages(channel, version, kind, base_version, filename, sha256, size) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (channel, version, "full", "", full_pkg.get("filename", ""),
                     full_pkg.get("sha256", ""), full_pkg.get("size", 0)))
        return {"channel": channel, "version": version}

    def get_version(self, channel: str, version: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM versions WHERE channel=? AND version=?",
                               (channel, version)).fetchone()
            if not row:
                return {}
            d = _row_to_dict(row)
            d["manifest"] = json.loads(d.pop("manifest_json") or "{}")
            return d

    def latest_version(self, channel: str) -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT version FROM versions WHERE channel=? "
                               "ORDER BY id DESC LIMIT 1", (channel,)).fetchone()
            return row["version"] if row else ""

    def list_versions(self, channel: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT channel, version, file_count, total_size, notes, created_at "
                "FROM versions WHERE channel=? ORDER BY id DESC LIMIT ?",
                (channel, limit)).fetchall()
            return [_row_to_dict(r) for r in rows]

    def max_version_id(self, channel: str) -> int:
        """通道当前最大版本 id（无版本返回 0）。"""
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(id) m FROM versions WHERE channel=?",
                               (channel,)).fetchone()
            return int(row["m"] or 0) if row else 0

    def list_versions_before(self, channel: str, before_id_inclusive: int, keep: int) -> list[str]:
        """取需要清理的旧版本名（保留最近 keep 个，含指定 id 之前）。"""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT version FROM versions WHERE channel=? AND id<=? "
                "ORDER BY id DESC LIMIT -1 OFFSET ?",
                (channel, before_id_inclusive, keep)).fetchall()
            return [r["version"] for r in rows]

    # ── packages ──────────────────────────────────────────────

    def register_package(self, channel: str, version: str, kind: str, base_version: str,
                         filename: str, sha256: str, size: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO packages(channel, version, kind, base_version, "
                "filename, sha256, size) VALUES(?,?,?,?,?,?,?)",
                (channel, version, kind, base_version, filename, sha256, size))

    def get_package(self, channel: str, version: str, kind: str,
                    base_version: str = "") -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM packages WHERE channel=? AND version=? AND kind=? AND base_version=?",
                (channel, version, kind, base_version)).fetchone()
            return _row_to_dict(row) if row else {}

    # ── jobs ──────────────────────────────────────────────────

    def create_job(self, channel: str, job_type: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("INSERT INTO jobs(channel, job_type) VALUES(?,?)",
                               (channel, job_type))
            return int(cur.lastrowid or 0)

    def finish_job(self, job_id: int, status: str, detail: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE jobs SET status=?, detail=?, finished_at=datetime('now') "
                         "WHERE id=?", (status, detail[:4000], job_id))

    def get_job(self, job_id: int, stale_seconds: int = 0) -> dict[str, Any]:
        job = self._raw_job(job_id)
        if not job:
            return {}
        if job["status"] == "running":
            if stale_seconds > 0 and self._is_stale(job["started_at"], stale_seconds):
                # 懒清理：进程崩溃等遗留的 running 任务，查询时标记为失败
                self.finish_job(job_id, "failed",
                                f"任务超过 {stale_seconds}s 无进展，判定为僵死（超时懒清理）")
                return self._raw_job(job_id)
        return job

    def list_jobs(self, channel: str = "", limit: int = 20,
                  stale_seconds: int = 0) -> list[dict[str, Any]]:
        """任务历史（新→旧）；触发超时懒清理后返回最新状态。"""
        with self._connect() as conn:
            if channel:
                rows = conn.execute(
                    "SELECT id FROM jobs WHERE channel=? ORDER BY id DESC LIMIT ?",
                    (channel, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id FROM jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [self.get_job(r["id"], stale_seconds) for r in rows]

    def running_job(self, channel: str, stale_seconds: int = 0) -> dict[str, Any] | None:
        """通道当前运行中的任务（超时任务先懒清理再判定，避免永久卡住）。"""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id FROM jobs WHERE channel=? AND status='running' ORDER BY id DESC",
                (channel,)).fetchall()
        for r in rows:
            job = self.get_job(r["id"], stale_seconds)
            if job and job["status"] == "running":
                return job
        return None

    def _raw_job(self, job_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return _row_to_dict(row) if row else {}

    @staticmethod
    def _is_stale(started_at: str, stale_seconds: int) -> bool:
        """started_at 为 SQLite datetime('now') 的 UTC 字符串。"""
        if not started_at:
            return False
        try:
            started = datetime.strptime(started_at, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False
        started = started.replace(tzinfo=timezone.utc)
        return (time.time() - started.timestamp()) > stale_seconds
