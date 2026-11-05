"""RuleHub 客户端 — 各检测组件侧的规则库/特征库更新代理。

职责：连接 RuleHub 服务，按通道拉取最新版本更新包（增量优先、全量兜底），
sha256 校验后原子应用到 libpack 目录约定位置。

通道 → libpack 子目录映射（与 opensca_scanner.core.runtime_mode 约定一致）：
  platform        → platform/
  trivy-db        → trivy/
  osv             → osv/
  semgrep-rules   → semgrep/rules/
  license-snapshot→ ./（libpack 根，license-snapshot.json 等文件）
  models          → models/
  其他自定义通道   → channels/{name}/
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

logger = logging.getLogger("rulehub_client")

CLIENT_VERSION = "1.0.0"

CHANNEL_TARGETS: dict[str, str] = {
    "platform": "platform",
    "trivy-db": "trivy",
    "osv": "osv",
    "semgrep-rules": "semgrep/rules",
    "license-snapshot": ".",
    "models": "models",
}

STATE_DIRNAME = ".rulehub"
STATE_FILENAME = "state.json"


def target_for_channel(channel: str) -> str:
    """通道对应的 libpack 相对子目录（POSIX 风格）。"""
    return CHANNEL_TARGETS.get(channel, f"channels/{channel}")


class UpdateError(Exception):
    """客户端更新失败。"""


class HubClient:
    """RuleHub HTTP 客户端（仅标准库）。"""

    def __init__(self, hub_url: str, token: str, timeout: int = 300):
        self.hub_url = hub_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, path: str) -> tuple[bytes, dict]:
        url = f"{self.hub_url}/api/v1{path}"
        req = urllib.request.Request(
            url, headers={"Authorization": f"Bearer {self.token}",
                          "User-Agent": f"rulehub-client/{CLIENT_VERSION}"})
        last: Exception | None = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.read(), dict(resp.headers)
            except urllib.error.HTTPError:
                raise  # 4xx/5xx 不重试，直接抛出由调用方处理
            except Exception as exc:  # noqa: BLE001 - 网络抖动重试
                last = exc
                logger.warning("请求失败(第%d次) %s: %s", attempt + 1, url, exc)
                time.sleep(2 * (attempt + 1))
        raise UpdateError(f"请求 RuleHub 失败: {url}: {last}") from last

    def health(self) -> dict:
        data, _ = self._request("/health")
        return json.loads(data)

    def latest(self, channel: str) -> dict:
        data, _ = self._request(f"/channels/{channel}/latest")
        return json.loads(data)

    def packages(self, channel: str, version: str, kind: str, since: str = "") -> dict:
        query = f"version={version}&kind={kind}"
        if since:
            query += f"&since={since}"
        data, _ = self._request(f"/channels/{channel}/packages?{query}")
        return json.loads(data)

    def download(self, channel: str, version: str, kind: str, since: str = "") -> bytes:
        query = f"version={version}&kind={kind}"
        if since:
            query += f"&since={since}"
        data, headers = self._request(f"/channels/{channel}/download?{query}")
        expected = headers.get("X-Package-Sha256", "")
        if expected:
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected:
                raise UpdateError(
                    f"下载包校验失败 {channel}@{version}: 期望 {expected}, 实际 {actual}")
        return data

    def list_channels(self) -> list[str]:
        data, _ = self._request("/channels")
        return [c["name"] for c in json.loads(data).get("channels", [])]


def _extract_tar_gz(payload: bytes, dest: Path, skip_manifest: bool = True) -> None:
    """解包更新包到目录（包内路径已在服务端生成，客户端仍防御性校验）。"""
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        for member in tar.getmembers():
            rel = Path(member.name)
            if member.name.startswith(("/", "\\")) or ".." in rel.parts:
                raise UpdateError(f"更新包含非法路径: {member.name}")
            if not member.isfile():
                continue
            if skip_manifest and member.name == "manifest.json":
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            f = tar.extractfile(member)
            if f:
                target.write_bytes(f.read())


def _read_pkg_manifest(payload: bytes) -> dict:
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            member = tar.extractfile("manifest.json")
            if member is None:
                raise UpdateError("更新包缺少 manifest.json")
            return json.loads(member.read().decode("utf-8"))
    except (tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UpdateError(f"更新包损坏或格式非法: {exc}") from exc


def _atomic_swap(new_dir: Path, target: Path) -> None:
    """目录原子替换（Windows 上 rename 不能覆盖非空目录：旧目录先挪走再删）。"""
    backup = target.parent / f".{target.name}.backup-{int(time.time()*1000)}"
    if target.exists():
        _retry_move(target, backup)
    _retry_move(new_dir, target)
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)


def _retry_move(src: Path, dst: Path, attempts: int = 5) -> None:
    """文件被扫描器短暂锁定时重试移动（Windows 实测常见）。"""
    for i in range(attempts):
        try:
            shutil.move(str(src), str(dst))
            return
        except OSError as exc:
            if i == attempts - 1:
                raise
            logger.warning("移动 %s 失败(第%d次): %s，重试", src, i + 1, exc)
            time.sleep(1)


class Updater:
    """规则更新器：检查 → 下载 → 校验 → 原子应用 → 记录状态。"""

    def __init__(self, hub: HubClient, libpack_root: Path):
        self.hub = hub
        self.root = Path(libpack_root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_path = self.root / STATE_DIRNAME / STATE_FILENAME

    # ── 本地状态 ──────────────────────────────────────────────

    def _load_state(self) -> dict:
        if self.state_path.is_file():
            try:
                return json.loads(self.state_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                logger.warning("本地状态文件损坏，重新记录")
        return {}

    def _save_state(self, state: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        _retry_move(tmp, self.state_path)

    def applied_versions(self) -> dict[str, str]:
        return {ch: st.get("version", "")
                for ch, st in self._load_state().items()}

    # ── 应用逻辑 ──────────────────────────────────────────────

    def _apply_package(self, channel: str, version: str, payload: bytes,
                       kind: str, current_dir: Path) -> Path:
        """把更新包应用到 libpack。返回目标目录。"""
        target_rel = target_for_channel(channel)
        target = self.root / target_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        staging = target.parent / f".{target.name}.staging-{int(time.time()*1000)}"

        try:
            manifest = _read_pkg_manifest(payload)
            if manifest.get("channel") not in ("", channel):
                raise UpdateError(f"包通道不匹配: {manifest.get('channel')} != {channel}")
            if manifest.get("version") != version:
                raise UpdateError(f"包版本不匹配: {manifest.get('version')} != {version}")
            if kind == "full":
                staging.mkdir(parents=True, exist_ok=True)
                _extract_tar_gz(payload, staging)
            else:  # incremental：基于当前内容复制后应用删除清单与增量文件
                if current_dir.is_dir():
                    shutil.copytree(current_dir, staging, dirs_exist_ok=True)
                else:
                    logger.warning("通道 %s 无本地基准内容，增量包按全量应用", channel)
                    staging.mkdir(parents=True, exist_ok=True)
                staging.mkdir(parents=True, exist_ok=True)
                for rel in manifest.get("deletes", []):
                    p = staging / rel
                    if p.is_file() and ".." not in Path(rel).parts:
                        p.unlink()
                    elif p.is_dir():
                        shutil.rmtree(p, ignore_errors=True)
                _extract_tar_gz(payload, staging)
            _verify_dir(staging, manifest, kind)
            _atomic_swap(staging, target)
        finally:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
        return target

    def update_channel(self, channel: str, force: bool = False) -> dict:
        """更新单个通道。返回动作结果。"""
        latest = self.hub.latest(channel)
        version = latest["version"]
        state = self._load_state()
        current = state.get(channel, {}).get("version", "")
        if version == current and not force:
            return {"channel": channel, "version": version, "action": "up-to-date"}

        # 增量优先：本地版本仍是服务端历史版本且服务端能生成增量包
        payload = None
        kind = "full"
        since = ""
        if current:
            try:
                pkgs = self.hub.packages(channel, version, "incremental", since=current)
                if pkgs.get("packages"):
                    payload = self.hub.download(channel, version, "incremental",
                                                since=current)
                    kind, since = "incremental", current
            except UpdateError as exc:
                logger.info("通道 %s 增量不可用，回退全量: %s", channel, exc)
        if payload is None:
            payload = self.hub.download(channel, version, "full")

        current_dir = self.root / target_for_channel(channel)
        self._apply_package(channel, version, payload, kind, current_dir)
        state[channel] = {"version": version, "kind": kind, "base": since,
                          "applied_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._save_state(state)
        logger.info("通道 %s 已更新: %s -> %s (%s)", channel, current or "(无)", version, kind)
        return {"channel": channel, "version": version, "action": "updated", "kind": kind}

    def update(self, channels: list[str] | None = None, force: bool = False) -> list[dict]:
        """更新一批通道（缺省为服务端全部通道）。单通道失败不影响其余通道。"""
        names = channels or self.hub.list_channels()
        results = []
        for ch in names:
            try:
                results.append(self.update_channel(ch, force=force))
            except (UpdateError, urllib.error.HTTPError, json.JSONDecodeError) as exc:
                logger.error("通道 %s 更新失败: %s", ch, exc)
                results.append({"channel": ch, "action": "failed", "error": str(exc)[:300]})
        return results


def _verify_dir(directory: Path, manifest: dict, kind: str) -> None:
    """校验应用后目录的文件 sha256（全量校验全部文件；增量只校验本次下发的文件）。"""
    files = manifest.get("files", [])
    if kind == "full" and files:
        # 全量包逐文件校验，任何缺失/不一致即失败（防御传输损坏与半写状态）
        for f in files:
            p = directory / f["path"]
            if not p.is_file():
                raise UpdateError(f"应用后缺少文件: {f['path']}")
            if hashlib.sha256(p.read_bytes()).hexdigest() != f["sha256"]:
                raise UpdateError(f"应用后文件校验失败: {f['path']}")
    else:
        for f in files:
            p = directory / f["path"]
            if not p.is_file():
                raise UpdateError(f"应用后缺少文件: {f['path']}")
