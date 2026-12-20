"""上游规则同步器。

从公网权威源（或任意 HTTP 源）拉取最新规则/特征数据到 staging 目录，
随后由 publisher 生成新版本与更新包。

设计约束：
- 每个子源独立失败（失败不影响其他源，与平台 refresh_libpack 管线一致）；
- 只依赖 Python 标准库，规则库服务保持零重依赖部署；
- upstream 配置以 JSON 存在 channels.upstream，运维可直接改库调整源。

可靠性/体量优化（相对首版的增强）：
- **条件请求缓存**：ETag/Last-Modified 命中 304 时直接复用上次下载体，
  重复同步不再重复拉大包；网络抖动时若存在缓存则降级使用旧数据；
- **流式下载**：OSV/MALICIOUS zip 等大文件分块写盘，避免内存峰值；
- **EPSS Top N 可配**：``upstream.epss_top`` 控制保留条数（默认 50000）。

支持的 upstream 类型：
  composite      {"type":"composite","sources":[<下述任意>...]}
  url-files      {"type":"url-files","files":[{"url":...,"path":<staging相对路径>}]}
  github-tarball {"type":"github-tarball","url":...,"strip_components":1}
  osv            {"type":"osv","ecosystems":["PyPI","npm",...]}
  platform       {"type":"platform","sources":["eol","license","malicious","kev","epss"],
                  "epss_top": 50000}
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import logging
import os
import shutil
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

USER_AGENT = "opensca-rulehub/1.0"
HTTP_TIMEOUT = 90
RETRY_ATTEMPTS = 3
DOWNLOAD_CHUNK = 1024 * 1024
DEFAULT_EPSS_TOP = 50000
# 单文件下载体积上限（MB）：误配超大源（如 OSV npm 生态 GB 级）时中止，防磁盘写满
MAX_DOWNLOAD_MB = int(os.getenv("RULEHUB_MAX_DOWNLOAD_MB", "2048"))

EOL_PRODUCTS = {
    "pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven",
    "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine",
    "redhat": "rhel", "centos": "centos", "rocky-linux": "rocky-linux",
    "amazon-linux": "amazon-linux", "php": "php", "net": "dotnet", "rails": "rails",
}


class SyncError(Exception):
    """同步失败（含各子源失败明细）。"""


# ── HTTP 基础设施：条件请求缓存 + 流式下载 ────────────────────────

def _cache_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def _read_meta(cache_dir: Path, url: str) -> dict:
    meta = cache_dir / f"{_cache_key(url)}.meta"
    if meta.is_file():
        try:
            return json.loads(meta.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _write_meta(cache_dir: Path, url: str, validators: dict) -> None:
    meta = cache_dir / f"{_cache_key(url)}.meta"
    meta.write_text(json.dumps({"url": url, "validators": validators},
                               ensure_ascii=False), encoding="utf-8")


def _cond_headers(validators: dict) -> dict:
    headers = {"User-Agent": USER_AGENT}
    etag = validators.get("ETag")
    modified = validators.get("Last-Modified")
    if etag:
        headers["If-None-Match"] = etag
    if modified:
        headers["If-Modified-Since"] = modified
    return headers


def _validators_from(resp_headers: Any) -> dict:
    out = {}
    for k in ("ETag", "Last-Modified"):
        v = resp_headers.get(k)
        if v:
            out[k] = v
    return out


class _NotModified(Exception):
    """服务端返回 304。"""


def _open_url(url: str, headers: dict, timeout: int) -> Any:
    req = urllib.request.Request(url, headers=headers)
    return urllib.request.urlopen(req, timeout=timeout)


def _request_once(url: str, cache_dir: Path | None, timeout: int,
                  attempts: int = RETRY_ATTEMPTS) -> tuple[Any, Path | None]:
    """执行一次带条件请求语义的 GET。

    Returns:
        (response, cached_body_path) — 304 时 response 为 None；
        cached_body_path 为缓存体路径（304 或降级时非空）。
    Raises:
        SyncError: 无缓存兜底且重试后仍失败。
    """
    meta = _read_meta(cache_dir, url) if cache_dir else {}
    validators = meta.get("validators") or {}
    cached_body = (cache_dir / f"{_cache_key(url)}.body") if cache_dir else None
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            resp = _open_url(url, _cond_headers(validators), timeout)
            if resp.status == 304 or getattr(resp, "code", 200) == 304:
                return None, cached_body if (cached_body and cached_body.is_file()) else None
            return resp, None
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                if cached_body and cached_body.is_file():
                    return None, cached_body
                # 无缓存却 304（罕见），清掉 validator 强制全量重取
                validators = {}
                last_exc = exc
                continue
            raise SyncError(f"HTTP {exc.code}: {url}") from exc
        except Exception as exc:  # noqa: BLE001 - 网络抖动重试
            last_exc = exc
            logger.warning("下载失败(第%d次): %s: %s", attempt + 1, url, exc)
            if attempt + 1 < RETRY_ATTEMPTS:
                time.sleep(2 * (attempt + 1))
    # 全部重试失败：存在缓存则降级使用旧数据（可用性优先）
    if cached_body and cached_body.is_file():
        logger.warning("下载失败，降级使用缓存(可能过期): %s", url)
        return None, cached_body
    raise SyncError(f"下载失败: {url}: {last_exc}") from last_exc


def http_get(url: str, attempts: int = RETRY_ATTEMPTS,
             timeout: int = HTTP_TIMEOUT, cache_dir: Path | None = None) -> bytes:
    """GET 小文件（JSON/CSV 等），带条件请求缓存与缓存降级。"""
    resp, cached = _request_once(url, cache_dir, timeout, attempts=attempts)
    if resp is None:
        assert cached is not None
        return cached.read_bytes()
    body = resp.read()
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / f"{_cache_key(url)}.body").write_bytes(body)
        _write_meta(cache_dir, url, _validators_from(resp.headers))
    return body


def download_file(url: str, dest: Path, cache_dir: Path | None = None,
                  timeout: int = HTTP_TIMEOUT,
                  max_bytes: int = MAX_DOWNLOAD_MB * 1024 * 1024) -> Path:
    """流式下载大文件到 dest（分块写盘，不占大内存），带条件请求缓存。

    安全护栏：响应体超过 ``max_bytes``（默认 RULEHUB_MAX_DOWNLOAD_MB=2048MB）
    时中止并删除半成品，防止误配置把磁盘写满（OSV npm 等生态体积可达 GB 级）。

    Returns:
        dest（内容可用时一定存在）
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp, cached = _request_once(url, cache_dir, timeout)
    if resp is None:
        assert cached is not None
        if max_bytes and cached.stat().st_size > max_bytes:
            raise SyncError(f"缓存体超过下载上限 {max_bytes // 1024 // 1024}MB: {url}")
        shutil.copyfile(cached, dest)
        return dest
    declared = int(resp.headers.get("Content-Length") or 0)
    if max_bytes and declared > max_bytes:
        raise SyncError(f"响应体声明大小 {declared // 1024 // 1024}MB 超过下载上限 "
                        f"{max_bytes // 1024 // 1024}MB: {url}（可用 RULEHUB_MAX_DOWNLOAD_MB 调整）")
    tmp = dest.with_suffix(dest.suffix + ".part")
    written = 0
    try:
        with open(tmp, "wb") as f, resp:
            while chunk := resp.read(DOWNLOAD_CHUNK):
                written += len(chunk)
                if max_bytes and written > max_bytes:
                    raise SyncError(f"响应体超过下载上限 {max_bytes // 1024 // 1024}MB: {url}"
                                    f"（已写入 {written // 1024 // 1024}MB，可用 "
                                    f"RULEHUB_MAX_DOWNLOAD_MB 调整）")
                f.write(chunk)
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)  # 半成品立即清理，不占盘
        raise
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dest, cache_dir / f"{_cache_key(url)}.body")
        _write_meta(cache_dir, url, _validators_from(resp.headers))
    return dest


# ── platform 内置情报源（与平台 libpack_refresh 同 schema） ──────────

def _fetch_eol(cfg: dict, cache_dir: Path | None) -> dict[str, bytes]:
    """endoflife.date → eol-db.json（仅保留已 EOL 或 90 天内将 EOL 的周期）。

    每产品请求单次尝试不重试：endoflife.date 限流时 17+ 产品串行重试会把同步
    拖到 10 分钟以上；失败产品直接跳过（缓存降级/merge 保留上次数据兜底），
    单源快速完成，其余子源不受影响。
    """
    products = {}
    try:
        raw = http_get("https://endoflife.date/api/all.json", cache_dir=cache_dir,
                       attempts=1)
    except SyncError as exc:
        logger.warning("eol 列表获取失败（限流?），本子源跳过: %s", exc)
        return {}
    for name in json.loads(raw):
        if isinstance(name, str) and (name in EOL_PRODUCTS or "/" not in name):
            products[name] = True
    out = []
    for product in products:
        try:
            cycles = json.loads(http_get(
                f"https://endoflife.date/api/{product}.json", cache_dir=cache_dir,
                attempts=1))
        except Exception as exc:  # noqa: BLE001 - 单产品失败跳过
            logger.warning("eol 产品获取失败 %s: %s", product, exc)
            continue
        eco = EOL_PRODUCTS.get(product, product)
        for cycle in cycles or []:
            eol = str((cycle or {}).get("eol") or "")
            if not eol:
                continue
            try:
                eol_ts = time.mktime(time.strptime(eol[:10], "%Y-%m-%d"))
            except ValueError:
                continue
            if eol_ts > time.time() + 90 * 86400:
                continue
            out.append({
                "ecosystem": eco, "package": product,
                "version": str(cycle.get("cycle") or ""),
                "max_safe_version": str(cycle.get("latest") or ""),
                "eol_date": eol[:7],
            })
    return {"eol-db.json": json.dumps(out, ensure_ascii=False).encode("utf-8")}


def _fetch_license(cfg: dict, cache_dir: Path | None) -> dict[str, bytes]:
    """SPDX license-list-data → license_db.json（平台 schema）。"""
    raw = http_get(
        "https://raw.githubusercontent.com/spdx/license-list-data/main/json/licenses.json",
        cache_dir=cache_dir)
    data = json.loads(raw)
    licenses = [{
        "spdx_id": it.get("licenseId", ""), "name": it.get("name", ""),
        "osi_approved": bool(it.get("isOsiApproved", False)),
    } for it in data.get("licenses", []) if it.get("licenseId")]
    payload = {"source": "spdx-license-list-data", "fetched_at": time.strftime("%Y-%m-%d"),
               "licenses": licenses}
    return {"license_db.json": json.dumps(payload, ensure_ascii=False).encode("utf-8")}


MALICIOUS_TARBALL_URL = (
    "https://codeload.github.com/ossf/malicious-packages/tar.gz/refs/heads/main")


def _fetch_malicious(cfg: dict, cache_dir: Path | None,
                     staging: Path | None = None) -> dict[str, bytes | Path]:
    """ossf/malicious-packages（OSV 恶意包报告上游聚合仓库）→ malicious_packages.json。

    为什么不用 osv-vulnerabilities GCS 的 MALICIOUS/all.zip：该路径实际不存在
    （MALICIOUS 不是可批量下载的生态，实测 404）；上游权威数据是
    ossf/malicious-packages 仓库的 osv/malicious/ 报告集，tarball 流式落盘后
    逐 member 解析，不整体载入内存。
    """
    url = str(cfg.get("malicious_tarball_url") or MALICIOUS_TARBALL_URL)
    if staging is not None:
        tar_path = download_file(url, staging / ".osv-malicious.tar.gz",
                                 cache_dir=cache_dir)
        try:
            names = _malicious_names_from_repo_tarball(tar_path)
        finally:
            # 临时 tar 不能残留在 staging，否则会被误发布进版本内容
            tar_path.unlink(missing_ok=True)
    else:
        raw = http_get(url, cache_dir=cache_dir)
        names = _malicious_names_from_repo_bytes(raw)
    payload = {"source": "ossf-malicious-packages", "fetched_at": time.strftime("%Y-%m-%d"),
               "packages": names}
    return {"malicious_packages.json":
            json.dumps(payload, ensure_ascii=False).encode("utf-8")}


def _malicious_names_from_repo_tarball(tar_path: Path) -> list[dict]:
    import tarfile
    with tarfile.open(tar_path, "r:gz") as tf:
        return _malicious_names_from_repo(tf)


def _malicious_names_from_repo_bytes(raw: bytes) -> list[dict]:
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        return _malicious_names_from_repo(tf)


def _malicious_names_from_repo(tf: tarfile.TarFile) -> list[dict]:
    """遍历 osv/malicious/ 报告集，聚合受影响包（生态标准化 + 去重）。"""
    names: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for member in tf.getmembers():
        if not member.isfile() or not member.name.endswith(".json"):
            continue
        if "/osv/malicious/" not in member.name:
            continue
        f = tf.extractfile(member)
        if f is None:
            continue
        try:
            doc = json.loads(f.read().decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - 单条坏数据跳过
            continue
        names = _collect_from_osv_doc(doc, names, seen)
    return names


def _collect_from_osv_doc(doc: dict, names: list[dict],
                          seen: set[tuple[str, str]]) -> list[dict]:
    """从单条 OSV 报告提取受影响包（withdrawn 的撤回报告跳过）。"""
    if doc.get("withdrawn"):
        return names
    for aff in (doc.get("affected") or []):
        pkg = (aff.get("package") or {})
        eco = str(pkg.get("ecosystem") or "").split("-")[0].lower()
        name = str(pkg.get("name") or "")
        if eco and name and (eco, name) not in seen:
            seen.add((eco, name))
            names.append({"ecosystem": eco, "name": name})
    return names
    return names


def _fetch_kev(cfg: dict, cache_dir: Path | None) -> dict[str, bytes]:
    """CISA KEV JSON feed → kev.json。"""
    raw = http_get(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        cache_dir=cache_dir)
    data = json.loads(raw)
    payload = {"source": "cisa-kev", "fetched_at": time.strftime("%Y-%m-%d"),
               "count": data.get("count", 0), "vulnerabilities": data.get("vulnerabilities", [])}
    return {"kev.json": json.dumps(payload, ensure_ascii=False).encode("utf-8")}


def _fetch_epss(cfg: dict, cache_dir: Path | None) -> dict[str, bytes]:
    """FIRST EPSS 全量 CSV(gzip) → epss-top.json（Top N 可配，默认 50000）。"""
    top_n = int(cfg.get("epss_top") or DEFAULT_EPSS_TOP)
    raw = gzip.decompress(http_get(
        "https://epss.cyentia.com/epss_scores-current.csv.gz", cache_dir=cache_dir))
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8", errors="replace")))
    scores = []
    for row in reader:
        cve = (row.get("cve") or "").strip()
        if not cve.startswith("CVE-"):
            continue
        scores.append({"cve": cve, "epss": float(row.get("epss") or 0),
                       "percentile": float(row.get("percentile") or 0)})
    scores.sort(key=lambda x: x["epss"], reverse=True)
    payload = {"source": "first-epss", "fetched_at": time.strftime("%Y-%m-%d"),
               "top": scores[:top_n]}
    return {"epss-top.json": json.dumps(payload, ensure_ascii=False).encode("utf-8")}


PLATFORM_SOURCES: dict[str, Callable[[dict, Path | None], dict[str, bytes]]] = {
    "eol": _fetch_eol,
    "license": _fetch_license,
    "malicious": _fetch_malicious,
    "kev": _fetch_kev,
    "epss": _fetch_epss,
}


# ── 通用源类型 ────────────────────────────────────────────────────

def _fetch_url_files(cfg: dict, cache_dir: Path | None,
                     staging: Path | None = None) -> dict[str, bytes | Path]:
    out: dict[str, bytes | Path] = {}
    for item in cfg.get("files", []):
        path = str(item.get("path") or "").strip()
        url = str(item.get("url") or "").strip()
        if not path or not url or ".." in Path(path).parts:
            raise SyncError(f"url-files 配置非法: {item}")
        if staging is not None:
            # 任意大小：流式落盘到 staging 目标位置
            out[path] = download_file(url, staging / path, cache_dir=cache_dir)
        else:
            out[path] = http_get(url, cache_dir=cache_dir)
    return out


def _fetch_github_tarball(cfg: dict, cache_dir: Path | None,
                          staging: Path | None = None) -> dict[str, bytes]:
    """下载 tar.gz（标准库 tarfile），strip_components 去掉仓库根目录前缀。"""
    import tarfile
    url = str(cfg.get("url") or "")
    if staging is not None:
        tar_path = download_file(url, staging / ".source.tar.gz", cache_dir=cache_dir)
        try:
            with tarfile.open(tar_path, "r:gz") as tf:
                return _read_tar_members(tf, cfg)
        finally:
            # 临时 tar 不能残留在 staging，否则会被误发布进版本内容
            tar_path.unlink(missing_ok=True)
    raw = http_get(url, cache_dir=cache_dir)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        return _read_tar_members(tf, cfg)


def _read_tar_members(tf: tarfile.TarFile, cfg: dict) -> dict[str, bytes]:
    strip = int(cfg.get("strip_components", 1))
    include_prefix = str(cfg.get("include_prefix", "")).strip().strip("/")
    out: dict[str, bytes] = {}
    for member in tf.getmembers():
        if not member.isfile():
            continue
        parts = member.name.split("/")
        if len(parts) <= strip:
            continue
        rel = "/".join(parts[strip:])
        if include_prefix and not rel.startswith(include_prefix + "/"):
            continue
        f = tf.extractfile(member)
        if f is not None:
            out[rel] = f.read()
    return out


def _fetch_osv(cfg: dict, cache_dir: Path | None,
               staging: Path | None = None) -> dict[str, bytes | Path]:
    """OSV 按生态批量 zip → {生态}/all.zip（osv-scanner 离线库目录约定）。

    结构必须与 libpack 现状及 osv-scanner 默认缓存布局一致：
    ``osv/<Ecosystem>/all.zip``；单生态 zip 可达数百 MB（如 PyPI），流式落盘。
    """
    out: dict[str, bytes | Path] = {}
    for eco in cfg.get("ecosystems", []):
        eco = str(eco)
        url = f"https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
        rel = f"{eco}/all.zip"
        if staging is not None:
            out[rel] = download_file(url, staging / rel, cache_dir=cache_dir)
        else:
            out[rel] = http_get(url, cache_dir=cache_dir)
    return out


_FETCHERS: dict[str, Callable[..., dict[str, Any]]] = {
    "url-files": _fetch_url_files,
    "github-tarball": _fetch_github_tarball,
    "osv": _fetch_osv,
}


def run_sync(upstream: dict[str, Any], staging_dir: Path,
             cache_dir: Path | None = None) -> dict[str, Any]:
    """执行一次同步，产物写入 staging_dir。

    大文件类源（osv / url-files 大文件 / github-tarball）在提供 staging 时
    优先流式落盘；platform 的 zip 源亦然。

    Returns:
        {"written": [相对路径...], "failed": [{"source":..., "error":...}...]}

    Raises:
        SyncError: upstream 配置非法或全部子源失败。
    """
    staging = Path(staging_dir)
    staging.mkdir(parents=True, exist_ok=True)
    stype = str(upstream.get("type") or "")
    written: list[str] = []
    failed: list[dict] = []

    def _apply(produced: dict[str, bytes | Path], source_name: str) -> None:
        for rel, data in produced.items():
            if ".." in Path(rel).parts:
                raise SyncError(f"非法相对路径: {rel}")
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, Path):
                # 流式产物：已在目标位置则跳过；否则移动（同盘 move 原子且零拷贝）
                if not data.is_absolute():
                    data = Path(data).resolve()
                if data != target.resolve():
                    os.replace(data, target)
            else:
                target.write_bytes(data)
            written.append(rel)
        logger.info("子源完成 %s: %d 个文件", source_name, len(produced))

    if stype == "platform":
        wanted = upstream.get("sources") or list(PLATFORM_SOURCES)
        for name in wanted:
            fn = PLATFORM_SOURCES.get(str(name))
            if fn is None:
                failed.append({"source": name, "error": "未知内置源"})
                continue
            try:
                if str(name) == "malicious":
                    produced = fn(upstream, cache_dir, staging)
                else:
                    produced = fn(upstream, cache_dir)
                _apply(produced, f"platform/{name}")
            except Exception as exc:  # noqa: BLE001 - 每源独立失败
                logger.error("platform 子源 %s 失败: %s", name, exc)
                failed.append({"source": f"platform/{name}", "error": str(exc)[:500]})
    elif stype == "composite":
        for sub in upstream.get("sources", []):
            try:
                # 必须收集子源返回值：丢弄 written 会让外层恒为空（sync_job 判「未拉取到任何文件」
                # failed 并删除 staging），composite 永远无法发布版本。
                sub_result = run_sync(sub, staging, cache_dir=cache_dir)
                written.extend(sub_result.get("written", []))
                failed.extend(sub_result.get("failed", []))
            except Exception as exc:  # noqa: BLE001 - 每源独立失败
                failed.append({"source": json.dumps(sub, ensure_ascii=False)[:120],
                               "error": str(exc)[:500]})
    elif stype in _FETCHERS:
        try:
            _apply(_FETCHERS[stype](upstream, cache_dir, staging), stype)
        except Exception as exc:  # noqa: BLE001
            failed.append({"source": stype, "error": str(exc)[:500]})
    else:
        raise SyncError(f"不支持的 upstream 类型: {stype!r}")

    if not written and failed:
        raise SyncError(f"全部子源失败: {failed}")
    return {"written": written, "failed": failed}
