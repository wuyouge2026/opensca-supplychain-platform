"""RuleHub FastAPI 应用。

所有发布操作走 admin Token；查询/下载走 reader Token（各检测组件使用）。
"""

from __future__ import annotations

import io
import json
import logging
import shutil
import tarfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from . import __version__, API_PREFIX
from .admin_ui import ADMIN_PAGE_HTML
from .auth import TokenRegistry, require_admin, require_reader
from .config import Settings, load_settings, load_tokens
from .packaging import sha256_file
from .publisher import Publisher, validate_name
from .store import Store
from .sync_job import run_sync_job

logger = logging.getLogger(__name__)

# 首次启动时 seed 的默认通道（对齐平台 libpack 子目录约定）
DEFAULT_CHANNELS: list[dict[str, Any]] = [
    {"name": "platform", "kind": "sync",
     "upstream": {"type": "platform",
                  "sources": ["eol", "license", "malicious", "kev", "epss"]},
     "description": "平台自有规则：cn_vuln_db / malicious_packages / license_db / "
                    "eol-db / kev / epss 等（libpack platform/）"},
    {"name": "trivy-db", "kind": "upload", "upstream": {},
     "description": "Trivy 漏洞库 trivy.db（libpack trivy/，离线制作后上传）"},
    {"name": "osv", "kind": "sync",
     # ecosystems 默认留空：大生态（npm/PyPI）zip 可达 GB 级，运维按需显式配置，
     # 并可用 RULEHUB_MAX_DOWNLOAD_MB 控制单文件上限
     "upstream": {"type": "osv", "ecosystems": []},
     "description": "OSV-Scanner 离线漏洞库（libpack osv/）；需配置 ecosystems，"
                    "注意 npm/PyPI 等大生态 zip 体积 GB 级"},
    {"name": "semgrep-rules", "kind": "sync",
     "upstream": {"type": "github-tarball",
                  "url": "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/refs/heads/develop",
                  "strip_components": 1},
     "description": "Semgrep SAST 规则（libpack semgrep/rules/）"},
    {"name": "license-snapshot", "kind": "upload", "upstream": {},
     "description": "许可证快照 license-snapshot.json（libpack 根目录）"},
    {"name": "models", "kind": "upload", "upstream": {},
     "description": "NLP / AI 特征模型（libpack models/）"},
]


def _load_worker_app():
    """加载 Celery 应用（broker 模式）；独立函数便于测试替换。"""
    from .worker import celery_app  # 延迟导入：未配置 broker 时不加载 Celery

    return celery_app


def create_app(settings: Settings | None = None) -> FastAPI:
    """应用工厂（测试与部署共用）。"""
    settings = settings or load_settings()
    settings.ensure_dirs()
    store = Store(settings.db_path)
    publisher = Publisher(store, settings)

    app = FastAPI(
        title="RuleHub — 供应链安全评估平台规则库/特征库中心",
        version=__version__,
        docs_url=f"{API_PREFIX}/docs", openapi_url=f"{API_PREFIX}/openapi.json",
    )
    app.state.settings = settings
    app.state.store = store
    app.state.publisher = publisher
    app.state.tokens = TokenRegistry(load_tokens())

    def _seed_channels() -> None:
        if store.list_channels():
            return
        for ch in DEFAULT_CHANNELS:
            store.create_channel(ch["name"], ch["kind"],
                                 json.dumps(ch["upstream"], ensure_ascii=False),
                                 ch["description"])
        logger.info("已 seed %d 个默认通道", len(DEFAULT_CHANNELS))

    def _reap_stale_jobs() -> None:
        """启动时清理上次进程遗留的 running 任务（sync 在本进程内执行，
        进程重启即中断；残留 running 会永久阻塞该通道的防重入判定）。"""
        for job in store.list_jobs(stale_seconds=0):
            if job["status"] == "running":
                store.finish_job(job["id"], "failed",
                                 "服务重启导致同步任务中断，请重新触发")
                logger.warning("清理遗留 running 任务 #%d (%s)",
                               job["id"], job["channel"])

    _seed_channels()
    _reap_stale_jobs()

    # ── 健康检查（无认证，供探活） ────────────────────────────

    @app.get(f"{API_PREFIX}/health")
    def health() -> dict:
        return {"status": "ok", "service": "rulehub", "version": __version__}

    # ── 通道管理 ──────────────────────────────────────────────

    @app.get(f"{API_PREFIX}/channels", dependencies=[Depends(require_reader)])
    def list_channels() -> dict:
        return {"channels": store.list_channels()}

    @app.post(f"{API_PREFIX}/channels", dependencies=[Depends(require_admin)])
    def create_channel(body: dict) -> dict:
        name = str(body.get("name") or "").strip()
        try:
            validate_name(name, "通道名")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if store.get_channel(name):
            raise HTTPException(status_code=409, detail=f"通道已存在: {name}")
        kind = str(body.get("kind") or "upload")
        if kind not in ("upload", "sync"):
            raise HTTPException(status_code=400, detail="kind 仅支持 upload / sync")
        upstream = body.get("upstream") or {}
        ch = store.create_channel(name, kind, json.dumps(upstream, ensure_ascii=False),
                                  str(body.get("description") or ""))
        if ch.get("kind") == "sync" and body.get("publish_initial"):
            # 创建即发布当前空内容为首个版本，让客户端可以先订阅
            staging = settings.tmp_dir / f"init-{name}"
            staging.mkdir(parents=True, exist_ok=True)
            try:
                publisher.publish_from_dir(name, staging, notes="初始空版本")
            finally:
                shutil.rmtree(staging, ignore_errors=True)
        return {"channel": store.get_channel(name)}

    @app.patch(f"{API_PREFIX}/channels/{{name}}", dependencies=[Depends(require_admin)])
    def update_channel(name: str, body: dict) -> dict:
        """更新通道配置（upstream 同步源 / 描述）。

        典型用途：调整 osv 通道的 ecosystems（注意大生态体积）、
        裁剪 platform 通道的情报源清单。变更即时生效于下一次同步。
        """
        _get_channel_or_404(name)
        if "upstream" in body:
            if store.get_channel(name).get("kind") != "sync" and body["upstream"]:
                raise HTTPException(status_code=400, detail="upload 型通道不使用 upstream")
            if not isinstance(body["upstream"], dict):
                raise HTTPException(status_code=400, detail="upstream 必须是 JSON 对象")
            store.update_channel_upstream(name, json.dumps(body["upstream"], ensure_ascii=False))
        if "description" in body:
            store.update_channel_description(name, str(body["description"]))
        return {"channel": store.get_channel(name)}

    @app.delete(f"{API_PREFIX}/channels/{{name}}", dependencies=[Depends(require_admin)])
    def delete_channel(name: str) -> dict:
        try:
            validate_name(name, "通道名")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not store.delete_channel(name):
            raise HTTPException(status_code=404, detail=f"通道不存在: {name}")
        shutil.rmtree(publisher.channel_dir(name), ignore_errors=True)
        return {"deleted": name}

    # ── 版本与清单 ────────────────────────────────────────────

    def _get_channel_or_404(name: str) -> dict:
        ch = store.get_channel(name)
        if not ch:
            raise HTTPException(status_code=404, detail=f"通道不存在: {name}")
        return ch

    @app.get(f"{API_PREFIX}/channels/{{name}}/versions", dependencies=[Depends(require_reader)])
    def list_versions(name: str, limit: int = Query(50, ge=1, le=200)) -> dict:
        _get_channel_or_404(name)
        return {"channel": name, "versions": store.list_versions(name, limit)}

    @app.get(f"{API_PREFIX}/channels/{{name}}/latest", dependencies=[Depends(require_reader)])
    def latest(name: str) -> dict:
        _get_channel_or_404(name)
        version = store.latest_version(name)
        if not version:
            raise HTTPException(status_code=404, detail=f"通道尚无版本: {name}")
        return {"channel": name, "version": version,
                "detail": store.get_version(name, version)}

    @app.get(f"{API_PREFIX}/channels/{{name}}/manifest", dependencies=[Depends(require_reader)])
    def manifest(name: str, version: str = Query("")) -> dict:
        _get_channel_or_404(name)
        version = version or store.latest_version(name)
        detail = store.get_version(name, version)
        if not detail:
            raise HTTPException(status_code=404, detail=f"版本不存在: {name}@{version}")
        return {"channel": name, "version": version, "manifest": detail["manifest"]}

    @app.get(f"{API_PREFIX}/channels/{{name}}/packages", dependencies=[Depends(require_reader)])
    def packages(name: str, version: str = Query(""), kind: str = Query(""),
                 since: str = Query("")) -> dict:
        _get_channel_or_404(name)
        version = version or store.latest_version(name)
        if not store.get_version(name, version):
            raise HTTPException(status_code=404, detail=f"版本不存在: {name}@{version}")
        kind = kind or "full"
        if kind not in ("full", "incremental"):
            raise HTTPException(status_code=400, detail="kind 仅支持 full / incremental")
        out: list[dict] = []
        if kind == "full":
            pkg = store.get_package(name, version, "full", "")
            if pkg:
                out.append({k: pkg[k] for k in ("kind", "base_version", "filename",
                                                "sha256", "size")})
        if kind == "incremental":
            if not since:
                raise HTTPException(status_code=400, detail="增量包需提供 since 基准版本")
            try:
                incr = publisher.get_incremental(name, version, since)
                out.append({"kind": "incremental", "base_version": since, **incr})
            except (FileNotFoundError, ValueError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"channel": name, "version": version, "packages": out}

    @app.get(f"{API_PREFIX}/channels/{{name}}/download", dependencies=[Depends(require_reader)])
    def download(name: str, version: str = Query(""), kind: str = Query("full"),
                 since: str = Query("")) -> FileResponse:
        _get_channel_or_404(name)
        version = version or store.latest_version(name)
        if not store.get_version(name, version):
            raise HTTPException(status_code=404, detail=f"版本不存在: {name}@{version}")
        try:
            if kind == "full":
                pkg = store.get_package(name, version, "full", "")
                if not pkg:
                    raise HTTPException(status_code=404, detail="该版本无全量包")
                path = publisher.package_path(name, pkg["filename"])
                sha = pkg["sha256"]
            elif kind == "incremental":
                if not since:
                    raise HTTPException(status_code=400, detail="增量包需提供 since 基准版本")
                incr = publisher.get_incremental(name, version, since)
                path = publisher.package_path(name, incr["filename"])
                sha = incr["sha256"]
            else:
                raise HTTPException(status_code=400, detail="kind 仅支持 full / incremental")
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return FileResponse(path, media_type="application/gzip", filename=path.name,
                            headers={"X-Package-Sha256": sha, "X-Channel-Version": version})

    # ── 发布：上传与同步 ──────────────────────────────────────

    def _safe_extract_tar(tar: tarfile.TarFile, dest: Path) -> None:
        for member in tar.getmembers():
            rel = Path(member.name)
            if member.name.startswith(("/", "\\")) or ".." in rel.parts:
                raise HTTPException(status_code=400, detail=f"包内路径非法: {member.name}")
            if not member.isfile():
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            f = tar.extractfile(member)
            if f:
                target.write_bytes(f.read())

    @app.post(f"{API_PREFIX}/channels/{{name}}/upload", dependencies=[Depends(require_admin)])
    async def upload(name: str, file: UploadFile = File(...),
                     version: str = Query(""), notes: str = Query("")) -> dict:
        """上传规则包（tar.gz / zip）发布为新版本。

        支持 RuleHub 自己发布的更新包回传，或任意“相对路径文件集合”压缩包。
        通道不存在时自动创建（kind=upload），便于首次上传自定义规则包。

        大包（如 trivy-db 1.4GB）采用流式接收：分块写临时文件，不整体载入内存。
        """
        if not store.get_channel(name):
            try:
                validate_name(name, "通道名")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            store.create_channel(name, "upload", "{}", "由上传自动创建")
        limit = settings.max_upload_mb * 1024 * 1024
        # 1. 流式接收：分块写临时文件（upload-file 体积可达 GB 级，禁整读内存）
        stamp = int(time.time() * 1000)
        tmp_upload = settings.tmp_dir / f"upload-file-{name}-{stamp}.bin"
        total = 0
        try:
            with open(tmp_upload, "wb") as out:
                while chunk := await file.read(8 * 1024 * 1024):
                    total += len(chunk)
                    if total > limit:
                        raise HTTPException(
                            status_code=413,
                            detail=f"上传超过大小上限 {settings.max_upload_mb}MB")
                    out.write(chunk)
        finally:
            await file.close()
        if total == 0:
            tmp_upload.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail="上传包为空")

        staging = settings.tmp_dir / f"upload-{name}-{stamp}"
        staging.mkdir(parents=True, exist_ok=True)
        try:
            lower = (file.filename or "").lower()
            try:
                if lower.endswith((".tar.gz", ".tgz", ".tar")):
                    mode = "r:gz" if lower.endswith((".tar.gz", ".tgz")) else "r:"
                    with tarfile.open(tmp_upload, mode=mode) as tar:
                        _safe_extract_tar(tar, staging)
                elif lower.endswith(".zip"):
                    with zipfile.ZipFile(tmp_upload) as zf:
                        for member in zf.namelist():
                            p = Path(member)
                            if member.startswith(("/", "\\")) or ".." in p.parts:
                                raise HTTPException(status_code=400,
                                                    detail=f"包内路径非法: {member}")
                            if member.endswith("/"):
                                continue
                            target = staging / p
                            target.parent.mkdir(parents=True, exist_ok=True)
                            with zf.open(member) as src, open(target, "wb") as dst:
                                shutil.copyfileobj(src, dst, 1024 * 1024)
                else:
                    raise HTTPException(status_code=400,
                                        detail="仅支持 .tar.gz / .tgz / .tar / .zip 包")
            except HTTPException:
                raise
            except (tarfile.TarError, zipfile.BadZipFile) as exc:
                raise HTTPException(status_code=400, detail=f"压缩包损坏: {exc}") from exc
            if not any(staging.rglob("*")):
                raise HTTPException(status_code=400, detail="上传包为空")
            try:
                result = publisher.publish_from_dir(name, staging, notes=notes,
                                                    version=version)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            return result
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            tmp_upload.unlink(missing_ok=True)

    @app.post(f"{API_PREFIX}/channels/{{name}}/sync", dependencies=[Depends(require_admin)])
    def trigger_sync(name: str) -> dict:
        """触发一次上游同步（后台执行，返回 job id 供轮询）。

        防重入：同通道已有运行中任务时返回 409，避免重复拉取与发布竞争。
        配置 RULEHUB_BROKER_URL 时任务投递 Celery worker，否则进程内线程执行。
        """
        _get_channel_or_404(name)
        if store.get_channel(name).get("kind") != "sync":
            raise HTTPException(status_code=400, detail="该通道为 upload 型，无同步源")
        running = store.running_job(name, stale_seconds=settings.job_stale_seconds)
        if running:
            raise HTTPException(
                status_code=409,
                detail=f"该通道已有同步任务在运行(#{running['id']})，请等待完成或查询 "
                       f"/api/v1/jobs/{running['id']}")
        job_id = store.create_job(name, "sync")
        if settings.broker_url:
            _load_worker_app().send_task("rulehub.sync_channel", args=[name, job_id])
            executor = "celery"
        else:
            thread = threading.Thread(target=run_sync_job, args=(name, job_id, settings, store),
                                      name=f"sync-{name}-{job_id}", daemon=True)
            thread.start()
            executor = "thread"
        return {"job_id": job_id, "channel": name, "executor": executor}

    @app.get(f"{API_PREFIX}/jobs", dependencies=[Depends(require_reader)])
    def list_jobs(channel: str = Query(""), limit: int = Query(20, ge=1, le=100)) -> dict:
        """任务历史（新→旧），查询时对超时僵死任务做懒清理。"""
        return {"jobs": store.list_jobs(channel=channel, limit=limit,
                                        stale_seconds=settings.job_stale_seconds)}

    @app.get(f"{API_PREFIX}/jobs/{{job_id}}", dependencies=[Depends(require_reader)])
    def get_job(job_id: int) -> dict:
        job = store.get_job(job_id, stale_seconds=settings.job_stale_seconds)
        if not job:
            raise HTTPException(status_code=404, detail="任务不存在")
        return {"job": job}

    @app.get(f"{API_PREFIX}/auth/whoami", dependencies=[Depends(require_reader)])
    def whoami(identity: dict = Depends(require_reader)) -> dict:
        """验证当前 Token 的有效性与角色（组件接入自检 / 轮换验证）。"""
        return identity

    # ── 管理页 ────────────────────────────────────────────────

    @app.get("/admin", response_class=HTMLResponse, include_in_schema=False)
    def admin_page() -> str:
        return ADMIN_PAGE_HTML

    @app.exception_handler(ValueError)
    async def value_error_handler(_req: Any, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    return app


app = None  # 由 uvicorn 入口按需创建（见 __main__.py），避免 import 时建库


def get_app() -> FastAPI:  # pragma: no cover - 部署入口
    return create_app()
