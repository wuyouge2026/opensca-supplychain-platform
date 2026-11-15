"""同步任务执行体（API 线程与 Celery worker 共用）。

从 app.py 抽出的原因：同步任务既要支持默认的进程内线程执行（零依赖），
也要支持配置 RULEHUB_BROKER_URL 后交由 Celery worker 执行（多实例部署），
两种执行方式必须复用同一段业务逻辑。
"""

from __future__ import annotations

import json
import logging
import shutil
import time

from .config import Settings
from .store import Store
from .syncer import SyncError, run_sync

logger = logging.getLogger(__name__)


def run_sync_job(channel: str, job_id: int, settings: Settings, store: Store) -> None:
    """执行一次通道同步并更新任务状态（阻塞，适合线程/Celery task 调用）。

    发布采用 **merge 语义**（preserve_previous=True）：本次同步只更新受管文件，
    上一版本中同步源未覆盖的平台自有规则（如手动上传的 cn_vuln_db.json）原样保留。
    """
    staging = settings.tmp_dir / f"sync-{channel}-{job_id}"
    try:
        upstream: dict = json.loads(store.get_channel(channel).get("upstream") or "{}")
        staging.mkdir(parents=True, exist_ok=True)
        from .publisher import Publisher  # 局部导入避免循环依赖

        publisher = Publisher(store, settings)
        result = run_sync(upstream, staging, cache_dir=settings.http_cache_dir)
        written = result["written"]
        failed = result["failed"]
        if not written:
            store.finish_job(job_id, "failed", f"未拉取到任何文件; 失败明细: {failed}")
            return
        pub = publisher.publish_from_dir(
            channel, staging,
            notes=f"sync@{time.strftime('%Y-%m-%d %H:%M')}",
            preserve_previous=True)
        detail = (f"拉取 {len(written)} 个文件, 版本={pub['version']}, "
                  f"新建={pub['created']}, 子源失败={failed}")
        store.finish_job(job_id, "done" if not failed else "done_with_errors", detail)
        logger.info("通道 %s 同步完成: %s", channel, detail)
    except (SyncError, ValueError, OSError, json.JSONDecodeError) as exc:
        logger.exception("同步任务失败 %s", channel)
        store.finish_job(job_id, "failed", str(exc)[:4000])
    finally:
        shutil.rmtree(staging, ignore_errors=True)
