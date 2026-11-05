"""RuleHub 配置。

全部通过环境变量配置（容器部署友好），未配置时使用安全默认值。

为什么不用配置文件：规则库服务只有数据目录、Token、监听地址三类配置，
环境变量足以覆盖，且与平台现有 compose 部署方式一致（12 号文档容器化方案）。
"""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from .auth import MIN_TOKEN_LENGTH

logger = logging.getLogger(__name__)


def parse_token_pairs(raw: str) -> list[tuple[str, str]]:
    """解析 ``name:token`` 逗号分隔的 Token 表为有序列表。

    同名（同角色）可出现多次以支持 Token 轮换并存：
    ``RULEHUB_TOKENS=admin:tok-a,admin:tok-b,scanner:tok-c``
    """
    pairs: list[tuple[str, str]] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        name, _, value = item.partition(":")
        if value:
            pairs.append((name.strip(), value.strip()))
    return pairs


@dataclass
class Settings:
    """RuleHub 运行配置。"""

    data_dir: Path = field(default_factory=lambda: Path(
        os.getenv("RULEHUB_DATA_DIR", "./data")))
    host: str = field(default_factory=lambda: os.getenv("RULEHUB_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.getenv("RULEHUB_PORT", "8300")))
    # 上传包大小上限（MB）；规则库特征库普遍在百 MB 级，默认 2048MB
    max_upload_mb: int = field(default_factory=lambda: int(os.getenv("RULEHUB_MAX_UPLOAD_MB", "2048")))
    # 同步任务 HTTP 超时（秒）
    sync_timeout: int = field(default_factory=lambda: int(os.getenv("RULEHUB_SYNC_TIMEOUT", "120")))
    # 每通道保留的历史版本数（内容目录 + 全量包）
    keep_versions: int = field(default_factory=lambda: int(os.getenv("RULEHUB_KEEP_VERSIONS", "5")))
    # 可选 Celery broker：配置后同步任务经 Celery 执行（多实例/独立 worker 部署）
    broker_url: str = field(default_factory=lambda: os.getenv("RULEHUB_BROKER_URL", "").strip())
    # running 状态 job 超过该秒数视为僵死（查询时懒清理标记为 failed）
    job_stale_seconds: int = field(default_factory=lambda: int(
        os.getenv("RULEHUB_JOB_STALE_SECONDS", "3600")))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "rulehub.db"

    @property
    def objects_dir(self) -> Path:
        return self.data_dir / "objects"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def http_cache_dir(self) -> Path:
        """同步源条件请求缓存目录（ETag/Last-Modified）。"""
        return self.data_dir / "http-cache"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.objects_dir, self.tmp_dir, self.http_cache_dir):
            d.mkdir(parents=True, exist_ok=True)


def load_settings() -> Settings:
    return Settings()


def load_tokens() -> list[tuple[str, str]]:
    """从环境加载 Token 对列表；为空时生成一次性随机 Token（记入启动日志）。"""
    pairs = parse_token_pairs(os.getenv("RULEHUB_TOKENS", ""))
    if not pairs:
        generated = secrets.token_urlsafe(24)
        pairs = [("admin", generated)]
        # 唯一允许的"打印密钥"场景：本地默认启动未配置凭据时，向控制台输出一次
        print(f"[rulehub] RULEHUB_TOKENS 未配置，已生成一次性管理员 Token: admin:{generated}",
              flush=True)
        return pairs
    # Token 强度告警：只提示角色与长度，不回显 Token 内容
    weak = [(n, len(t)) for n, t in pairs if len(t) < MIN_TOKEN_LENGTH]
    if weak:
        logger.warning("以下角色的 Token 长度不足 %d 字符，建议轮换为强随机值: %s",
                       MIN_TOKEN_LENGTH, weak)
    return pairs
