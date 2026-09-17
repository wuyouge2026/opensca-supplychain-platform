"""OpenSCA 供应链安全评估引擎。"""

import logging
import os
import sys

__version__ = "0.1.0"

#: 覆盖日志级别的环境变量名（docker compose 已为 api 服务设置 ``LOG_LEVEL: DEBUG``）
LOG_LEVEL_ENV = "LOG_LEVEL"


def _level_from_name(name: str, fallback: int) -> int:
    """把级别名称解析为 logging 级别数值。

    Args:
        name: 级别名称，如 ``DEBUG``/``info``
        fallback: 无法识别时返回的级别

    Returns:
        logging 级别数值
    """
    text = (name or "").strip()
    if not text:
        return fallback
    resolved = logging.getLevelName(text.upper())
    # getLevelName 在名称未知时返回 "Level XXX" 字符串，此时按回退处理
    return resolved if isinstance(resolved, int) else fallback


def _resolve_log_level(level: int | str | None = None) -> int:
    """解析日志级别：**显式传参 > 环境变量 LOG_LEVEL > INFO**。

    无法识别的取值一律回退 INFO：日志级别配错不应该让进程起不来（fail-safe）。

    Args:
        level: 显式级别（int 或名称字符串）；``None`` 表示回退到环境变量

    Returns:
        logging 级别数值
    """
    if level is None:
        return _level_from_name(os.environ.get(LOG_LEVEL_ENV, ""), logging.INFO)
    if isinstance(level, str):
        return _level_from_name(level, logging.INFO)
    return level


def setup_logging(level: int | str | None = None) -> None:
    """集中化日志配置。

    统一配置根日志器格式、级别和输出目标。所有子模块通过 ``logging.getLogger(__name__)``
    自动继承此配置。

    **每个进程入口都必须调用一次**：根日志器没有任何 handler 时，Python 只会输出 WARNING
    及以上（``logging.lastResort``），于是模块级的 ``logger.info(...)`` 会被**静默丢弃**。
    这正是 API 服务此前"应用日志完全不可见、只剩 uvicorn 访问日志"的原因
    （审计报告 §11.31 F-15）；CLI 入口一直有调用，FastAPI 入口漏了。

    Args:
        level: 日志级别（int 或 ``"DEBUG"`` 之类的名称）。缺省时读环境变量
            ``LOG_LEVEL``，仍缺省则为 ``INFO``。

    Note:
        ``logging.basicConfig`` 仅在根日志器**尚无 handler** 时生效，因此重复调用是安全的
        空操作（不会叠加重复 handler）。
    """
    logging.basicConfig(
        level=_resolve_log_level(level),
        format="[%(asctime)s] %(levelname)-7s %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stderr),
        ],
    )
    # 抑制第三方库的 DEBUG 日志噪音
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
