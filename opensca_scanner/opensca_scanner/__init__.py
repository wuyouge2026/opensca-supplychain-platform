"""OpenSCA 供应链安全评估引擎。"""

import logging
import sys

__version__ = "0.1.0"


def setup_logging(level: int = logging.INFO) -> None:
    """集中化日志配置。

    统一配置根日志器格式、级别和输出目标。
    所有子模块通过 logging.getLogger(__name__) 自动继承此配置。

    Args:
        level: 日志级别，默认 INFO
    """
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] %(levelname)-7s %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stderr),
        ],
    )
    # 抑制第三方库的 DEBUG 日志噪音
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
