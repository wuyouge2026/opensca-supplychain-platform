"""cnVuln 漏洞库路径解析（SQLite 默认化，2026-12-16）。

为什么需要：``ScanEngine.cn_vuln_db`` 默认空串——此前 Spring 从不下发该字段，
SQLite 模式从未生效，CNVulnRule 一直在跑 7 条 demo JSON。现在解析权收回扫描器：

优先级（高 → 低）：
1. 显式参数（``req.cn_vuln_db`` / ``ScanEngine(cn_vuln_db=...)``，CLI ``--cn-vuln-db``）；
2. 环境变量 ``OPENSCA_CN_VULN_DB``；
3. ``rules_dir()/vulndb.sqlite``（libpack ``platform/`` 刷新产物，随卷持久化，
   libpack_refresh 的 cnvuln 阶段会重建它）。

判定"可用"的标准是 ``sqlite3`` 能打开且有 ``cn_vuln`` 表——不靠文件名猜。
全部不可用时返回空串：CNVulnRule 保持 JSON 兜底；JSON 也无产出时由
cnVuln 引擎覆盖探针如实报 ``ran=false``（见 core/engine_stages/inline_stages.py）。
"""

from __future__ import annotations

import logging
import os
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

#: 环境变量名（docker-compose 里已有 NVD_API_KEY 同款"显式白名单"约定）
ENV_CN_VULN_DB = "OPENSCA_CN_VULN_DB"

#: libpack platform/ 下刷新产物约定的库文件名
DEFAULT_DB_FILENAME = "vulndb.sqlite"


def _usable_sqlite(path: str) -> bool:
    """路径指向可打开且含 cn_vuln 表的 SQLite 库时返回 True。

    不缓存：每次扫描重新解析，libpack 原子切换 / 环境变量变更即时生效。
    """
    if not path:
        return False
    try:
        with sqlite3.connect(path) as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='cn_vuln'"
            ).fetchone()
            return bool(row)
    except sqlite3.Error:
        return False


def resolve_default_cn_vuln_db(explicit: str = "") -> str:
    """解析 CN 漏洞库 SQLite 路径（显式参数 > 环境变量 > rules_dir()/vulndb.sqlite）。

    Returns:
        可用的 SQLite 路径；全链不可用时返回空串（规则侧 JSON 兜底 + 覆盖探针
        如实报告），**不**静默造路径。
    """
    for candidate in (
        (explicit or "").strip(),
        (os.environ.get(ENV_CN_VULN_DB) or "").strip(),
    ):
        if not candidate:
            continue
        if not os.path.isabs(candidate):
            logger.warning(
                "%s 必须是绝对路径，忽略相对路径: %s", ENV_CN_VULN_DB, candidate)
            continue
        if _usable_sqlite(candidate):
            return candidate
        logger.warning("配置的 CN 漏洞库不可用（文件缺失/非 SQLite/无 cn_vuln 表）: %s", candidate)

    from opensca_scanner.core.runtime_mode import rules_dir

    default_path = str(Path(rules_dir()) / DEFAULT_DB_FILENAME)
    if _usable_sqlite(default_path):
        logger.info("使用默认 CN 漏洞库 SQLite: %s", default_path)
        return default_path
    return ""
