"""国内漏洞库数据更新器。

支持从本地 JSON 文件更新数据库。
（在线爬取 CNNVD/CNVD 需合规授权，暂不实现）
"""

import logging
from pathlib import Path

from opensca_scanner.core.vulndb.builder import VulnDBBuilder

logger = logging.getLogger(__name__)


class VulnDBUpdater:
    """漏洞库更新器。"""

    def __init__(self, db_path: str):
        """初始化更新器。

        Args:
            db_path: SQLite 数据库路径
        """
        self.db_path = db_path
        self.builder = VulnDBBuilder(db_path)

    def update_from_json(self, json_path: str) -> int:
        """从 JSON 文件增量更新。

        Args:
            json_path: JSON 文件路径

        Returns:
            更新的记录数
        """
        return self.builder.build_from_json(json_path)

    def update_from_json_dir(self, json_dir: str) -> int:
        """从目录中所有 JSON 文件增量更新。

        Args:
            json_dir: 包含 JSON 文件的目录

        Returns:
            总更新记录数
        """
        return self.builder.build_from_json_dir(json_dir)
