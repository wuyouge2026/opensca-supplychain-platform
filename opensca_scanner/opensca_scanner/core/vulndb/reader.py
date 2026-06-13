"""国内漏洞库查询接口。"""

import logging
import sqlite3
from typing import Any

from opensca_scanner.core.vulndb.models import get_create_table_sqls

logger = logging.getLogger(__name__)

# 默认数据库路径
DEFAULT_DB_PATH = ""


class VulnDBReader:
    """国内漏洞库查询器。

    提供基于组件名+版本的漏洞查询，支持 CNNVD/CNVD/CVE 查询。
    """

    def __init__(self, db_path: str = ""):
        """初始化查询器。

        Args:
            db_path: SQLite 数据库路径
        """
        self.db_path = db_path or ""
        self._conn: sqlite3.Connection | None = None

    def connect(self) -> None:
        """连接数据库。"""
        if not self.db_path:
            raise ValueError("数据库路径未设置")
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        # 确保表存在
        self._init_db()

    def _init_db(self) -> None:
        """初始化表结构。"""
        cursor = self._conn.cursor()
        for sql in get_create_table_sqls():
            cursor.execute(sql)
        self._conn.commit()

    def close(self) -> None:
        """关闭连接。"""
        if self._conn:
            self._conn.close()
            self._conn = None

    def query_by_vendor_product(
        self, vendor: str = "", product: str = ""
    ) -> list[dict[str, Any]]:
        """按厂商名和产品名查询漏洞。

        Args:
            vendor: 厂商名（可空）
            product: 产品名（必填）

        Returns:
            匹配的漏洞记录列表
        """
        if not self._conn:
            self.connect()

        cursor = self._conn.cursor()

        if vendor:
            cursor.execute(
                "SELECT * FROM cn_vuln WHERE "
                "(vendor = ? OR vendor = '' OR ? LIKE '%' || vendor || '%') "
                "AND product = ?",
                (vendor, vendor, product),
            )
        else:
            cursor.execute(
                "SELECT * FROM cn_vuln WHERE product = ?", (product,)
            )

        return [dict(row) for row in cursor.fetchall()]

    def query_by_cve(self, cve_id: str) -> list[dict[str, Any]]:
        """按 CVE ID 查询。

        Args:
            cve_id: CVE 编号

        Returns:
            匹配的漏洞记录列表
        """
        if not self._conn:
            self.connect()
        cursor = self._conn.cursor()
        cursor.execute("SELECT * FROM cn_vuln WHERE cve_id = ?", (cve_id,))
        return [dict(row) for row in cursor.fetchall()]

    def query_all(self, limit: int = 1000, offset: int = 0) -> list[dict[str, Any]]:
        """查询所有漏洞（分页）。

        Args:
            limit: 每页记录数
            offset: 偏移量

        Returns:
            漏洞记录列表
        """
        if not self._conn:
            self.connect()
        cursor = self._conn.cursor()
        cursor.execute(
            "SELECT * FROM cn_vuln ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """获取漏洞总数。

        Returns:
            漏洞记录数
        """
        if not self._conn:
            self.connect()
        cursor = self._conn.cursor()
        cursor.execute("SELECT COUNT(*) as cnt FROM cn_vuln")
        row = cursor.fetchone()
        return row["cnt"] if row else 0

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()
