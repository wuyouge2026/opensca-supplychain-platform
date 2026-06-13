"""JSON → SQLite 索引构建器。"""

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

from opensca_scanner.core.vulndb.models import get_create_table_sqls

logger = logging.getLogger(__name__)


class VulnDBBuilder:
    """从 JSON 漏洞库构建 SQLite 索引。"""

    def __init__(self, db_path: str):
        """初始化构建器。

        Args:
            db_path: 输出 SQLite 数据库路径
        """
        self.db_path = db_path

    def build_from_json(self, json_path: str) -> int:
        """从 JSON 文件构建数据库。

        Args:
            json_path: JSON 漏洞库文件路径

        Returns:
            导入的记录数
        """
        json_path = Path(json_path)
        if not json_path.exists():
            logger.error(f"JSON 文件不存在: {json_path}")
            return 0

        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # 支持两种格式：列表 或 {"vulnerabilities": [...]}
        if isinstance(data, dict):
            records = data.get("vulnerabilities", data.get("records", []))
        else:
            records = data

        if not records:
            logger.warning(f"JSON 文件无记录: {json_path}")
            return 0

        # 创建或打开数据库
        db_dir = Path(self.db_path).parent
        if db_dir:
            db_dir.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()

        # 初始化表
        for sql in get_create_table_sqls():
            cursor.execute(sql)

        # 批量插入
        count = 0
        for record in records:
            try:
                cursor.execute(
                    """INSERT OR REPLACE INTO cn_vuln 
                    (id, cve_id, cnnvd_id, cnvd_id, name, description, suggestion,
                     vendor, product, version_range, attack_type, release_date,
                     security_level_id, exploit_level_id, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        record.get("id", ""),
                        record.get("cve_id", ""),
                        record.get("cnnvd_id", ""),
                        record.get("cnvd_id", ""),
                        record.get("name", ""),
                        record.get("description", ""),
                        record.get("suggestion", ""),
                        record.get("vendor", ""),
                        record.get("product", ""),
                        record.get("version_range", ""),
                        record.get("attack_type", ""),
                        record.get("release_date", ""),
                        record.get("security_level_id", 0),
                        record.get("exploit_level_id", 0),
                        "cn_vuln",
                    ),
                )
                count += 1
            except sqlite3.Error as e:
                logger.warning(f"插入记录失败: {e}")

        conn.commit()
        conn.close()

        logger.info(
            f"从 {json_path} 导入了 {count} 条漏洞记录到 {self.db_path}"
        )
        return count

    def build_from_json_dir(self, json_dir: str) -> int:
        """从目录中所有 JSON 文件构建。

        Args:
            json_dir: 包含 JSON 文件的目录

        Returns:
            总导入记录数
        """
        json_dir = Path(json_dir)
        if not json_dir.is_dir():
            logger.error(f"目录不存在: {json_dir}")
            return 0

        total = 0
        for json_file in sorted(json_dir.glob("*.json")):
            total += self.build_from_json(str(json_file))

        return total
