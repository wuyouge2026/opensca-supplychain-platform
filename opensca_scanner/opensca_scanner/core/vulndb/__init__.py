"""国内漏洞库增强模块。

提供 SQLite 索引管理 CNNVD/CNVD 漏洞数据，
支持版本范围匹配和定期更新。
"""

from opensca_scanner.core.vulndb.builder import VulnDBBuilder
from opensca_scanner.core.vulndb.reader import VulnDBReader
from opensca_scanner.core.vulndb.updater import VulnDBUpdater

__all__ = [
    "VulnDBBuilder",
    "VulnDBReader",
    "VulnDBUpdater",
]
