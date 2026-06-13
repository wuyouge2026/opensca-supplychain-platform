"""国内漏洞库数据模型（SQLite 表结构）。"""

CREATE_VULN_TABLE = """
CREATE TABLE IF NOT EXISTS cn_vuln (
    id TEXT PRIMARY KEY,
    cve_id TEXT DEFAULT '',
    cnnvd_id TEXT DEFAULT '',
    cnvd_id TEXT DEFAULT '',
    name TEXT DEFAULT '',
    description TEXT DEFAULT '',
    suggestion TEXT DEFAULT '',
    vendor TEXT DEFAULT '',
    product TEXT DEFAULT '',
    version_range TEXT DEFAULT '',
    attack_type TEXT DEFAULT '',
    release_date TEXT DEFAULT '',
    security_level_id INTEGER DEFAULT 0,
    exploit_level_id INTEGER DEFAULT 0,
    source TEXT DEFAULT 'cn_vuln',
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
)
"""

CREATE_INDEX_SQL = [
    "CREATE INDEX IF NOT EXISTS idx_cn_vuln_vendor ON cn_vuln(vendor)",
    "CREATE INDEX IF NOT EXISTS idx_cn_vuln_product ON cn_vuln(product)",
    "CREATE INDEX IF NOT EXISTS idx_cn_vuln_cve_id ON cn_vuln(cve_id)",
    "CREATE INDEX IF NOT EXISTS idx_cn_vuln_cnnvd_id ON cn_vuln(cnnvd_id)",
]


def get_create_table_sqls() -> list[str]:
    """获取建表 SQL 列表。

    Returns:
        包含建表和建索引 SQL 的列表
    """
    return [CREATE_VULN_TABLE] + CREATE_INDEX_SQL
