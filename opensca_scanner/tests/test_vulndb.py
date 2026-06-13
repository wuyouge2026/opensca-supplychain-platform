"""国内漏洞库模块测试。

覆盖 VulnDBBuilder、VulnDBReader 以及 CNVulnRule SQLite 集成。
"""

import json
import os
import sqlite3
from pathlib import Path

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.cn_vuln import CNVulnRule
from opensca_scanner.core.vulndb.builder import VulnDBBuilder
from opensca_scanner.core.vulndb.reader import VulnDBReader
from opensca_scanner.core.vulndb.updater import VulnDBUpdater


# ============================================================
# VulnDBBuilder 测试
# ============================================================

class TestVulnDBBuilder:
    """VulnDBBuilder 构建器测试。"""

    def test_build_from_json(self, tmp_path):
        """从 JSON 数组文件构建 SQLite 数据库。"""
        json_path = tmp_path / "test.json"
        db_path = tmp_path / "test.db"
        records = [
            {
                "id": "CNVD-2024-001",
                "cve_id": "CVE-2024-0001",
                "name": "Test Vuln 1",
                "vendor": "apache",
                "product": "log4j-core",
                "version_range": ">=1.0,<2.0",
            },
            {
                "id": "CNVD-2024-002",
                "cve_id": "CVE-2024-0002",
                "name": "Test Vuln 2",
                "vendor": "apache",
                "product": "log4j-api",
                "version_range": ">=1.0,<3.0",
            },
        ]
        with open(json_path, "w") as f:
            json.dump(records, f)

        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json(str(json_path))
        assert count == 2

        # 验证数据库内容
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM cn_vuln")
        assert cursor.fetchone()[0] == 2
        conn.close()

    def test_build_from_json_nested(self, tmp_path):
        """从嵌套格式（{"vulnerabilities": [...]}）构建。"""
        json_path = tmp_path / "nested.json"
        db_path = tmp_path / "nested.db"
        data = {
            "vulnerabilities": [
                {
                    "id": "CNVD-2024-003",
                    "cve_id": "CVE-2024-0003",
                    "name": "Nested Vuln",
                    "vendor": "spring",
                    "product": "spring-core",
                    "version_range": ">=5.0,<5.3",
                }
            ]
        }
        with open(json_path, "w") as f:
            json.dump(data, f)

        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json(str(json_path))
        assert count == 1

    def test_build_empty_json(self, tmp_path):
        """空 JSON 数组不应插入记录。"""
        json_path = tmp_path / "empty.json"
        db_path = tmp_path / "empty.db"
        with open(json_path, "w") as f:
            json.dump([], f)

        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json(str(json_path))
        assert count == 0

    def test_build_nonexistent_json(self, tmp_path):
        """不存在的 JSON 文件应返回 0。"""
        db_path = tmp_path / "nonexistent.db"
        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json("/nonexistent/file.json")
        assert count == 0

    def test_build_from_json_dir(self, tmp_path):
        """从包含多个 JSON 文件的目录构建。"""
        db_path = tmp_path / "dir_test.db"
        dir_path = tmp_path / "json_dir"
        dir_path.mkdir()

        # 文件1
        with open(dir_path / "a.json", "w") as f:
            json.dump([{"id": "A001", "product": "pkg-a", "version_range": ">=1.0"}], f)

        # 文件2
        with open(dir_path / "b.json", "w") as f:
            json.dump([{"id": "B001", "product": "pkg-b", "version_range": ">=2.0"}], f)

        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json_dir(str(dir_path))
        assert count == 2

    def test_build_from_json_dir_not_exists(self, tmp_path):
        """不存在的目录应返回 0。"""
        db_path = tmp_path / "nodir.db"
        builder = VulnDBBuilder(str(db_path))
        count = builder.build_from_json_dir("/nonexistent/dir")
        assert count == 0

    def test_build_duplicate_id_replaces(self, tmp_path):
        """相同 ID 的记录应被替换（INSERT OR REPLACE）。"""
        json_path = tmp_path / "dup.json"
        db_path = tmp_path / "dup.db"

        # 第一次插入
        records = [{"id": "CNVD-001", "product": "pkg-a", "name": "Old Name"}]
        with open(json_path, "w") as f:
            json.dump(records, f)
        builder = VulnDBBuilder(str(db_path))
        builder.build_from_json(str(json_path))

        # 第二次插入同名 ID
        records[0]["name"] = "New Name"
        with open(json_path, "w") as f:
            json.dump(records, f)
        builder.build_from_json(str(json_path))

        # 验证只有一条记录，且 name 为新值
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM cn_vuln")
        assert cursor.fetchone()[0] == 1
        cursor.execute("SELECT name FROM cn_vuln WHERE id='CNVD-001'")
        assert cursor.fetchone()[0] == "New Name"
        conn.close()


# ============================================================
# VulnDBReader 测试
# ============================================================

class TestVulnDBReader:
    """VulnDBReader 查询器测试。"""

    @pytest.fixture
    def db_with_data(self, tmp_path):
        """创建包含测试数据的数据库。"""
        db_path = tmp_path / "reader_test.db"
        records = [
            {
                "id": "R001",
                "cve_id": "CVE-2024-R001",
                "name": "Apache Vuln",
                "vendor": "apache",
                "product": "httpd",
                "version_range": ">=2.0,<2.5",
            },
            {
                "id": "R002",
                "cve_id": "CVE-2024-R002",
                "name": "Apache Vuln 2",
                "vendor": "apache",
                "product": "httpd",
                "version_range": ">=2.4,<2.6",
            },
            {
                "id": "R003",
                "cve_id": "",
                "name": "No Vendor Vuln",
                "vendor": "",
                "product": "generic-lib",
                "version_range": ">=1.0,<2.0",
            },
        ]
        builder = VulnDBBuilder(str(db_path))
        # 直接写入数据库
        conn = sqlite3.connect(str(db_path))
        from opensca_scanner.core.vulndb.models import get_create_table_sqls
        for sql in get_create_table_sqls():
            conn.execute(sql)
        for r in records:
            conn.execute(
                """INSERT INTO cn_vuln (id, cve_id, name, vendor, product, version_range)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (r["id"], r["cve_id"], r["name"], r["vendor"], r["product"], r["version_range"]),
            )
        conn.commit()
        conn.close()
        return str(db_path)

    def test_query_by_product(self, db_with_data):
        """按产品名查询漏洞。"""
        with VulnDBReader(db_with_data) as reader:
            results = reader.query_by_vendor_product(product="httpd")
            assert len(results) == 2
            assert all(r["product"] == "httpd" for r in results)

    def test_query_by_vendor_product(self, db_with_data):
        """按厂商+产品名查询漏洞。"""
        with VulnDBReader(db_with_data) as reader:
            results = reader.query_by_vendor_product(
                vendor="apache", product="httpd"
            )
            assert len(results) == 2
            assert all(r["vendor"] == "apache" for r in results)

    def test_query_by_vendor_product_no_match(self, db_with_data):
        """查询不存在的厂商+产品应返回空列表。"""
        with VulnDBReader(db_with_data) as reader:
            results = reader.query_by_vendor_product(
                vendor="oracle", product="mysql"
            )
            assert len(results) == 0

    def test_query_by_cve(self, db_with_data):
        """按 CVE ID 查询。"""
        with VulnDBReader(db_with_data) as reader:
            results = reader.query_by_cve("CVE-2024-R001")
            assert len(results) == 1
            assert results[0]["cve_id"] == "CVE-2024-R001"

    def test_query_by_cve_no_match(self, db_with_data):
        """查询不存在的 CVE 应返回空列表。"""
        with VulnDBReader(db_with_data) as reader:
            results = reader.query_by_cve("CVE-9999-9999")
            assert len(results) == 0

    def test_query_all_pagination(self, db_with_data):
        """分页查询。"""
        with VulnDBReader(db_with_data) as reader:
            # 第一页（limit=2）
            page1 = reader.query_all(limit=2, offset=0)
            assert len(page1) == 2
            # 第二页
            page2 = reader.query_all(limit=2, offset=2)
            assert len(page2) == 1

    def test_count(self, db_with_data):
        """计数。"""
        with VulnDBReader(db_with_data) as reader:
            assert reader.count() == 3

    def test_reader_connect_error(self):
        """连接未设置的数据库路径应报错。"""
        reader = VulnDBReader("")
        with pytest.raises(ValueError, match="数据库路径未设置"):
            reader.connect()

    def test_reader_context_manager(self, db_with_data):
        """上下文管理器应正确管理连接。"""
        with VulnDBReader(db_with_data) as reader:
            assert reader._conn is not None
            count = reader.count()
            assert count == 3
        # 退出上下文后连接应关闭
        assert reader._conn is None


# ============================================================
# CNVulnRule SQLite 集成测试
# ============================================================

class TestCNVulnRuleSQLite:
    """CNVulnRule 使用 SQLite 后端的测试。"""

    @pytest.fixture
    def sqlite_db_path(self, tmp_path):
        """创建 SQLite 测试数据库。"""
        # 使用真实 cn_vuln_db.json 中的数据构建 SQLite
        rules_dir = (
            Path(__file__).parent.parent
            / "opensca_scanner"
            / "rules"
        )
        json_path = rules_dir / "cn_vuln_db.json"
        db_path = tmp_path / "cn_vuln_test.db"
        builder = VulnDBBuilder(str(db_path))
        builder.build_from_json(str(json_path))
        return str(db_path)

    def test_rule_with_sqlite(self, sqlite_db_path):
        """CNVulnRule 使用 SQLite 后端应正确匹配漏洞。"""
        rule = CNVulnRule(sqlite_db_path=sqlite_db_path)
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
            language="java",
        )
        findings = rule.analyze(component, {})
        assert len(findings) > 0
        cve_ids = {f.extra_data.get("cve_id", "") for f in findings}
        assert "CVE-2021-44228" in cve_ids

    def test_rule_with_sqlite_no_match(self, sqlite_db_path):
        """SQLite 模式对不相关组件应返回空列表。"""
        rule = CNVulnRule(sqlite_db_path=sqlite_db_path)
        component = Component(
            name="express",
            vendor="",
            version="4.18.2",
            language="javascript",
        )
        findings = rule.analyze(component, {})
        assert len(findings) == 0

    def test_rule_sqlite_fallback_json(self, tmp_path):
        """SQLite 失败时应降级到 JSON。"""
        # 使用不存在的 SQLite 路径，但提供有效的 JSON 路径
        rules_dir = (
            Path(__file__).parent.parent
            / "opensca_scanner"
            / "rules"
        )
        json_path = str(rules_dir / "cn_vuln_db.json")

        rule = CNVulnRule(
            db_path=json_path,
            sqlite_db_path="/nonexistent/db.sqlite",
        )
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
        )
        findings = rule.analyze(component, {})
        assert len(findings) > 0

    def test_rule_sqlite_match_multiple(self, sqlite_db_path):
        """SQLite 模式应匹配同一组件的多个漏洞。"""
        rule = CNVulnRule(sqlite_db_path=sqlite_db_path)
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.14.1",
        )
        findings = rule.analyze(component, {})
        assert len(findings) >= 3
        cve_ids = {f.extra_data.get("cve_id", "") for f in findings}
        assert "CVE-2021-44228" in cve_ids
        assert "CVE-2021-45105" in cve_ids

    def test_rule_sqlite_no_sqlite_no_json(self):
        """既没有 SQLite 也没有 JSON 时应返回空。"""
        rule = CNVulnRule()
        component = Component(name="test", version="1.0")
        findings = rule.analyze(component, {})
        assert len(findings) == 0

    def test_rule_sqlite_boundary_version(self, sqlite_db_path):
        """SQLite 模式的边界版本匹配。"""
        rule = CNVulnRule(sqlite_db_path=sqlite_db_path)
        # 2.0-beta9 应匹配 Log4Shell
        component = Component(
            name="log4j-core",
            vendor="org.apache.logging.log4j",
            version="2.0-beta9",
        )
        findings = rule.analyze(component, {})
        log4shell = [
            f for f in findings
            if f.extra_data.get("cve_id") == "CVE-2021-44228"
        ]
        assert len(log4shell) > 0


# ============================================================
# VulnDBUpdater 测试
# ============================================================

class TestVulnDBUpdater:
    """VulnDBUpdater 更新器测试。"""

    def test_update_from_json(self, tmp_path):
        """从 JSON 文件更新数据库。"""
        # 先创建初始数据库
        init_json = tmp_path / "init.json"
        db_path = tmp_path / "updater.db"

        with open(init_json, "w") as f:
            json.dump([{"id": "U001", "product": "pkg", "version_range": ">=1.0"}], f)

        updater = VulnDBUpdater(str(db_path))
        count = updater.update_from_json(str(init_json))
        assert count == 1

        # 验证
        with VulnDBReader(str(db_path)) as reader:
            assert reader.count() == 1

    def test_update_from_json_dir(self, tmp_path):
        """从目录中的 JSON 文件更新数据库。"""
        db_path = tmp_path / "update_dir.db"
        dir_path = tmp_path / "update_src"
        dir_path.mkdir()

        with open(dir_path / "x.json", "w") as f:
            json.dump([{"id": "U001", "product": "pkg-x", "version_range": ">=1.0"}], f)
        with open(dir_path / "y.json", "w") as f:
            json.dump([{"id": "U002", "product": "pkg-y", "version_range": ">=2.0"}], f)

        updater = VulnDBUpdater(str(db_path))
        count = updater.update_from_json_dir(str(dir_path))
        assert count == 2
