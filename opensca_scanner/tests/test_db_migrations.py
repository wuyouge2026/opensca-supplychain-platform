"""PostgreSQL schema 版本化迁移测试（对应问题清单第 8 项）。

历史缺陷：Python 侧的 schema 管理只有"每次启动把 IF NOT EXISTS 全量跑一遍"，
没有版本表、没有反向脚本，故障时无法回答"这套库是什么版本、怎么退回去"。

本文件用假 cursor/connection 验证迁移框架本身（不依赖真实 PostgreSQL）：
1. 迁移按版本升序应用并登记版本；
2. 重复启动不重复应用（幂等）；
3. 回滚按降序执行反向 SQL 并删除版本记录；
4. 破坏性回滚必须显式授权；无反向脚本的基线拒绝自动回滚；
5. 迁移失败必须 rollback 事务并抛出，不能吞掉。
"""

from types import SimpleNamespace

import pytest

from opensca_scanner.service import db_migrations
from opensca_scanner.service.db import PostgresStorage
from opensca_scanner.service.db_migrations import Migration, MigrationError


class _Store:
    def __init__(self):
        self.versions: set[int] = set()
        self.names: dict[int, str] = {}
        self.applied_calls: list[int] = []
        self.executed: list[str] = []


class _FakeCursor:
    def __init__(self, store: _Store):
        self._store = store
        self._rows: list = []

    def execute(self, sql, params=None):
        norm = " ".join(sql.split())
        self._store.executed.append(norm)
        upper = norm.upper()
        if upper.startswith("SELECT VERSION"):
            self._rows = [
                (v, self._store.names[v]) for v in sorted(self._store.versions)
            ]
        elif upper.startswith("INSERT INTO SCHEMA_MIGRATIONS"):
            version = int(params[0])
            self._store.versions.add(version)
            self._store.names[version] = str(params[1])
            self._rows = []
        elif upper.startswith("DELETE FROM SCHEMA_MIGRATIONS"):
            self._store.versions.discard(int(params[0]))
            self._rows = []
        else:
            self._rows = []

    def fetchall(self):
        return list(self._rows)

    def close(self):
        pass


class _FakeConn:
    def __init__(self, store: _Store):
        self.store = store
        self.commits = 0
        self.rollbacks = 0
        self.fail_apply = False

    def cursor(self):
        return _FakeCursor(self.store)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def _migration(version: int, *, rollback: str = "DROP TABLE IF EXISTS t", destructive=False):
    def apply(cur):
        cur._store.applied_calls.append(version)

    return Migration(
        version=version,
        name=f"m{version}",
        description=f"test {version}",
        apply=apply,
        rollback_sql=rollback,
        destructive=destructive,
    )


class TestRunMigrations:
    def test_applies_in_version_order_and_records(self):
        store, conn = _Store(), None
        conn = _FakeConn(store)
        migrations = [_migration(3), _migration(1), _migration(2)]

        applied = db_migrations.run_migrations(conn, migrations)

        assert applied == [1, 2, 3]
        assert store.applied_calls == [1, 2, 3]
        assert store.versions == {1, 2, 3}
        assert conn.commits == 1

    def test_second_run_is_noop(self):
        store = _Store()
        conn = _FakeConn(store)
        migrations = [_migration(1), _migration(2)]

        db_migrations.run_migrations(conn, migrations)
        store.applied_calls.clear()
        applied_again = db_migrations.run_migrations(conn, migrations)

        assert applied_again == []
        assert store.applied_calls == [], "已应用的迁移不得重复执行"

    def test_duplicate_versions_rejected(self):
        store = _Store()
        conn = _FakeConn(store)
        with pytest.raises(MigrationError):
            db_migrations.run_migrations(conn, [_migration(1), _migration(1)])

    def test_failure_rolls_back_and_raises(self):
        store = _Store()
        conn = _FakeConn(store)

        def boom(cur):
            raise RuntimeError("DDL 失败")

        bad = Migration(version=1, name="bad", description="", apply=boom)
        with pytest.raises(RuntimeError):
            db_migrations.run_migrations(conn, [bad])
        assert conn.rollbacks == 1, "失败必须回滚事务，不能留下半套结构"


class TestRollback:
    def test_rollback_executes_reverse_and_clears_version(self):
        store = _Store()
        conn = _FakeConn(store)
        migrations = [_migration(1), _migration(2)]
        db_migrations.run_migrations(conn, migrations)

        rolled = db_migrations.rollback_to(conn, 1, migrations)

        assert rolled == [2]
        assert store.versions == {1}
        assert any("DROP TABLE IF EXISTS t" in sql for sql in store.executed)

    def test_baseline_without_rollback_is_refused(self):
        store = _Store()
        conn = _FakeConn(store)
        migrations = [_migration(1, rollback="")]
        db_migrations.run_migrations(conn, migrations)

        with pytest.raises(MigrationError, match="没有回滚脚本"):
            db_migrations.rollback_to(conn, 0, migrations)

    def test_destructive_requires_explicit_permission(self):
        store = _Store()
        conn = _FakeConn(store)
        migrations = [_migration(1), _migration(2, destructive=True)]
        db_migrations.run_migrations(conn, migrations)

        with pytest.raises(MigrationError, match="丢数据"):
            db_migrations.rollback_to(conn, 1, migrations)

        rolled = db_migrations.rollback_to(conn, 1, migrations, allow_destructive=True)
        assert rolled == [2]

    def test_unknown_target_version_rejected(self):
        store = _Store()
        conn = _FakeConn(store)
        with pytest.raises(MigrationError, match="目标版本不存在"):
            db_migrations.rollback_to(conn, 99, [_migration(1)])


class TestSqlSplitting:
    def test_comments_stripped_and_statements_split(self):
        script = "-- 注释\nDROP TABLE a;\nDROP TABLE b;\n"
        statements = db_migrations._split_sql(script)
        assert statements == ["DROP TABLE a", "DROP TABLE b"]

    def test_empty_script(self):
        assert db_migrations._split_sql("-- only comment\n") == []


class TestStorageMigrationRegistry:
    """PostgresStorage 的迁移清单必须自洽（不需要真实 PG）。"""

    def _registry(self):
        fake = SimpleNamespace(_apply_scope_columns_migration=lambda cur: None)
        return PostgresStorage._schema_migrations(fake)

    def test_registry_has_baseline_and_scope_columns(self):
        migrations = self._registry()
        assert [m.version for m in migrations] == [1, 2]
        assert migrations[0].name == "baseline_idempotent_schema"
        assert migrations[1].name == "scope_columns_on_legacy_tables"

    def test_non_baseline_migrations_have_rollback(self):
        for migration in self._registry():
            if migration.version == 1:
                assert migration.rollback_sql == "", "基线不应假装可回滚"
                continue
            assert migration.rollback_sql.strip(), (
                f"v{migration.version} 缺回滚 SQL"
            )
            assert "DROP COLUMN" in migration.rollback_sql

    def test_version_numbers_unique(self):
        versions = [m.version for m in self._registry()]
        assert len(versions) == len(set(versions))
