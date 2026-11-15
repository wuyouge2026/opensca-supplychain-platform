"""PostgreSQL schema 的版本化迁移与回滚（问题清单第 8 项）。

为什么需要：``PostgresStorage._init_db`` 此前是"每次启动把 ``CREATE TABLE IF NOT
EXISTS`` + ``ALTER TABLE ... ADD COLUMN IF NOT EXISTS`` 全量跑一遍"，幂等是真的，
但**没有任何版本概念**：

- 无法回答"这套库现在是什么 schema 版本"；
- 无法只回滚某一次变更——要退就得人肉翻代码找反向语句；
- 加列与代码改动没有绑定关系，漏跑/错跑都看不出来。

本模块提供一个最小但诚实的迁移框架：版本登记表 + 有序迁移 + 反向脚本。
不引入 Alembic（依赖重、要和现有 3 套存储抽象兼容），但把"版本"和"回滚"这两件
事补上；新增结构变更请登记一条 :class:`Migration` 并写 ``rollback_sql``。

约定：迁移的 ``apply`` 必须幂等（与既有 IF NOT EXISTS 风格一致），
这样重复启动、并发启动都不会把库跑坏。
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: 版本登记表
SCHEMA_MIGRATIONS_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)
"""


class MigrationError(RuntimeError):
    """迁移或回滚无法安全执行。"""


@dataclass(frozen=True)
class Migration:
    """一条 schema 迁移。

    Attributes:
        version: 单调递增版本号（与列表顺序无关，执行时按 version 排序）。
        name: 简短名称（写入 schema_migrations.name，便于人看）。
        description: 为什么做这次变更（写清楚，回滚的人要用）。
        apply: 实际执行体，接收 psycopg2 cursor；**必须幂等**。
        rollback_sql: 反向 SQL；为空表示不可自动回滚（如 baseline）。
        destructive: 回滚是否会丢数据（仅用于日志提醒）。
    """

    version: int
    name: str
    description: str
    apply: Callable[[object], None]
    rollback_sql: str = ""
    destructive: bool = False
    meta: dict = field(default_factory=dict)


def _split_sql(script: str) -> list[str]:
    """把回滚脚本拆成单条语句。

    只处理本仓库回滚脚本里出现的简单语句（``;`` 结尾、无函数体/无 dollar-quote）。
    遇到含 ``CREATE FUNCTION`` 之类的脚本请自行拆分——不猜。
    """
    cleaned = "\n".join(
        line for line in script.splitlines() if not line.strip().startswith("--")
    )
    return [stmt.strip() for stmt in re.split(r";\s*", cleaned) if stmt.strip()]


def _ensure_table(cur) -> None:
    cur.execute(SCHEMA_MIGRATIONS_DDL)


def applied_versions(cur) -> dict[int, str]:
    """已应用的版本 → 名称。"""
    _ensure_table(cur)
    cur.execute("SELECT version, name FROM schema_migrations ORDER BY version")
    return {int(row[0]): str(row[1]) for row in cur.fetchall()}


def current_version(cur) -> int:
    """当前 schema 版本（0 表示空库）。"""
    versions = applied_versions(cur)
    return max(versions) if versions else 0


def run_migrations(conn, migrations: Iterable[Migration]) -> list[int]:
    """按 version 升序应用未执行的迁移。

    Args:
        conn: psycopg2 连接
        migrations: 迁移列表（顺序无关）

    Returns:
        本次实际应用的版本号列表（空表示已是最新）

    Raises:
        MigrationError: 迁移集中版本号重复
        Exception: 任一迁移失败（回滚事务后原样抛出，不吞）
    """
    ordered = sorted(migrations, key=lambda m: m.version)
    versions = [m.version for m in ordered]
    if len(versions) != len(set(versions)):
        raise MigrationError(f"迁移版本号重复: {versions}")

    cur = conn.cursor()
    try:
        applied = applied_versions(cur)
        newly: list[int] = []
        for migration in ordered:
            if migration.version in applied:
                continue
            logger.info(
                "应用 schema 迁移 v%s %s", migration.version, migration.name
            )
            migration.apply(cur)
            cur.execute(
                "INSERT INTO schema_migrations (version, name) VALUES (%s, %s) "
                "ON CONFLICT (version) DO NOTHING",
                (migration.version, migration.name),
            )
            newly.append(migration.version)
        conn.commit()
        if newly:
            logger.info("schema 迁移完成，已应用到 v%s", max(newly))
        return newly
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


def rollback_to(
    conn,
    target_version: int,
    migrations: Iterable[Migration],
    *,
    allow_destructive: bool = False,
) -> list[int]:
    """回滚到指定版本（不含 target 之后的全部迁移）。

    Args:
        conn: psycopg2 连接
        target_version: 目标版本；0 表示回到空库（需 allow_destructive）
        migrations: 迁移列表
        allow_destructive: 是否允许执行会丢数据的回滚

    Returns:
        已回滚的版本号（降序）

    Raises:
        MigrationError: 目标版本不存在、或要回滚的迁移没有反向脚本、或有破坏性且未授权
    """
    ordered = sorted(migrations, key=lambda m: m.version, reverse=True)
    known = {m.version for m in ordered}
    if target_version not in known and target_version != 0:
        raise MigrationError(f"目标版本不存在: {target_version}")

    cur = conn.cursor()
    try:
        applied = applied_versions(cur)
        rolled: list[int] = []
        for migration in ordered:
            if migration.version <= target_version:
                break
            if migration.version not in applied:
                continue
            if not migration.rollback_sql.strip():
                raise MigrationError(
                    f"v{migration.version} {migration.name} 没有回滚脚本，"
                    "无法自动回滚（请手工处理并记录）"
                )
            if migration.destructive and not allow_destructive:
                raise MigrationError(
                    f"v{migration.version} {migration.name} 的回滚会丢数据；"
                    "确认后传 allow_destructive=True"
                )
            if migration.destructive:
                logger.warning(
                    "执行破坏性回滚 v%s %s（数据将丢失）", migration.version, migration.name
                )
            for statement in _split_sql(migration.rollback_sql):
                cur.execute(statement)
            cur.execute(
                "DELETE FROM schema_migrations WHERE version = %s", (migration.version,)
            )
            rolled.append(migration.version)
            logger.info("已回滚 schema 迁移 v%s %s", migration.version, migration.name)
        conn.commit()
        return rolled
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
