"""数据库迁移回滚覆盖测试（对应问题清单第 8 项）。

历史缺陷：V16–V22（含 customer 表、report.customer_id 等结构变更）没有对应回滚
脚本，V1/V2 也没有——回滚只能靠猜，违反项目自己 AGENTS.md 的"DDL 必带 rollback"。

本文件守住两条不变式：
1. **每个** ``migration/V*__*.sql`` 都有同名 ``rollback/*.rollback.sql``；
2. 回滚脚本不是空壳：必须真的包含 DDL/DML 动作（DROP/ALTER/DELETE/UPDATE）。

这样以后新增迁移却忘了写回滚，CI 会立刻失败，而不是等到要回滚时才发现。
"""

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATION_DIR = REPO_ROOT / "spring-api" / "src" / "main" / "resources" / "db" / "migration"
ROLLBACK_DIR = REPO_ROOT / "spring-api" / "src" / "main" / "resources" / "db" / "rollback"

#: 回滚脚本里必须出现至少一个"真的会改变结构/数据"的动作
_ACTION_PATTERN = re.compile(r"\b(DROP|ALTER|DELETE|UPDATE|TRUNCATE)\b", re.IGNORECASE)


def _migrations() -> list[Path]:
    return sorted(p for p in MIGRATION_DIR.glob("V*__*.sql") if p.is_file())


def _rollback_path(migration: Path) -> Path:
    return ROLLBACK_DIR / f"{migration.stem}.rollback.sql"


def test_migration_dir_is_not_empty():
    """防止路径写错导致本测试静默通过（空目录 → 全绿是假绿）。"""
    assert MIGRATION_DIR.is_dir(), f"迁移目录不存在: {MIGRATION_DIR}"
    assert len(_migrations()) >= 20, f"迁移文件数量异常: {len(_migrations())}"


def test_migration_versions_are_unique():
    """Flyway 不允许同版本号多个迁移（例如同时存在 V42__a 与 V42__b），否则启动即失败。"""
    versions = [p.name.split("__", 1)[0] for p in _migrations()]
    duplicates = sorted({v for v in versions if versions.count(v) > 1})
    assert not duplicates, f"存在重复的 Flyway 版本号: {duplicates}"


@pytest.mark.parametrize("migration", _migrations(), ids=lambda p: p.stem)
def test_every_migration_has_rollback(migration: Path):
    rollback = _rollback_path(migration)
    assert rollback.is_file(), (
        f"{migration.name} 缺少回滚脚本: {rollback.relative_to(REPO_ROOT)}"
        "（AGENTS.md 要求 DDL 必带 rollback）"
    )


@pytest.mark.parametrize("migration", _migrations(), ids=lambda p: p.stem)
def test_rollback_is_not_a_stub(migration: Path):
    rollback = _rollback_path(migration)
    if not rollback.is_file():
        pytest.skip("回滚缺失由 test_every_migration_has_rollback 报告")
    text = rollback.read_text(encoding="utf-8")
    # 去掉纯注释行后必须还有内容
    statements = [
        line
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("--")
    ]
    assert statements, f"{rollback.name} 只有注释，没有任何可执行语句"
    assert _ACTION_PATTERN.search("\n".join(statements)), (
        f"{rollback.name} 未包含 DROP/ALTER/DELETE/UPDATE 等实际操作"
    )


def test_rollback_naming_matches_migration():
    """rollback 目录里不应有对不上任何迁移的孤儿脚本（避免改名后残留）。"""
    known = {m.stem for m in _migrations()}
    orphans = [
        p.name
        for p in ROLLBACK_DIR.glob("*.rollback.sql")
        if p.name.removesuffix(".rollback.sql") not in known
    ]
    assert not orphans, f"存在无对应迁移的回滚脚本: {orphans}"
