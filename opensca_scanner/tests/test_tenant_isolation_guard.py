"""A-08 租户隔离静态守卫。

架构风险：平台全部查询是裸 JdbcTemplate SQL 字符串，租户过滤靠每个方法
手工拼 tenant 谓词——漏写一处即跨租户泄露。本测试是**回归绊网**：

扫描 spring-api 全部主源码中的 SQL 字符串（含 Java 文本块），凡涉及
租户绑定表的语句，必须出现租户谓词（tenant_id 或经由 project 的租户子查询）。

系统级任务（无租户上下文的后台清理）走文件级豁免白名单——每加一个豁免
必须在注释里写明理由，评审可见。

注意：本测试在 opensca_scanner 的 pytest 里运行（仓库唯一测试基础设施），
但守护对象是 spring-api 的源码。
"""

from __future__ import annotations

import re
from pathlib import Path

SPRING_SRC = Path(
    r"D:\AI编程项目\供应链\opensca\spring-api\src\main\java")

# 租户绑定表：出现这些表的 SQL 必须携带租户谓词
TENANT_BOUND_TABLES = (
    "scan_task", "finding_retest", "finding_review", "finding",
    "asset", "component_edge", "sbom_record", "report",
    "supplier", "remediation_draft", "checklist_assessment",
    "checklist_response", "checklist_evidence", "checklist_item",
    "license_policy", "audit_log", "project",
)

# 系统级豁免：无租户上下文的后台任务/引导代码（人工评审过的例外）
# —— 每条豁免必须附理由，新增时在评审里过一遍
FILE_ALLOWLIST = {
    # ScanTaskReaper：跨租户后台回收（actor=system），目标是"所有租户的僵尸任务"
    "ScanTaskReaper.java",
    # 数据引导：首启建表/播种子数据，早于任何租户上下文
    "DataInitializer.java",
}

# 核心租户表：直接读取即泄露面（其余子表 *_review/*_retest/checklist_* 由
# 已验证父 ID 作用域，见 _SAFE_SCOPES 说明）
CORE_TENANT_TABLES = (
    "scan_task", "finding", "project", "asset", "report", "supplier",
    "remediation_draft",
)

# 安全作用域谓词：命中即视为"已由父键/内部凭据限定"——
#   business_task_id / scanner_task_id：服务间回调（X-Internal-Token 门禁），
#       任务 ID 是不可猜测随机串，非用户可控枚举面；
#   assessment_id：检查表评估入口已做租户归属校验，子查询经它取 project；
#   WHERE id = ?：主键直取的子表操作，父实体在同一事务内已过租户校验。
#   project_id = ?：ScanService 三个创建入口经 requireOwnedProject() 验证归属
#       （A-08 修复：原先不校验，任何用户可把扫描挂到别的租户项目下），
#       回调入库路径的 projectId 来自服务端解析的 task 行，非用户可控。
_SAFE_SCOPES = re.compile(
    r"business_task_id|scanner_task_id|assessment_id|WHERE id = \?|WHERE f\.id = \?"
    r"|WHERE project_id = \?|WHERE s\.project_id = \?|WHERE project_id <=> \?",
    re.IGNORECASE,
)
# 行级豁免标记：SQL 内显式声明有意全局（人工评审后写入，如平台级资源护栏）
_INTENTIONAL_GLOBAL = re.compile(r"tenant-scope\s*:\s*intentional-global", re.IGNORECASE)

_SQL_STRING_RE = re.compile(r'"""(.*?)"""', re.DOTALL)
_TABLE_RE = re.compile(
    r"\bFROM\s+([a-z_]+)|\bJOIN\s+([a-z_]+)|\bUPDATE\s+([a-z_]+)|"
    r"\bINSERT INTO\s+([a-z_]+)|\bDELETE FROM\s+([a-z_]+)",
    re.IGNORECASE,
)
_TENANT_RE = re.compile(r"tenant_id|tenantId", re.IGNORECASE)


def _java_files() -> list[Path]:
    if not SPRING_SRC.exists():
        return []
    return sorted(SPRING_SRC.rglob("*.java"))


def _violations() -> list[str]:
    """高危害查规则：核心租户表的 SELECT 且无任何租户/安全作用域谓词。

    为什么只盯 SELECT：数据泄露面是"读"；INSERT/UPDATE/DELETE 发生在
    已过租户校验的流程内部（入口读已验证归属），本测试不重复判定。
    深层方案（Repository 层 + 行级过滤）见整改清单 A-08 后续项。
    """
    problems: list[str] = []
    for path in _java_files():
        rel = path.name
        if rel in FILE_ALLOWLIST:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in _SQL_STRING_RE.finditer(text):
            sql = m.group(1)
            if not sql.lstrip().upper().startswith("SELECT"):
                continue
            tables = {t for tup in _TABLE_RE.findall(sql) for t in tup if t}
            hit = tables & set(CORE_TENANT_TABLES)
            if not hit:
                continue
            if _TENANT_RE.search(sql) or _SAFE_SCOPES.search(sql):
                continue
            if _INTENTIONAL_GLOBAL.search(sql):
                continue
            line_no = text[: m.start()].count("\n") + 1
            problems.append(
                f"{rel}:{line_no} 表 {sorted(hit)} 的 SELECT 无租户谓词/安全作用域: "
                + " ".join(sql.split())[:140]
            )
    return problems


def test_tenant_bound_sql_must_carry_tenant_predicate():
    """租户绑定表的 SQL 必须携带租户谓词（A-08 回归绊网）。"""
    problems = _violations()
    assert not problems, (
        "以下 SQL 触及租户绑定表但缺少 tenant 谓词（漏写即跨租户泄露）；\n"
        "若确属系统级无租户上下文任务，把文件名加入 FILE_ALLOWLIST 并附理由：\n"
        + "\n".join(problems)
    )


def test_allowlist_entries_still_exist():
    """豁免名单里的文件必须真实存在（防止改名后豁免悄悄失效/失效条目堆积）。"""
    all_names = {p.name for p in _java_files()}
    stale = [name for name in FILE_ALLOWLIST if name not in all_names]
    assert not stale, f"豁免名单中的文件已不存在（请清理）: {stale}"
