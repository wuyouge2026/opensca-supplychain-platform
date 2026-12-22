"""A-08 租户隔离静态守卫。

架构风险：平台全部查询是裸 JdbcTemplate SQL 字符串，租户过滤靠每个方法
手工拼 tenant 谓词——漏写一处即跨租户泄露。本测试是**回归绊网**：

扫描 spring-api 全部主源码中的 SQL 字符串（含 Java 文本块），凡涉及
租户绑定表的语句，必须出现租户谓词（tenant_id 或经由 project 的租户子查询）。

系统级任务（无租户上下文的后台清理）走文件级豁免白名单——每加一个豁免
必须在注释里写明理由，评审可见。

注意：本测试在 opensca_scanner 的 pytest 里运行（仓库唯一测试基础设施），
但守护对象是 spring-api 的源码。

已知历史（2026-11-15 已修，保留记录以免回退）：
  AssetService.listAssets / getAsset 的两个相关子查询
  ``(SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name)``
  曾只按组件名关联、没有租户谓词，会把**其它租户**同名组件的漏洞计入计数。
  现已各加 ``AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)``，
  并按 SQL 中 ``?`` 的出现顺序重排参数（见 AssetServiceSyncTest 的两条参数顺序用例）。
"""

from __future__ import annotations

import re
from pathlib import Path

# 仓库根解析必须相对本文件，不能写死机器路径：
# 历史上这里写的是 D:\AI编程项目\供应链\...，仓库搬走后目录不存在 →
# _java_files() 静默返回空列表 → 整个 A-08 守卫"空跑变绿"（假绿）。
REPO = Path(__file__).resolve().parents[2]  # opensca/
SPRING_SRC = REPO / "spring-api" / "src" / "main" / "java"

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
    # 数据引导：首启建表/播种子数据，早于任何租户上下文
    "DataInitializer.java",
    # 注：原 ScanTaskReaper.java（跨租户后台回收，actor=system）已随调度重构删除，
    # 其"僵尸任务回收"职责改为一次性数据修复（V17）+ 运行期按 status/updated_at
    # 的条件更新，不再有跨租户 SELECT；故豁免条目一并移除，避免豁免悄悄失效。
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
#   scan_task_id = ?：任务级作用域。scan_task_id 是服务端解析出的内部 bigint
#       （回调按 business_task_id 定位任务、重放接口按 getTask 做租户校验后再取），
#       用户无法枚举，等价于 business_task_id 的可信度。FindingService 的
#       "无项目临时扫描"去重与按任务查风险都依赖它——若改成按 project_id 过滤，
#       临时扫描（project_id IS NULL）的发现会全部查不到/被误判重复。
_SAFE_SCOPES = re.compile(
    r"business_task_id|scanner_task_id|scan_task_id|assessment_id|WHERE (?:[a-z]+\.)?id = \?|WHERE (?:[a-z]+\.)?project_id = \?|WHERE project_id <=> \?",
    # 别名限定（f.project_id = ? / s.project_id = ?）与裸 project_id = ? 语义等价，
    # 均限定在调用方已校验归属的单个项目内。
    re.IGNORECASE,
)
# 行级豁免标记：SQL 内显式声明有意全局（人工评审后写入，如平台级资源护栏）
_INTENTIONAL_GLOBAL = re.compile(r"tenant-scope\s*:\s*intentional-global", re.IGNORECASE)

# ── 动态拼入的租户作用域 ─────────────────────────────────────────
# CustomerScope.projectFilter(column) 返回的是**真谓词**：
#   "<column> IN (SELECT id FROM project WHERE tenant_id = ?[, customer_id = ?])"
# 调用方再用 "%s".formatted(filter.sql()) 把它拼进 SQL 文本。静态扫描只能看到
# `WHERE %s`，看不到 tenant_id —— 这是"谓词存在但不可见"，不是漏写。
#
# 识别方式刻意保守，三个条件同时成立才算已作用域：
#   1) 语句里有 %s 占位符（说明片段是运行时注入的）；
#   2) 同一文件里出现 projectFilter( 调用（片段的合法来源）；
#   3) 同一文件里出现 filter.sql()（确实把片段取出并拼入）。
# 已知局限（接受）：若同一文件里既有 projectFilter 又有别的 `WHERE %s` 语句，
#   后者会被一并放行。要根治应把谓词显式写进 SQL 文本，而不是靠本启发式。
_DYNAMIC_PLACEHOLDER = re.compile(r"%s")


def _has_dynamic_project_scope(file_text: str, sql: str) -> bool:
    """该语句是否把 projectFilter 生成的租户谓词动态拼进来了。"""
    return (
        bool(_DYNAMIC_PLACEHOLDER.search(sql))
        and "projectFilter(" in file_text
        and "filter.sql()" in file_text
    )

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
            if _has_dynamic_project_scope(text, sql):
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


def test_guard_actually_scans_spring_sources():
    """守卫必须真的扫到源码——扫不到就失败，不许"空跑变绿"。

    为什么单独立一条：路径写错（或仓库搬家）时，_java_files() 返回空列表，
    上面那条谓词检查会"零违规"通过，而实际一行 Java 都没检查——这比漏查更危险，
    因为它给出的是"已加固"的假信号。
    """
    assert SPRING_SRC.is_dir(), f"spring-api 源码目录不存在，守卫会空跑: {SPRING_SRC}"
    java_files = _java_files()
    assert len(java_files) >= 20, f"扫描到的 Java 文件过少（{len(java_files)}），守卫可能失效"
    # 白名单里的文件必须能在扫描集里对上，否则豁免无效
    names = {p.name for p in java_files}
    for allowed in FILE_ALLOWLIST:
        assert allowed in names, f"豁免文件不在扫描集内: {allowed}"


def test_allowlist_entries_still_exist():
    """豁免名单里的文件必须真实存在（防止改名后豁免悄悄失效/失效条目堆积）。"""
    all_names = {p.name for p in _java_files()}
    stale = [name for name in FILE_ALLOWLIST if name not in all_names]
    assert not stale, f"豁免名单中的文件已不存在（请清理）: {stale}"
