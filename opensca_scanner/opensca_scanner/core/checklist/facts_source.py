"""技术事实快照的取数与序列化：平台 API ⇄ :class:`Facts` ⇄ JSON。

一个结构，三种来源：

1. **平台 API**（:func:`facts_from_platform`）——对着运行中的 OpenSCA 平台按项目聚合；
2. **事实 JSON**（:func:`facts_to_dict` / :func:`facts_from_dict`）——离线复核、回归测试、
   以及把"评估人手工确认的事实"和自动取到的事实拼在一起；
3. **本模块不推断任何东西**：接口没给的字段就留 ``None``。

为什么坚持"取不到就留 ``None``"：``None`` 表示"没有这项数据"，``0`` 表示"查了，没有"。
把未采集写成 0，报告就会把"没查"写成"查了没有"——那是替被评估方下结论，
与检查表"未评估 ≠ 不符合"的口径直接冲突（见 :mod:`.models` 的三条不变量）。

口径说明（与 :meth:`Facts.above_medium` 呼应）：

- ``components_with_vulns`` 只统计**组件类**发现涉及的组件；代码类扫描
  （semgrep / secret）的 ``componentName`` 是文件路径而不是组件，计入会把
  "命中漏洞的组件数"虚高，因此按来源过滤（:data:`CODE_SCAN_SOURCES`）。
- ``components_total`` / ``asset_count`` 取自**许可证策略评估**（按项目返回组件集合），
  不用 ``/api/assets``：该接口目前忽略 ``projectId`` 过滤，返回的是全库资产，
  拿来做项目级口径会串项目。
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

from .models import Facts

logger = logging.getLogger(__name__)

#: 平台无法自动取得、只能由评估人确认的字段名。
#: 留 ``None`` 表示"未确认"，自动回填会跳过依赖它的规则，而不是按 False 处理。
MANUAL_FACT_KEYS: tuple[str, ...] = (
    "external_registry_only",
    "has_alternative_analysis",
    "audit_report_present",
    "config_baseline_present",
    "container_runs_as_root",
    "eol_components",
)

#: 代码类扫描来源标记：其 componentName 是文件路径，不能计入"含漏洞组件数"
CODE_SCAN_SOURCES: tuple[str, ...] = ("semgrep", "secret", "gitleaks", "trufflehog", "bandit")

#: 会被当作布尔事实解析的字段
_BOOL_FIELDS: frozenset[str] = frozenset(
    {"external_registry_only", "has_alternative_analysis", "audit_report_present",
     "config_baseline_present", "container_runs_as_root"}
)


class PlatformError(RuntimeError):
    """平台接口调用失败（登录失败、返回错误体、网络异常）。"""


# ── 序列化 ──────────────────────────────────────────────────────────────


def facts_to_dict(facts: Facts) -> dict[str, Any]:
    """把事实快照转成 JSON 可序列化的 dict（``eol_components`` 转列表）。"""
    payload: dict[str, Any] = {}
    for field in fields(Facts):
        value = getattr(facts, field.name)
        payload[field.name] = list(value) if field.name == "eol_components" else value
    return payload


def facts_from_dict(data: Mapping[str, Any]) -> Facts:
    """从 dict 还原事实快照。

    Args:
        data: :func:`facts_to_dict` 的输出，或人工/接口装配的等价 dict

    Returns:
        :class:`Facts`

    Raises:
        TypeError: ``data`` 不是映射
        ValueError: 已知字段的类型无法解析（如布尔字段给了字符串 "abc"）
    """
    if not isinstance(data, Mapping):
        raise TypeError(f"事实快照必须是 dict，实际是 {type(data).__name__}")

    known = {field.name for field in fields(Facts)}
    unknown = sorted(set(data) - known)
    if unknown:
        # 不抛错：旧代码读新快照时多出来的键应被忽略而不是炸掉
        logger.warning("事实快照存在未知字段，已忽略: %s", ", ".join(unknown))

    payload: dict[str, Any] = {}
    for name in known & set(data):
        value = data[name]
        if name in _BOOL_FIELDS:
            payload[name] = _as_optional_bool(value, name)
        elif name == "eol_components":
            payload[name] = tuple(str(item) for item in (value or []))
        elif name == "findings_by_severity":
            payload[name] = {str(k).lower(): int(v) for k, v in dict(value or {}).items()}
        elif name == "scan_task_id":
            payload[name] = None if value is None else int(value)
        else:
            payload[name] = int(value or 0)
    return Facts(**payload)


def _as_optional_bool(value: Any, name: str) -> bool | None:
    """把 JSON 里的布尔（或 "true"/"false"/1/0）解析成 ``bool | None``。"""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "yes", "y", "是", "有", "1"):
            return True
        if lowered in ("false", "no", "n", "否", "无", "0"):
            return False
    raise ValueError(f"字段 {name} 需要布尔值或 true/false/是/否，实际是 {value!r}")


def load_facts(path: str | Path) -> Facts:
    """从 JSON 文件读取事实快照。"""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"事实快照文件不存在: {source}")
    return facts_from_dict(json.loads(source.read_text(encoding="utf-8")))


def save_facts(facts: Facts, path: str | Path) -> Path:
    """把事实快照写入 JSON 文件（UTF-8、缩进 2、不转义中文）。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(facts_to_dict(facts), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    logger.info("事实快照已写入: %s", target)
    return target


# ── 平台取数 ────────────────────────────────────────────────────────────


def facts_from_platform(
    base_url: str,
    *,
    project_id: int,
    scan_task_id: int | None = None,
    username: str | None = None,
    password: str | None = None,
    token: str | None = None,
    timeout: int = 180,
    overrides: Mapping[str, Any] | None = None,
) -> Facts:
    """从运行中的平台按项目聚合技术事实。

    取数来源（全部为既有只读接口，不新增后端代码）：

    ========================================  ==========================================
    接口                                       取到的字段
    ========================================  ==========================================
    ``POST /api/auth/login``                   （仅取 token）
    ``GET /api/findings?projectId=``           严重级别分布、总数、可修复数、代码类发现数
    ``GET /api/scans``                         该项目扫描总次数 / 已完成次数
    ``GET /api/sbom?projectId=``               SBOM 份数
    ``GET /api/license-policy/evaluate``        组件总数、许可证放行/审查/拒绝/未声明
    ``GET /api/projects/{id}/supply-chain-graph``  依赖拓扑节点数与边数
    ========================================  ==========================================

    Args:
        base_url: 平台地址，如 ``http://127.0.0.1:8080``（自动补 ``/api``）
        project_id: 项目 ID（必填；不传项目会串项目数据）
        scan_task_id: 绑定到本次评估的扫描任务 ID（可空，仅作留痕）
        username: 登录用户名；与 ``password`` 一起给，或在 ``token`` 已有时省略
        password: 登录口令
        token: 既有 Bearer token（优先于用户名口令）
        timeout: 单次请求超时秒数
        overrides: 覆盖/补记字段（评估人手工确认的事实，见 :data:`MANUAL_FACT_KEYS`）

    Returns:
        :class:`Facts`

    Raises:
        ValueError: 未指定 ``project_id``，或既没有 ``token`` 也没有用户名口令
        PlatformError: 登录失败或接口返回错误
    """
    if not project_id or int(project_id) <= 0:
        raise ValueError("必须指定 project_id：事实快照是项目级口径，缺项目会串数据")
    if not token and not (username and password):
        raise ValueError("缺少凭据：请提供 token，或同时提供 username 与 password")

    base = _api_base(base_url)
    auth = {"Authorization": _bearer(token or _login(base, username or "", password or "", timeout))}

    facts = Facts(scan_task_id=scan_task_id)

    # ── 风险发现：严重级别、可修复性、代码类发现、含漏洞组件 ──
    findings = _get_list(base + f"/findings?projectId={int(project_id)}", auth, timeout)
    severity: dict[str, int] = {}
    vuln_components: set[str] = set()
    sast = secrets = 0
    for row in findings:
        level = str(row.get("severity") or "unknown").lower()
        severity[level] = severity.get(level, 0) + 1
        source, extra = _finding_source(row)
        if extra.get("fixed_version") or extra.get("fixedVersion"):
            facts.fix_version_available += 1
        if any(mark in source for mark in CODE_SCAN_SOURCES):
            if "secret" in source or "gitleaks" in source or "trufflehog" in source:
                secrets += 1
            else:
                sast += 1
        else:
            name = row.get("componentName")
            if name:
                vuln_components.add(str(name))
    facts.findings_by_severity = severity
    facts.finding_total = len(findings)
    facts.sast_findings = sast
    facts.secret_findings = secrets
    facts.components_with_vulns = len(vuln_components)

    # ── 扫描任务：该项目做过几次、完成几次 ──
    scans = _get_list(base + "/scans", auth, timeout)
    mine = [row for row in scans if str(row.get("projectId")) == str(int(project_id))]
    facts.scans_total = len(mine)
    facts.scans_completed = sum(
        1 for row in mine if str(row.get("status") or "").upper() in ("COMPLETED", "SUCCESS")
    )

    # ── SBOM 份数 ──
    sboms = _get_list(base + f"/sbom?projectId={int(project_id)}", auth, timeout)
    facts.sbom_count = len(sboms)

    # ── 组件与许可证（按项目的组件集合口径） ──
    policy = _get(base + f"/license-policy/evaluate?projectId={int(project_id)}", auth, timeout)
    summary = policy.get("summary") if isinstance(policy, dict) else None
    if isinstance(summary, dict):
        facts.license_total = int(summary.get("total") or 0)
        facts.license_allow = int(summary.get("allow") or 0)
        facts.license_review = int(summary.get("review") or 0)
        facts.license_deny = int(summary.get("deny") or 0)
        facts.license_undeclared = int(summary.get("undeclared") or 0)
        facts.components_total = facts.license_total
        components = policy.get("components") if isinstance(policy, dict) else None
        asset_ids = {
            str(row.get("assetId")) for row in (components or [])
            if isinstance(row, dict) and row.get("assetId") is not None
        }
        facts.asset_count = len(asset_ids) if asset_ids else facts.components_total
    else:
        logger.warning(
            "许可证策略评估未返回 summary，组件与许可证相关事实留空（project_id=%s）", project_id
        )

    # ── 依赖拓扑 ──
    graph = _get(base + f"/projects/{int(project_id)}/supply-chain-graph", auth, timeout)
    if isinstance(graph, dict):
        facts.topology_nodes = len(graph.get("nodes") or [])
        facts.topology_edges = len(graph.get("edges") or [])

    if overrides:
        facts = apply_fact_overrides(facts, overrides)
    logger.info(
        "平台事实已聚合：project=%s 发现 %s 条、组件 %s 个、SBOM %s 份、扫描 %s 次",
        project_id, facts.finding_total, facts.components_total, facts.sbom_count, facts.scans_total,
    )
    return facts


def _finding_source(row: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """从发现记录里取「来源」与 ``extra_data``（兼容 camelCase / snake_case）。"""
    raw = row.get("rawJson") or row.get("raw_json") or {}
    extra = raw.get("extra_data") if isinstance(raw, dict) else None
    extra = extra if isinstance(extra, dict) else {}
    source = str(extra.get("source") or extra.get("scanner") or "").lower()
    return source, extra


def apply_fact_overrides(facts: Facts, overrides: Mapping[str, Any]) -> Facts:
    """把覆盖字段写入事实快照（类型解析复用 :func:`facts_from_dict`）。

    用于补平台取不到、只能由评估人确认的字段（见 :data:`MANUAL_FACT_KEYS`）。

    Raises:
        ValueError: 字段名不在事实快照结构里（拼错字段名静默失效比报错危险）
    """
    payload = facts_to_dict(facts)
    unknown = sorted(set(overrides) - set(payload))
    if unknown:
        raise ValueError(f"覆盖字段不在事实快照结构中: {', '.join(unknown)}")
    payload.update(overrides)
    return facts_from_dict(payload)


# ── HTTP ────────────────────────────────────────────────────────────────


def _api_base(base_url: str) -> str:
    """规范化平台地址（补 ``/api``）。"""
    base = str(base_url).rstrip("/")
    if not base:
        raise ValueError("缺少平台地址 base_url")
    return base if base.endswith("/api") else base + "/api"


def _bearer(token: str) -> str:
    """补全 Bearer 前缀（已带则原样返回）。"""
    cleaned = token.strip()
    return cleaned if cleaned.lower().startswith("bearer ") else "Bearer " + cleaned


def _login(base: str, username: str, password: str, timeout: int) -> str:
    """登录并取回 token。

    Raises:
        PlatformError: 登录失败或响应里没有 token
    """
    payload = _request(
        base + "/auth/login", {}, timeout, method="POST",
        body={"username": username, "password": password},
    )
    if not isinstance(payload, dict) or not payload.get("token"):
        raise PlatformError("登录失败：响应中没有 token（请检查用户名/口令）")
    return str(payload["token"])


def _get(url: str, auth: Mapping[str, str], timeout: int) -> Any:
    """带鉴权的 GET，返回已解析的 JSON。"""
    return _request(url, auth, timeout)


def _get_list(url: str, auth: Mapping[str, str], timeout: int) -> list[dict[str, Any]]:
    """带鉴权的 GET，并断言返回列表。

    Raises:
        PlatformError: 返回体不是列表（多为接口路径变更或权限不足）
    """
    payload = _request(url, auth, timeout)
    if not isinstance(payload, list):
        raise PlatformError(f"接口未返回列表: {url}（实际 {type(payload).__name__}）")
    return [row for row in payload if isinstance(row, dict)]


def _request(
    url: str,
    headers: Mapping[str, str],
    timeout: int,
    *,
    method: str = "GET",
    body: Mapping[str, Any] | None = None,
) -> Any:
    """发一个 JSON 请求并解析响应。

    Raises:
        PlatformError: 网络异常或 HTTP 错误（错误体只截前 200 字，且不打印凭据）
    """
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json", **dict(headers)},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "ignore")[:200]
        raise PlatformError(f"平台接口返回 {exc.code}: {url} — {detail}") from exc
    except urllib.error.URLError as exc:
        raise PlatformError(f"平台不可达: {url} — {exc.reason}") from exc
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlatformError(f"平台返回的不是 JSON: {url}") from exc
