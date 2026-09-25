"""组件生命周期检测规则。

检测已知停服（EOL）、过旧（Outdated）、废弃（Deprecated）的组件。
基于内置 EOL 数据库 + 可选 libraries.io API 查询。

EOL 表可由外部文件覆盖（离线场景走 libpack 的 ``platform/eol-db.json``），
这样刷新 EOL 数据不必改代码、不必重建镜像；文件不可用时回落内置表。
"""

import json
import logging
import re
from pathlib import Path

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 内置 EOL 数据库（已知停服/过旧包版本）
# ─────────────────────────────────────────────
# 格式：每个条目含 {ecosystem, package, max_safe_version, eol_date, reason}
# max_safe_version: 最后一个安全/受支持的版本

BUILTIN_EOL_DB = [
    # Python
    {"ecosystem": "pypi", "package": "django", "max_safe_version": "3.2.0", "eol_date": "2024-04", "reason": "Django 3.2 LTS 已结束支持"},
    {"ecosystem": "pypi", "package": "flask", "max_safe_version": "2.3.0", "eol_date": "2024-10", "reason": "Flask 2.x 系列已停止安全更新"},
    {"ecosystem": "pypi", "package": "python-dateutil", "max_safe_version": "2.8.2", "eol_date": "2023-11", "reason": "python-dateutil 已归档，无新版本"},
    {"ecosystem": "pypi", "package": "numpy", "max_safe_version": "1.24.0", "eol_date": "2024-06", "reason": "NumPy 1.24 以下版本不再接收安全更新"},
    {"ecosystem": "pypi", "package": "pillow", "max_safe_version": "10.0.0", "eol_date": "2024-07", "reason": "Pillow 10 以下版本有已知漏洞"},
    {"ecosystem": "pypi", "package": "cryptography", "max_safe_version": "38.0.0", "eol_date": "2023-09", "reason": "cryptography 38 以下不支持"},
    {"ecosystem": "pypi", "package": "requests", "max_safe_version": "2.31.0", "eol_date": "2024-06", "reason": "requests 2.31 以下需要安全更新"},
    {"ecosystem": "pypi", "package": "urllib3", "max_safe_version": "1.26.18", "eol_date": "2024-01", "reason": "urllib3 1.x 已结束支持"},
    {"ecosystem": "pypi", "package": "setuptools", "max_safe_version": "58.0.0", "eol_date": "2023-12", "reason": "setuptools 58.x 以下已弃用"},

    # JavaScript/Node.js
    {"ecosystem": "npm", "package": "lodash", "max_safe_version": "4.17.21", "eol_date": "2024-06", "reason": "lodash 4.x 不再积极维护"},
    {"ecosystem": "npm", "package": "request", "max_safe_version": "0.0.0", "eol_date": "2023-02", "reason": "request 包已正式弃用，不再维护"},
    {"ecosystem": "npm", "package": "moment", "max_safe_version": "2.29.4", "eol_date": "2023-09", "reason": "Moment.js 已进入维护模式，推荐使用 Day.js"},
    {"ecosystem": "npm", "package": "express", "max_safe_version": "4.18.0", "eol_date": "2024-12", "reason": "Express 4.x 即将停止安全更新"},
    {"ecosystem": "npm", "package": "node-fetch", "max_safe_version": "2.7.0", "eol_date": "2024-06", "reason": "node-fetch 2.x 已结束支持"},
    {"ecosystem": "npm", "package": "axios", "max_safe_version": "0.27.0", "eol_date": "2024-03", "reason": "axios 0.x 系列不再维护"},

    # Java/Maven
    {"ecosystem": "maven", "package": "log4j-core", "max_safe_version": "2.17.0", "eol_date": "2023-08", "reason": "Log4j 2.17.0 以下版本存在 Log4Shell 漏洞"},
    {"ecosystem": "maven", "package": "log4j-api", "max_safe_version": "2.17.0", "eol_date": "2023-08", "reason": "Log4j 2.17.0 以下版本存在漏洞"},
    {"ecosystem": "maven", "package": "commons-logging", "max_safe_version": "1.2.0", "eol_date": "2023-01", "reason": "commons-logging 已不再活跃维护"},
    {"ecosystem": "maven", "package": "junit", "max_safe_version": "4.13.2", "eol_date": "2024-06", "reason": "JUnit 4 已结束支持，建议迁移至 JUnit 5"},

    # Go
    {"ecosystem": "golang", "package": "golang.org/x/net", "max_safe_version": "0.17.0", "eol_date": "2024-06", "reason": "golang.org/x/net 旧版本有安全漏洞"},

    # Rust
    {"ecosystem": "cargo", "package": "time", "max_safe_version": "0.3.0", "eol_date": "2023-12", "reason": "time 0.2.x 存在高危漏洞 CVE-2023-26444"},
    {"ecosystem": "cargo", "package": "openssl-sys", "max_safe_version": "0.9.80", "eol_date": "2024-03", "reason": "OpenSSL 1.1.1 已结束支持"},
]

def _load_eol_db_file(path: str) -> list[dict]:
    """从外部文件加载 EOL 表；未配置或不可用时回落内置表。

    判定口径（与 libpack 的"数据到位"语义对齐）：

    - 未配置路径 / 文件不存在 / 解析失败 / 不是 JSON 数组 → 回落 ``BUILTIN_EOL_DB`` 并告警；
    - 文件可读且是数组（**包括空数组**）→ 以文件为准，不回落。

    为什么"空数组不回落"：空数组是显式声明"没有已知 EOL 条目"（典型成因是库包生成/裁剪出错）。
    静默回落内置表会让这种包问题表现成"看起来正常"，是最难排查的一类现场故障。

    Args:
        path: EOL 数据库文件路径；空串表示未配置

    Returns:
        EOL 条目列表
    """
    if not path:
        return BUILTIN_EOL_DB
    file_path = Path(path)
    if not file_path.exists():
        logger.warning("EOL 数据库文件不存在，回落内置表: %s", path)
        return BUILTIN_EOL_DB
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("EOL 数据库加载失败，回落内置表: %s - %s", path, exc)
        return BUILTIN_EOL_DB
    if not isinstance(data, list):
        logger.warning("EOL 数据库格式异常（期望 JSON 数组），回落内置表: %s", path)
        return BUILTIN_EOL_DB
    logger.info("已加载 EOL 数据库: %s (%d 条)", path, len(data))
    return data


# 版本比较缓存
_version_cache: dict[tuple[str, str], bool] = {}


def _version_less_than(v1: str, v2: str) -> bool:
    """简单版本号比较（支持数字段 + 限定符）。

    返回 True 如果 v1 < v2。
    """
    key = (v1, v2)
    if key in _version_cache:
        return _version_cache[key]

    def _parse(v: str) -> list[int]:
        parts = re.findall(r"\d+", v)
        return [int(p) for p in parts]

    p1 = _parse(v1)
    p2 = _parse(v2)
    # 填充到相同长度
    max_len = max(len(p1), len(p2))
    p1.extend([0] * (max_len - len(p1)))
    p2.extend([0] * (max_len - len(p2)))

    result = p1 < p2
    _version_cache[key] = result
    return result


def _package_matches(pkg_name: str, pattern: str) -> bool:
    """检查包名是否匹配 EOL 条目（精确匹配或前缀匹配）。"""
    pkg_lower = pkg_name.lower().strip()
    pattern_lower = pattern.lower().strip()
    return pkg_lower == pattern_lower or pkg_lower.startswith(pattern_lower)


class ComponentLifecycleRule(BaseRule):
    """组件生命周期检测规则。

    检测已知停服（EOL）、过旧（Outdated）、废弃（Deprecated）的组件。
    优先级设为 45（介于版本策略 40 和许可证 50 之间）。
    """

    rule_id = "LIFECYCLE-001"
    rule_name = "组件生命周期检测"
    priority = 45

    def __init__(
        self,
        eol_db: list[dict] | None = None,
        enable_api: bool = False,
        eol_db_path: str = "",
    ):
        """初始化组件生命周期规则。

        Args:
            eol_db: 自定义 EOL 数据库。显式传入时优先（**空列表也算显式**，不再回落内置表）
            enable_api: 是否启用 libraries.io API 查询
            eol_db_path: 外部 EOL 数据库文件路径（JSON 数组，元素同 ``BUILTIN_EOL_DB``）；
                未配置或不可用时回落内置表
        """
        # 用 `is not None` 而不是 `or`：显式传空列表表达的是"没有已知 EOL 条目"，
        # 静默回落内置表会把上游（库包/调用方）的问题藏起来，现场表现为"换了数据结果却不变"
        self.eol_db = eol_db if eol_db is not None else _load_eol_db_file(eol_db_path)
        self.enable_api = enable_api

    def analyze(self, component: Component, context: dict) -> list[Finding]:
        """分析组件生命周期状态。

        Args:
            component: 组件对象
            context: 执行上下文

        Returns:
            生命周期相关的 Finding 列表
        """
        findings: list[Finding] = []
        if not component.name or not component.version:
            return findings

        name = component.name
        version = component.version
        language = component.language or ""
        purl = component.purl or ""

        # 1. 内置 EOL 数据库匹配
        eol_entry = self._match_eol_db(name, version, language, purl)
        if eol_entry:
            base_score = 60  # EOL 基础分
            findings.append(Finding(
                rule_id="LIFECYCLE-EOL",
                rule_name="组件已停服",
                category="vulnerability",
                severity="medium",
                description=(
                    f"组件 {name}@{version} 已停止安全更新 "
                    f"（{eol_entry['eol_date']}）: {eol_entry['reason']}"
                ),
                recommendation=(
                    f"升级 {name} 到 {eol_entry['max_safe_version']} 或更高版本"
                ),
                component_name=name,
                component_version=version,
                extra_data={
                    "base_score": base_score,
                    "eol_date": eol_entry["eol_date"],
                    "max_safe_version": eol_entry["max_safe_version"],
                    "lifecycle_status": "eol",
                    "category": "lifecycle",
                },
            ))

        # 2. 通用过旧检测：如果版本号远低于生态最新版本趋势
        # 检查版本号是否为 0.x（早期开发阶段）
        if version.startswith("0.") and len(version) > 3:
            base_score = 20
            findings.append(Finding(
                rule_id="LIFECYCLE-ALPHA",
                rule_name="组件处于早期版本",
                category="code_quality",
                severity="low",
                description=f"组件 {name}@{version} 处于 0.x 早期开发阶段，API 可能不稳定",
                recommendation="评估是否可升级到 1.x 稳定版本",
                component_name=name,
                component_version=version,
                extra_data={
                    "base_score": base_score,
                    "lifecycle_status": "alpha",
                    "category": "lifecycle",
                },
            ))

        # 3. Optional: libraries.io API 查询（需网络 + API key）
        if self.enable_api:
            api_finding = self._check_via_api(name, version, language)
            if api_finding:
                findings.append(api_finding)

        return findings

    def _match_eol_db(
        self, name: str, version: str, language: str, purl: str
    ) -> dict | None:
        """匹配内置 EOL 数据库。

        Args:
            name: 组件名
            version: 版本
            language: 语言
            purl: PURL

        Returns:
            匹配的 EOL 条目，或 None
        """
        # 确定生态
        ecosystem = self._detect_ecosystem(language, purl)

        for entry in self.eol_db:
            if entry["ecosystem"] != ecosystem:
                continue
            if not _package_matches(name, entry["package"]):
                continue
            if _version_less_than(version, entry["max_safe_version"]):
                return entry
        return None

    @staticmethod
    def _detect_ecosystem(language: str, purl: str) -> str:
        """从语言和 PURL 中检测生态。"""
        # 先尝试 PURL
        if purl and purl.startswith("pkg:"):
            purl_type = purl.split("/")[0].split(":")[1] if ":" in purl else ""
            if purl_type:
                return purl_type

        # 从语言映射
        eco_map = {
            "python": "pypi",
            "javascript": "npm",
            "typescript": "npm",
            "js": "npm",
            "ts": "npm",
            "java": "maven",
            "golang": "golang",
            "rust": "cargo",
            "ruby": "gem",
            "php": "packagist",
            "dotnet": "nuget",
            "csharp": "nuget",
        }
        return eco_map.get(language.lower(), "generic")

    def _check_via_api(self, name: str, version: str, language: str) -> Finding | None:
        """通过 libraries.io API 查询组件状态（骨架实现）。"""
        # libraries.io API 需要 API key
        # curl "https://libraries.io/api/pypi/{name}?api_key={key}"
        logger.debug(f"libraries.io API 查询暂未实现: {name}@{version}")
        return None
