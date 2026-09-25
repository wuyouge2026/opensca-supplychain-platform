"""运行模式（联网 / 断网）与离线库包（libpack）路径解析。

为什么要集中到一处：trivy / osv-scanner / semgrep / 许可证解析 —— 四个取数口子都要按模式
决定"联不联网"。如果散落在各引擎里，很容易改了三个漏一个，而在断网环境里那个漏掉的
表现为"扫描卡住重试"或"静默没有结果"，比直接报错更难查。

约定（环境变量，全部可选，不配即保持既有联网行为）：

- ``OPENSCA_NETWORK_MODE``：``online``（默认）/ ``offline``（全离线）
- ``OPENSCA_LIBPACK_ROOT``：离线库包根目录，子目录约定
  ``trivy/`` ``osv/`` ``semgrep/rules/`` ``platform/`` ``license-snapshot.json`` ``models/`` ``manifest.json``
- ``OPENSCA_RULES_DIR``：平台自带规则目录（优先级最高）
- ``OPENSCA_LICENSE_SNAPSHOT``：许可证快照文件（离线时的许可证数据源）

两种模式是**兼容**的：``offline`` 只是在引擎命令上追加"不联网"的参数、并把取数根切到
libpack；``online`` 完全维持原有行为。
"""

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

ONLINE = "online"
OFFLINE = "offline"

_OFFLINE_ALIASES = {"offline", "air-gapped", "airgapped", "airgap", "none", "disconnected"}


def network_mode() -> str:
    """当前运行模式。

    Returns:
        ``online`` 或 ``offline``（无法识别时回落 online，保持既有行为）
    """
    raw = (os.environ.get("OPENSCA_NETWORK_MODE") or ONLINE).strip().lower()
    return OFFLINE if raw in _OFFLINE_ALIASES else ONLINE


def is_offline() -> bool:
    """是否断网模式。"""
    return network_mode() == OFFLINE


def libpack_root() -> Path | None:
    """离线库包根目录；未配置返回 None。"""
    raw = (os.environ.get("OPENSCA_LIBPACK_ROOT") or "").strip()
    return Path(raw) if raw else None


def libpack_dir(name: str) -> str:
    """取 libpack 下的子目录路径。

    Args:
        name: 子目录名（如 ``trivy`` / ``osv`` / ``semgrep/rules``）

    Returns:
        目录存在时返回路径字符串；未配置或不存在返回空串（调用方据此回落默认行为）
    """
    root = libpack_root()
    if root is None:
        return ""
    candidate = root / name
    if not candidate.exists():
        logger.warning("libpack 子目录不存在，将回落默认行为: %s", candidate)
        return ""
    return str(candidate)


def rules_dir() -> str:
    """平台自带规则目录（cn_vuln_db / malicious_packages / license_db / sast ...）。

    优先级：``OPENSCA_RULES_DIR`` → libpack 的 ``platform/`` → 包内默认 ``<pkg>/rules``。
    """
    explicit = (os.environ.get("OPENSCA_RULES_DIR") or "").strip()
    if explicit:
        return explicit
    from_libpack = libpack_dir("platform")
    if from_libpack:
        return from_libpack
    # 包内默认规则目录是 <包根>/rules（注意不是 core/rules —— 那是代码目录）
    return str(Path(__file__).resolve().parent.parent / "rules")


def trivy_cache_dir() -> str:
    """trivy 缓存 / 漏洞库目录。

    为什么总是显式指定：容器里 HOME 可能被宿主机环境污染（实测 HOME=C:Users...），
    此时 trivy 会把库下到不可预期的位置——既不进卷，也无法被离线包替换。

    为什么要“本地库优先”：内网/受限网络下 ``mirror.gcr.io`` 往往不可达，trivy 会因
    「下载漏洞库失败」直接 FATAL 且无任何输出；而 libpack 里通常已带着可用的 trivy.db。

    Returns:
        含可用本地库的 libpack ``trivy/`` 目录；否则 ``OPENSCA_TRIVY_CACHE_DIR`` 或默认值
    """
    from_libpack = libpack_dir("trivy")
    if from_libpack and (is_offline() or trivy_db_present(from_libpack)):
        return from_libpack
    return (os.environ.get("OPENSCA_TRIVY_CACHE_DIR") or "/app/.cache/trivy").strip()


def trivy_db_present(cache_dir: str) -> bool:
    """缓存目录里是否已有可用的 trivy 漏洞库（``db/trivy.db``）。"""
    if not cache_dir:
        return False
    return (Path(cache_dir) / "db" / "trivy.db").is_file()


def semgrep_config(requested: str = "auto") -> str:
    """Semgrep 规则来源：离线模式下改用包内规则目录。

    Args:
        requested: 调用方（Java 侧）传来的配置，默认 ``auto``

    Returns:
        offline 且有包内规则目录时返回该目录；否则返回 ``requested``
    """
    if not is_offline():
        return requested
    local_rules = libpack_dir("semgrep/rules")
    if local_rules:
        return local_rules
    logger.warning("offline 模式但未提供 libpack/semgrep/rules，Semgrep 将无法取规则")
    return requested


def license_snapshot_path() -> str:
    """许可证快照文件路径（离线时的许可证数据源）；未配置返回空串。"""
    explicit = (os.environ.get("OPENSCA_LICENSE_SNAPSHOT") or "").strip()
    if explicit:
        return explicit
    root = libpack_root()
    if root is None:
        return ""
    candidate = root / "license-snapshot.json"
    return str(candidate) if candidate.exists() else ""


def describe() -> dict[str, str]:
    """当前模式概览（写日志/供诊断接口使用）。"""
    return {
        "networkMode": network_mode(),
        "libpackRoot": str(libpack_root() or ""),
        "rulesDir": rules_dir(),
        "trivyCacheDir": trivy_cache_dir(),
        "osvCacheDir": libpack_dir("osv"),
        "semgrepRulesDir": libpack_dir("semgrep/rules"),
        "licenseSnapshot": license_snapshot_path(),
    }
