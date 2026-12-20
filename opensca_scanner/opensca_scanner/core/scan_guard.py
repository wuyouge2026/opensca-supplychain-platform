"""扫描输入的安全护栏（fail-closed）。

服务层在把外部输入交给扫描引擎或出站请求之前统一调用本模块：

- **出站 URL**（扫描回调 / Webhook 仓库 / DAST 目标）：只允许 http(s)；拒绝本机、
  私网、链路本地、保留地址与云元数据地址；确需访问内网服务时用
  ``OPENSCA_ALLOWED_OUTBOUND_HOSTS`` 显式加白。
- **工具可执行文件路径**：必须位于允许的工具根目录（``OPENSCA_TOOL_ROOTS``）内，
  且为真实存在的可执行文件。
- **输入路径**（规则集 / 漏洞库 / 模型目录 / 指纹库）：必须位于允许的输入根目录
  （``OPENSCA_INPUT_ROOTS``）内。
- **审计日志路径**：不接受调用方指定，统一由服务端落在任务输出目录内。
- **Webhook 配置选择**：只接受"含密钥且签名校验通过"的配置，绝不因"未配置密钥"
  而跳过验签。

设计原则：**任何无法确认的情况一律拒绝**，抛 :class:`UnsafeInputError`，由调用方
转换成 4xx 响应。本模块只依赖标准库，便于独立单测。
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

__all__ = [
    "UnsafeInputError",
    "allowed_outbound_hosts",
    "allowed_tool_roots",
    "allowed_input_roots",
    "allowed_module_roots",
    "assert_safe_outbound_url",
    "assert_allowed_tool_path",
    "assert_allowed_input_path",
    "assert_allowed_module_path",
    "validate_scan_request_paths",
    "safe_audit_log_path",
    "select_verified_webhook_config",
]



#: 允许由请求提供的"输入文件/目录"字段（只读语义）
INPUT_PATH_FIELDS = (
    "custom_rules_path",
    "cn_vuln_db",
    "ai_model_path",
    "jelly_vulns_path",
    "iast_report_path",
    "fuzzing_corpus_path",
    "fingerprint_db_path",
)

#: 允许被当作"外部引擎可执行文件"提供的请求字段
TOOL_PATH_FIELDS = (
    "trivy_path",
    "semgrep_path",
    "osvscanner_path",
    "jelly_path",
    "dast_path",
    "iast_path",
    "fuzzing_path",
    "zizmor_path",
)

#: 允许作为 Python 模块位置提供的请求字段（depreach_path 是模块/包目录，不是可执行文件）
MODULE_PATH_FIELDS = ("depreach_path",)

_DEFAULT_TOOL_ROOTS = (
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/opt/opensca/bin",
    # G-02：jelly 由平台预置件（prebuilt/jelly）挂载到该固定位置，
    # 与 /opt/opensca/bin 同属平台自提供引擎目录；不经此白名单 jelly 引擎永远被路径校验拒绝
    "/opt/jelly/bin",
)
_DEFAULT_INPUT_ROOTS = ("/app", "/data", "/models", "/opt/opensca", "/opt/jelly", "/tmp")
_DEFAULT_MODULE_ROOTS = (
    "/usr/local/lib/python3.13/site-packages",
    "/usr/local/lib/python3.12/site-packages",
    "/usr/local/lib/python3.11/site-packages",
    "/usr/lib/python3/dist-packages",
    "/app",
)

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)


class UnsafeInputError(ValueError):
    """输入不满足安全约束。调用方应转换成 4xx（400/403）。"""


def _env_list(name: str) -> tuple[str, ...]:
    """读取逗号/分号/冒号分隔的环境变量列表。"""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return ()
    for sep in (";", ","):
        raw = raw.replace(sep, os.pathsep)
    return tuple(part.strip() for part in raw.split(os.pathsep) if part.strip())


def _resolve_roots(configured: Iterable[str], defaults: Iterable[str]) -> tuple[Path, ...]:
    """把根目录配置规整为绝对真实路径（含当前工作目录，便于本地运行）。"""
    entries = list(configured) or list(defaults)
    entries.append(os.getcwd())
    roots: list[Path] = []
    for entry in entries:
        try:
            roots.append(Path(os.path.realpath(entry)))
        except OSError:  # pragma: no cover - 仅在文件系统异常时触发
            logger.warning("忽略不可解析的根目录配置: %s", entry)
    return tuple(dict.fromkeys(roots))


def allowed_tool_roots() -> tuple[Path, ...]:
    """允许提供可执行工具文件的根目录。"""
    return _resolve_roots(_env_list("OPENSCA_TOOL_ROOTS"), _DEFAULT_TOOL_ROOTS)


def allowed_module_roots() -> tuple[Path, ...]:
    """允许作为 Python 模块/包位置提供的根目录（G-02：depreach 等 pip 装引擎）。

    为什么不直接复用工具根：site-packages 不是可执行文件目录，把整个 site-packages
    加进 OPENSCA_TOOL_ROOTS 会把任意第三方脚本都变成"合法工具"，口径过宽。
    """
    return _resolve_roots(_env_list("OPENSCA_MODULE_ROOTS"), _DEFAULT_MODULE_ROOTS)


def assert_allowed_module_path(path: str, *, field: str = "module_path") -> None:
    """校验请求提供的 Python 模块位置（如 depreach_path）必须落在允许的模块根内。"""
    raw = (path or "").strip()
    if not raw:
        return
    p = Path(raw)
    # 防呆：允许传文件（depreach.py / console 脚本），实际加载取其所在目录
    if p.is_file():
        p = p.parent
    p = Path(os.path.realpath(str(p)))
    _assert_within(p, allowed_module_roots(), f"{field} 不在允许的模块根目录内: {raw}")


def allowed_input_roots() -> tuple[Path, ...]:
    """允许被读取为扫描输入的根目录。"""
    return _resolve_roots(_env_list("OPENSCA_INPUT_ROOTS"), _DEFAULT_INPUT_ROOTS)


def allowed_outbound_hosts() -> frozenset[str]:
    """显式允许访问的主机名/IP（用于内网 GitLab 等确需场景）。"""
    return frozenset(host.lower() for host in _env_list("OPENSCA_ALLOWED_OUTBOUND_HOSTS"))


def _assert_within(path: Path, roots: tuple[Path, ...], message: str) -> None:
    for root in roots:
        if path == root or root in path.parents:
            return
    raise UnsafeInputError(message)


def _is_disallowed_address(address: ipaddress._BaseAddress) -> bool:
    """判断 IP 是否属于禁止出站访问的范围。"""
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def assert_safe_outbound_url(url: str, *, purpose: str = "出站 URL") -> None:
    """校验服务端出站 URL 是否安全（防 SSRF）。

    Args:
        url: 待校验的 URL。
        purpose: 出错信息中的用途说明。

    Raises:
        UnsafeInputError: 非 http(s)、主机缺失、指向本机/内网/元数据地址或无法解析。
    """
    raw = (url or "").strip()
    if not raw:
        raise UnsafeInputError(f"{purpose} 不能为空")

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeInputError(f"{purpose} 仅允许 http/https: {raw}")

    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host:
        raise UnsafeInputError(f"{purpose} 缺少主机名: {raw}")

    allowed = allowed_outbound_hosts()
    if host in allowed:
        return

    if host in _BLOCKED_HOSTNAMES or host.endswith((".local", ".internal", ".localhost")):
        raise UnsafeInputError(f"{purpose} 指向本机/内网主机名，已拒绝: {host}")

    addresses: list[ipaddress._BaseAddress] = []
    try:
        addresses.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise UnsafeInputError(f"{purpose} 主机无法解析，已拒绝: {host}") from exc
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(str(info[4][0]).split("%")[0]))
            except ValueError:  # pragma: no cover - 非常规地址族
                continue

    if not addresses:
        raise UnsafeInputError(f"{purpose} 主机无可用地址，已拒绝: {host}")

    for address in addresses:
        if _is_disallowed_address(address):
            raise UnsafeInputError(f"{purpose} 解析到非公网地址，已拒绝: {host} -> {address}")


def assert_allowed_tool_path(path: str, *, field: str = "工具路径") -> None:
    """校验请求提供的可执行工具路径。

    Raises:
        UnsafeInputError: 相对路径、越出允许根目录、不存在或不可执行。
    """
    raw = (path or "").strip()
    if not raw:
        return
    if "\x00" in raw:
        raise UnsafeInputError(f"{field} 含非法字符")
    if not os.path.isabs(raw):
        raise UnsafeInputError(f"{field} 必须是绝对路径: {raw}")

    real = Path(os.path.realpath(raw))
    _assert_within(real, allowed_tool_roots(), f"{field} 不在允许的工具目录内: {raw}")
    if not real.is_file():
        raise UnsafeInputError(f"{field} 不是已存在的文件: {raw}")
    if not os.access(real, os.X_OK):
        raise UnsafeInputError(f"{field} 不可执行: {raw}")


def assert_allowed_input_path(path: str, *, field: str = "输入路径") -> None:
    """校验请求提供的只读输入路径（规则集/漏洞库/模型目录等）。

    Raises:
        UnsafeInputError: 相对路径或越出允许根目录。
    """
    raw = (path or "").strip()
    if not raw:
        return
    if "\x00" in raw:
        raise UnsafeInputError(f"{field} 含非法字符")
    if not os.path.isabs(raw):
        raise UnsafeInputError(f"{field} 必须是绝对路径: {raw}")

    real = Path(os.path.realpath(raw))
    _assert_within(real, allowed_input_roots(), f"{field} 不在允许的输入目录内: {raw}")


def validate_scan_request_paths(request: Any) -> None:
    """校验扫描请求里的工具路径与输入路径。

    Args:
        request: ``ScanRequest`` 或 ``ScannerTaskCreateRequest`` 实例（按字段名取值）。

    Raises:
        UnsafeInputError: 任一字段不满足约束。
    """
    for field in TOOL_PATH_FIELDS:
        assert_allowed_tool_path(getattr(request, field, "") or "", field=field)
    for field in MODULE_PATH_FIELDS:
        assert_allowed_module_path(getattr(request, field, "") or "", field=field)
    for field in INPUT_PATH_FIELDS:
        assert_allowed_input_path(getattr(request, field, "") or "", field=field)
    # semgrep_config：允许 "auto"、受控本地路径/规则名；禁止远程 URL（否则可让 semgrep
    # 访问内网/任意主机，绕过出站白名单）。
    semgrep_config = (getattr(request, "semgrep_config", "") or "").strip()
    if semgrep_config and semgrep_config != "auto":
        if "://" in semgrep_config:
            raise UnsafeInputError(
                f"semgrep_config 不接受远程 URL（禁止绕过出站白名单）: {semgrep_config}"
            )
        assert_allowed_input_path(semgrep_config, field="semgrep_config")


def safe_audit_log_path(requested: str, output_dir: str) -> str:
    """把请求中的审计日志路径收敛到任务输出目录内。

    调用方只表达"是否需要审计日志"，落盘位置由服务端决定，避免未认证/低权限
    调用方借该参数覆盖容器内任意可写文件。

    Returns:
        空字符串（未开启）或 ``<任务输出目录>/scan-audit.log``。
    """
    if not (requested or "").strip():
        return ""
    base = os.path.realpath(output_dir or os.getcwd())
    return os.path.join(base, "scan-audit.log")


def select_verified_webhook_config(
    configs: Iterable[dict[str, Any]],
    provider: str,
    body: bytes,
    headers: dict[str, str],
    parse_payload: Callable[[str, bytes, dict[str, str], str], dict[str, Any] | None],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """选取"含密钥且签名校验通过"的 Webhook 配置（fail-closed）。

    Args:
        configs: 已登记的 Webhook 配置集合。
        provider: ``gitlab`` 或 ``github``。
        body: 原始请求体。
        headers: 请求头（小写键）。
        parse_payload: 解析并验签函数，签名为 ``(provider, body, headers, secret)``。

    Returns:
        ``(config, payload)``；未找到匹配配置或验签失败时返回 ``(None, None)``。

    Note:
        密钥为空的配置**不参与验签**，即"未配置密钥"等同于"拒绝"，绝不跳过校验。
    """
    provider_key = (provider or "").lower()
    for config in configs:
        if (config.get("provider") or "").lower() != provider_key:
            continue
        secret = (config.get("secret") or "").strip()
        if not secret:
            logger.error("Webhook 配置 %s 未设置密钥，已跳过（不允许免验签）", config.get("id"))
            continue
        payload = parse_payload(provider_key, body, headers, secret)
        if payload:
            return config, payload
    return None, None
