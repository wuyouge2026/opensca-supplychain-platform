"""引擎子进程最小环境（A-09）。

背景实测教训：scancode 在异常时会把完整 os.environ 打进错误堆栈，而父进程
环境里有 JWT secret / 内部凭据（OPENSCA_INTERNAL_TOKEN、OPENSCA_JWT_SECRET、
OPENSCA_USERS、MYSQL 密码等）——任何第三方引擎的崩溃日志都可能成为凭据外泄通道。

本模块提供白名单式环境构造：只透传引擎运行真正需要的变量，其余一律不带。

适用边界：
  - 本地静态分析类引擎（jelly/zizmor/secret/provenance/scancode）→ 必须使用；
  - 需要联网更新知识库的引擎（trivy/osv-scanner）→ 代理与 CA 变量在白名单内，
    同样适用；若某引擎需要额外变量，经 allow 参数显式声明（评审可见），
    禁止回退全量继承。
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

# 通用白名单：进程运行的基础设施变量 + 网络出口（代理/CA）+ 常见引擎自身的配置位。
# 注意这里不包含任何 OPENSCA_* 业务凭据——引擎不需要也不应该看到它们。
_BASE_ALLOW = (
    # 运行基础设施
    "PATH", "LANG", "LC_ALL", "LC_CTYPE", "HOME", "TMPDIR", "TMP", "TEMP",
    "SYSTEMROOT", "COMSPEC",  # Windows 下部分工具依赖
    # 网络出口（在线模式拉知识库 / API 需要；离线模式无副作用）
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    # 代码克隆引擎（scancode）自身配置
    "SCANCODE_MAX_PROCS",
)

# 各引擎可显式追加的额外白名单位（经评审后登记于此，调用点只写引擎名）
_EXTRA_ALLOW: dict[str, tuple[str, ...]] = {
    "trivy": ("TRIVY_CACHE_DIR", "TRIVY_SKIP_DB_UPDATE", "TRIVY_OFFLINE_SCAN"),
    "osvscanner": ("OSV_SCANNER_.*",),
    "jelly": (),
    "zizmor": (),
    "secret": (),
    "provenance": (),
}


def build_engine_env(engine: str, allow: tuple[str, ...] = ()) -> dict[str, str]:
    """构造引擎子进程的最小环境。

    Args:
        engine: 引擎名（决定额外白名单位，未登记的引擎只有基础白名单）
        allow: 调用点临时追加的变量名（支持 fnmatch 通配，如 ``GO_*``）

    Returns:
        过滤后的环境字典（不含任何业务凭据）。找不到的变量自然缺席。
    """
    import fnmatch

    patterns = list(_BASE_ALLOW) + list(_EXTRA_ALLOW.get(engine, ())) + list(allow)
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if any(fnmatch.fnmatch(key, pat) for pat in patterns):
            env[key] = value
    # 防御：凭据类变量无论白名单怎么配都不透传（双保险）
    for banned in ("OPENSCA_INTERNAL_TOKEN", "OPENSCA_JWT_SECRET", "OPENSCA_USERS",
                   "OPENSCA_ADMIN_PASSWORD", "MYSQL_PASSWORD"):
        env.pop(banned, None)
    return env
