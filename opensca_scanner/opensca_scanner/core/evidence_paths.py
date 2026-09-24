"""证据路径归一化：把扫描工作目录前缀剥离为仓库相对路径。

背景（测试缺陷 D10）：扫描会把项目落到临时工作目录（如
``/tmp/opensca-scan-w1wjethe/project/nginx.conf``），引擎把该绝对路径直接写进 finding 的
标题/描述/extra_data。对外报告与界面因此暴露服务端内部路径结构（信息泄漏，也影响可读性）。

统一在这里处理：任何要写进 finding 的路径都先经过 :func:`public_path`。
"""

from __future__ import annotations

import re
from typing import Any

# 匹配扫描临时工作目录前缀：<tmp>/opensca-scan-<id>/(可选 project|src)/
_SCAN_PREFIX = re.compile(r"^.*?opensca-scan-[^/\\]+[/\\](?:project[/\\]|src[/\\])?")
# 兜底：其它形式的临时目录（webhook 扫描等）
_TMP_PREFIX = re.compile(r"^(?:/tmp/|/var/folders/[^ ]+/)[^/\\]+[/\\]")


def public_path(raw: Any) -> str:
    """返回可对外展示的路径：剥离扫描临时目录，保留仓库内相对路径。

    Args:
        raw: 原始路径（可能为 None 或非字符串）。

    Returns:
        归一化后的路径；空输入返回空串；无法识别前缀时原样返回（去掉前导分隔符）。
    """
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    text = _SCAN_PREFIX.sub("", text)
    if text.startswith("/tmp/") or text.startswith("/var/folders/"):
        text = _TMP_PREFIX.sub("", text)
    return text.lstrip("/\\")
