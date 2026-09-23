"""日志配置的回归守卫（审计报告 §11.31 F-15）。

根因回顾：``setup_logging()`` 只在 CLI 入口被调用，FastAPI 入口漏了。根日志器没有任何
handler 时，Python 只输出 WARNING 及以上（``logging.lastResort``），因此服务里所有
``logger.info(...)``（Copilot "消息 N 条"、修复建议生成、过期会话清理条数等）**被静默丢弃**——
API 容器里只剩 uvicorn 的访问日志，链路排查只能靠猜。

守卫方式：**在干净的子进程里导入真实入口模块**，检查根日志器确实被配置成可输出 INFO。
比匹配源码字符串强：删掉那次调用就会失败，而不管代码被怎么改写。
"""

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from opensca_scanner import LOG_LEVEL_ENV, _resolve_log_level, setup_logging

#: 含真实包的目录（``opensca_scanner/opensca_scanner/__init__.py`` 所在层）。
#: 子进程必须以此为工作目录：从仓库根起跑时 ``opensca_scanner`` 会被解析成
#: **namespace 包**（那一层没有 ``__init__.py``），导致 ``from opensca_scanner import ...`` 失败。
PROJECT_DIR = Path(__file__).resolve().parents[1]#: 在子进程里导入入口并回报日志配置实况
_PROBE = """
import json, logging
import {module}  # noqa: F401  仅需导入以触发入口的日志配置
from opensca_scanner import setup_logging

logger = logging.getLogger("opensca_scanner.service.routers.internal_copilot")
root = logging.getLogger()
before = len(root.handlers)
setup_logging()  # 二次调用应当是安全的空操作（不得叠加 handler）
after = len(root.handlers)
print("PROBE" + json.dumps({{
    "level": logging.getLevelName(root.level),
    "info_enabled": logger.isEnabledFor(logging.INFO),
    "handlers_before": before,
    "handlers_after": after,
}}))
"""


def _probe_entry(module: str, *, log_level: str | None = None) -> dict:
    """在干净子进程里导入入口模块，回报根日志器实况。"""
    env = {**os.environ}
    env.pop("PYTEST_CURRENT_TEST", None)
    if log_level is None:
        env.pop(LOG_LEVEL_ENV, None)
    else:
        env[LOG_LEVEL_ENV] = log_level

    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_DIR), env["PYTHONPATH"]] if env.get("PYTHONPATH") else [str(PROJECT_DIR)]
    )
    proc = subprocess.run(
        [sys.executable, "-c", _PROBE.format(module=module)],
        capture_output=True,
        text=True,
        cwd=str(PROJECT_DIR),
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, f"导入 {module} 失败：{proc.stderr[-2000:]}"
    for line in proc.stdout.splitlines():
        if line.startswith("PROBE"):
            return json.loads(line[len("PROBE"):])
    raise AssertionError(f"子进程未返回探测结果：stdout={proc.stdout!r} stderr={proc.stderr[-2000:]}")


@pytest.mark.parametrize(
    "module",
    [
        "opensca_scanner.service.fastapi_app",  # F-15 的现场：API 入口
        "opensca_scanner.cli.entry",           # 既有正确实现，防止被"顺手统一"时删掉
    ],
)
def test_entry_configures_logging_so_module_info_is_visible(module):
    """每个入口都必须把根日志器配到 INFO，否则模块级 logger.info 静默丢失。"""
    probe = _probe_entry(module)

    assert probe["info_enabled"] is True, f"{module} 未配置日志：INFO 日志会被静默丢弃"
    assert probe["level"] == "INFO"


def test_logging_setup_is_idempotent():
    """重复调用入口不得叠加 handler（否则日志会成倍重复输出）。"""
    probe = _probe_entry("opensca_scanner.service.fastapi_app")

    assert probe["handlers_after"] == probe["handlers_before"]


def test_log_level_env_override(monkeypatch):
    """环境变量 LOG_LEVEL 生效——此前该变量全仓无人消费，compose 设了也不起作用。"""
    monkeypatch.setenv(LOG_LEVEL_ENV, "DEBUG")
    assert _resolve_log_level() == logging.DEBUG

    monkeypatch.setenv(LOG_LEVEL_ENV, "warning")
    assert _resolve_log_level() == logging.WARNING


def test_explicit_level_beats_env(monkeypatch):
    """显式传参优先于环境变量。"""
    monkeypatch.setenv(LOG_LEVEL_ENV, "DEBUG")
    assert _resolve_log_level(logging.ERROR) == logging.ERROR
    assert _resolve_log_level("critical") == logging.CRITICAL


@pytest.mark.parametrize("bad", ["", "   ", "VERBOSE", "不是级别"])
def test_invalid_log_level_falls_back_to_info(monkeypatch, bad):
    """级别配错不得让进程起不来：一律回退 INFO（fail-safe）。"""
    monkeypatch.setenv(LOG_LEVEL_ENV, bad)
    assert _resolve_log_level() == logging.INFO


def test_setup_logging_accepts_level_name_in_process():
    """setup_logging 接受级别名称（不抛错），兼容既有 setup_logging() 调用方式。"""
    setup_logging()
    setup_logging(logging.WARNING)
    setup_logging("INFO")
