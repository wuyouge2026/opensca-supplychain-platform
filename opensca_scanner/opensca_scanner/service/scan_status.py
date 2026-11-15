"""扫描任务状态与进度的统一口径（问题清单第 7 项）。

为什么需要：同一套扫描引擎有两条入口链路——
``/api/scan``（线程队列，供浏览器/Java 业务调用）与 ``/api/internal/scanner``
（注册表 + ScannerRuntime，供内部调度）。两者状态串与进度字段此前各说各话：

- 主链路：``pending`` → ``running`` → ``completed/failed/cancelled``，**没有进度**；
- 内部链路：``queued`` → ``running`` → ...，**有 progress 0-100 与 stage_message**。

结果同一个扫描在两处看到的状态字不一样、进度一处有一处没有。本模块只做一件事：
把状态归一成一套词汇并给出进度契约，两条链路都从这里取，不再各自硬编码。
"""

from __future__ import annotations

# 规范状态（对外统一使用这一组）
PENDING = "pending"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"
CANCELLED = "cancelled"

#: 终态：不可再取消/再改变
TERMINAL_STATUSES = frozenset({COMPLETED, FAILED, CANCELLED})

#: 历史/内部链路的别名 → 规范状态
_ALIASES = {
    "queued": PENDING,
    "created": PENDING,
    "accepted": PENDING,
    "running": RUNNING,
    "scanning": RUNNING,
    "completed": COMPLETED,
    "success": COMPLETED,
    "succeeded": COMPLETED,
    "failed": FAILED,
    "error": FAILED,
    "cancelled": CANCELLED,
    "canceled": CANCELLED,
}

#: 进度契约：0 起步、100 结束；中间阶段由引擎上报
PROGRESS_START = 0
PROGRESS_DONE = 100


def normalize(status: str | None) -> str:
    """把任意链路的状态字归一成规范状态。

    Args:
        status: 原始状态（可能来自旧记录、内部链路或用户输入）

    Returns:
        规范状态；无法识别时返回原值的小写形式（不臆造为 pending）。
    """
    raw = (status or "").strip().lower()
    if not raw:
        return ""
    return _ALIASES.get(raw, raw)


def is_terminal(status: str | None) -> bool:
    """任务是否已到终态（不可再取消）。"""
    return normalize(status) in TERMINAL_STATUSES


def is_pending(status: str | None) -> bool:
    """任务是否仍在排队（尚未开始执行）。"""
    return normalize(status) == PENDING


def is_running(status: str | None) -> bool:
    """任务是否正在执行。"""
    return normalize(status) == RUNNING
