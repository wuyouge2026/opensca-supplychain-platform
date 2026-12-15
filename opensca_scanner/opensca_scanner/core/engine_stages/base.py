"""引擎阶段抽象（A-01 编排器拆分）。

背景实测教训：ScanEngine.run() 曾是 1800 行巨石方法，10+ 个引擎的
「扫描子进程 + 发现合并」全部内联。P-03 并行化重构时一次块替换残留
就产生 IndentationError——加引擎=改上帝方法=高风险低信心。

本模块把每个引擎封装为 **Stage**：

  - ``should_run()``  是否启用（读引擎配置，不发子进程）
  - ``scan()``        子进程扫描阶段（**线程并行**执行；subprocess.run
                      释放 GIL，IO/CPU 等待互相重叠；失败返回 None 不抛）
  - ``merge(results, ctx)``  发现合并与组件关联（**主线程串行**执行，
                      直接改写 ctx，共享状态零竞争）

编排器只负责：构建 ctx → 并行跑 scan → 按注册顺序串行 merge。
新增引擎 = 新写一个 Stage 类 + 在 ``build_default_stages`` 注册一行，
不改编排器代码。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class StageContext:
    """一次扫描中各阶段共享的载体（合并阶段直接就地修改）。"""

    engine: Any                       # ScanEngine（配置与路径来源）
    project_path: str
    all_findings: list = field(default_factory=list)
    enhanced_components: list = field(default_factory=list)
    calculator: Any = None
    pipeline: Any = None              # 管线对象：供规则型引擎阶段读取规则是否加载


class EngineStage:
    """引擎阶段基类：子类必须给出 name/should_run/scan/merge。"""

    name: str = ""
    #: False = 串行执行（纯 Python CPU 密集受 GIL 限制，或依赖前序阶段产物）
    parallel: bool = True
    #: 本次 run_stages 中该阶段是否因“启用但不可用/前置条件不满足”而跳过。
    #: 编排器读取它，把 ran 记为 False 并带上原因——否则“启用但静默跳过”会
    #: 被当成 ran=true / 0 发现，复测就会把消失的 finding 误判为已修复。
    skip_reason: str | None = None

    def __init__(self, ctx: StageContext) -> None:
        self.ctx = ctx

    @property
    def engine(self) -> Any:
        return self.ctx.engine

    @property
    def project_path(self) -> str:
        return self.ctx.project_path

    def should_run(self) -> bool:  # pragma: no cover - 接口约定
        raise NotImplementedError

    def scan(self) -> Any:  # pragma: no cover - 接口约定
        """子进程/IO 阶段。返回任意结果（合并阶段消费），失败返回 None。"""
        raise NotImplementedError

    def merge(self, results: Any, ctx: StageContext) -> None:
        """合并阶段：把 scan 结果转成 Finding 并写入 ctx。失败在编排器侧兜底。"""
        raise NotImplementedError

    def coverage_findings(self, results: Any, ctx: StageContext) -> int | None:
        """覆盖摘要里的命中数（可选钩子）。

        默认 ``None``：编排器用 merge 前后 ``all_findings`` 的增量计算。
        管线规则型引擎的 finding 在 ``pipeline.run()`` 阶段就已进入 all_findings，
        它们的 merge 不再新增，需要自己回报归属的发现数，否则会恒为 0。
        """
        return None

    def coverage_note(self, results: Any, ctx: StageContext) -> str | None:
        """覆盖摘要里的附加说明（可选钩子，如“规则已加载，未命中”）。"""
        return None
