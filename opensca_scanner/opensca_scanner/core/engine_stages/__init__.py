"""引擎阶段注册表（A-01 编排器拆分）。

新增引擎三步：
  1. 在 ``external_engines.py``（子进程型，可并行）或 ``inline_stages.py``
     （CPU 密集/串行）实现 ``EngineStage`` 子类；
  2. 在本模块 ``build_default_stages`` 里注册一行；
  3. 不需要改编排器（scan_engine.run）——注册顺序即合并顺序。
"""

from __future__ import annotations

from opensca_scanner.core.engine_stages.base import EngineStage, StageContext
from opensca_scanner.core.engine_stages.external_engines import (
    DastPrecheckStage,
    DastStage,
    DepreachStage,
    JellyStage,
    MisconfigStage,
    OsvscannerStage,
    ProvenanceStage,
    SemgrepStage,
    SecretStage,
    TrivyStage,
    ZizmorStage,
)
from opensca_scanner.core.engine_stages.inline_stages import (
    CodeCloneStage,
    FuzzingStage,
    IastStage,
)


def build_default_stages(ctx: StageContext) -> list:
    """构建默认编排的全部阶段。

    注册顺序 = 合并顺序（与拆分前 run() 的引擎块顺序逐一对齐，保证
    发现进入 all_findings 的次序、去重与评分口径不变）。

    顺序 = 拆分前 run() 的引擎块顺序逐一对齐：
    DAST 预检 → trivy → semgrep → depreach → osv → jelly → dast → IAST →
    fuzzing → 代码克隆 → secret → provenance → misconfig → zizmor。
    （并行阶段只重排 scan 时序，merge 次序由本表决定，保证发现次序不变。）
    """
    stages: list[EngineStage] = [
        DastPrecheckStage(ctx),
        TrivyStage(ctx),
        SemgrepStage(ctx),
        DepreachStage(ctx),
        OsvscannerStage(ctx),
        JellyStage(ctx),
        DastStage(ctx),
        IastStage(ctx),
        FuzzingStage(ctx),
        CodeCloneStage(ctx),
        SecretStage(ctx),
        ProvenanceStage(ctx),
        MisconfigStage(ctx),
        ZizmorStage(ctx),
    ]
    return stages
