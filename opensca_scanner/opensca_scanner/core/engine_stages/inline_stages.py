"""串行阶段（A-01）：纯 Python CPU 密集或依赖外部状态的引擎。

线程并行对纯 Python CPU 密集（MinHash 指纹计算，受 GIL 限制）无收益，
保持串行；代码克隆检测的性能问题已由算法优化解决
（文件/大小闸门 + 单次哈希 + LSH 分带，见 scancode_engine.P-01 注释）。
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


class CodeCloneStage:
    name = "code_clone"
    parallel = False

    def __init__(self, ctx) -> None:
        self.ctx = ctx

    @property
    def engine(self):
        return self.ctx.engine

    def should_run(self) -> bool:
        return bool(self.engine.enable_code_clone) and self.engine.is_engine_enabled(
            "code_clone"
        )

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.scancode_engine import CodeCloneEngine

            cc_engine = CodeCloneEngine(
                known_fingerprints_path=self.engine.fingerprint_db_path,
            )
            if not cc_engine.is_available():
                logger.warning("代码克隆检测引擎不可用，已跳过")
                self.skip_reason = "代码克隆检测引擎不可用"
                return None
            logger.info("正在执行代码克隆检测...")
            return cc_engine.analyze(self.ctx.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"代码克隆检测失败: {e}")
            self.skip_reason = f"代码克隆检测失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results or not results.get("clones"):
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            cc_findings = merger.merge_to_findings_code_clone(
                results["clones"], ctx.calculator
            )
            ctx.all_findings.extend(cc_findings)
            logger.info(
                f"代码克隆检测完成: {len(results['clones'])} 个发现"
                f" (方法: {results['method']})"
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"代码克隆发现合并失败: {e}")


class IastStage:
    name = "iast"
    parallel = False

    def __init__(self, ctx) -> None:
        self.ctx = ctx

    @property
    def engine(self):
        return self.ctx.engine

    def should_run(self) -> bool:
        return bool(self.engine.enable_iast or self.engine.iast_report_path)

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.iast_engine import IASTEngine

            iast = IASTEngine(
                tool_path=self.engine.iast_path,
                report_path=self.engine.iast_report_path,
            )
            # 不因 is_available() 为假就跳过：没有运行期报告时引擎会退化为
            # 内置配置启发式，并把降级原因记进 scan_degradations（见 IASTEngine.scan）。
            if not iast.is_available():
                logger.info("未提供 IAST 运行期报告，退化为内置启发式检查")
            else:
                logger.info("正在执行 IAST 结果接入...")
            return iast.scan(self.ctx.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"IAST 接入失败: {e}")
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            iast_findings = merger.merge_to_findings_iast(results, ctx.calculator)
            ctx.all_findings.extend(iast_findings)
            logger.info(f"IAST 接入完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"IAST 发现合并失败: {e}")


class FuzzingStage:
    name = "fuzzing"
    parallel = False

    def __init__(self, ctx) -> None:
        self.ctx = ctx

    @property
    def engine(self):
        return self.ctx.engine

    def should_run(self) -> bool:
        return bool(self.engine.enable_fuzzing or self.engine.fuzzing_path)

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.fuzzing_engine import FuzzingEngine

            fuzzing = FuzzingEngine(
                tool_path=self.engine.fuzzing_path,
                corpus_path=self.engine.fuzzing_corpus_path,
            )
            # 同上：无崩溃报告时退化为内置入口/语料检查，并记录降级原因
            if not fuzzing.is_available():
                logger.info("未导入 fuzzing 崩溃报告，退化为内置入口/语料检查")
            logger.info("正在执行 Fuzzing 结果接入...")
            return fuzzing.scan(self.ctx.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Fuzzing 接入失败: {e}")
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            fuzzing_findings = merger.merge_to_findings_fuzzing(results, ctx.calculator)
            ctx.all_findings.extend(fuzzing_findings)
            logger.info(f"Fuzzing 接入完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Fuzzing 发现合并失败: {e}")


def _run_serial_stage(stage) -> Any:
    """串行阶段执行（scan 可能含子进程，但主线程直接调用）。"""
    try:
        return stage.scan()
    except Exception as exc:  # noqa: BLE001 —— 单引擎失败不阻断主扫描
        logger.warning(f"引擎 {stage.name} 串行阶段异常: {exc}")
        return None
