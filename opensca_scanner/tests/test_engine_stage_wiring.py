"""引擎阶段编排接线测试（对应问题清单第 1 项）。

历史缺陷：``core/engine_stages`` 那套 Stage 抽象（并行 scan + 串行 merge）只被
``tests/test_engine_stages.py`` 引用，``ScanEngine.run()`` 仍然是 400+ 行内联块，
全包没有 ThreadPoolExecutor——"并行"只存在于注释里，同一份编排逻辑维护了两遍。

本文件守住接线后的四个契约：
1. **真的并行**：多个阶段同时 scan，总耗时接近单个而非累加；
2. **合并顺序 = 注册顺序**：并行只改 scan 时序，不改发现进入 all_findings 的次序；
3. **失败隔离**：单阶段 scan/merge 抛异常不影响其它阶段；
4. **编排单一入口**：run() 不再内联引擎实现（防止有人图省事把块写回去）。
"""

from __future__ import annotations

import inspect
import time

import pytest

from opensca_scanner.core.engine_stages import build_default_stages, run_stages
from opensca_scanner.core.engine_stages.base import EngineStage, StageContext


class _FakeStage(EngineStage):
    """可控的假阶段：记录 scan/merge 顺序，可注入延时与异常。"""

    def __init__(self, ctx, name, *, enabled=True, delay=0.0, scan_raises=False,
                 merge_raises=False, findings=1, records=None, parallel=True):
        super().__init__(ctx)
        self.name = name
        self.parallel = parallel
        self._enabled = enabled
        self._delay = delay
        self._scan_raises = scan_raises
        self._merge_raises = merge_raises
        self._findings = findings
        self._records = records if records is not None else []
        self.scanned = False
        self.merged = False

    def should_run(self):
        return self._enabled

    def scan(self):
        self._records.append(f"scan-start:{self.name}")
        self.scanned = True
        if self._delay:
            time.sleep(self._delay)
        if self._scan_raises:
            raise RuntimeError(f"scan boom {self.name}")
        self._records.append(f"scan-end:{self.name}")
        return [f"result-{self.name}"]

    def merge(self, results, ctx):
        # 与真实 Stage 一致：scan 没产物（失败/未启用）时直接返回
        if not results:
            return
        self.merged = True
        self._records.append(f"merge:{self.name}")
        if self._merge_raises:
            raise RuntimeError(f"merge boom {self.name}")
        for _ in range(self._findings):
            ctx.all_findings.append({"stage": self.name})


def _ctx():
    return StageContext(engine=None, project_path="/tmp/project")


class TestParallelExecution:
    def test_parallel_stages_overlap(self):
        """3 个各 0.25s 的并行阶段总耗时应接近 0.25s 而不是 0.75s。"""
        ctx = _ctx()
        stages = [_FakeStage(ctx, f"s{i}", delay=0.25) for i in range(3)]

        started = time.monotonic()
        run_stages(stages, max_workers=3)
        elapsed = time.monotonic() - started

        assert elapsed < 0.6, f"阶段没有并行执行，耗时 {elapsed:.2f}s"
        assert all(s.scanned and s.merged for s in stages)

    def test_serial_stage_is_not_parallelized(self):
        """parallel=False 的阶段仍串行执行（CPU 密集/依赖前序产物）。"""
        ctx = _ctx()
        records: list[str] = []
        stages = [
            _FakeStage(ctx, "serial", delay=0.1, records=records, parallel=False),
            _FakeStage(ctx, "par", delay=0.1, records=records),
        ]

        run_stages(stages, max_workers=4)

        # 串行阶段先完整跑完，并行阶段才会开始
        assert records.index("scan-end:serial") < records.index("scan-start:par")


class TestMergeOrder:
    def test_merge_follows_registration_order(self):
        ctx = _ctx()
        records: list[str] = []
        # 故意让靠后的阶段 scan 更快，验证合并顺序不受完成时间影响
        stages = [
            _FakeStage(ctx, "slow", delay=0.15, records=records),
            _FakeStage(ctx, "fast", delay=0.0, records=records),
            _FakeStage(ctx, "mid", delay=0.05, records=records),
        ]

        summary = run_stages(stages, max_workers=3)

        merge_order = [r.split(":", 1)[1] for r in records if r.startswith("merge:")]
        assert merge_order == ["slow", "fast", "mid"], "合并顺序必须等于注册顺序"
        # 发现进入 all_findings 的次序也随之固定
        assert [f["stage"] for f in ctx.all_findings] == ["slow", "fast", "mid"]
        assert [s["stage"] for s in summary] == ["slow", "fast", "mid"]


class TestFailureIsolation:
    def test_disabled_stage_never_scans(self):
        ctx = _ctx()
        disabled = _FakeStage(ctx, "off", enabled=False)
        enabled = _FakeStage(ctx, "on")

        summary = run_stages([disabled, enabled])

        assert disabled.scanned is False
        assert enabled.scanned is True
        # P0-3：coverage 统一形状 {stage, ran, findings, error}；未启用时 ran=False 且带原因
        assert {
            "stage": "off",
            "ran": False,
            "findings": 0,
            "error": "未启用",
        } in summary

    def test_scan_exception_does_not_break_others(self):
        ctx = _ctx()
        bad = _FakeStage(ctx, "bad", scan_raises=True)
        good = _FakeStage(ctx, "good")

        summary = run_stages([bad, good], max_workers=2)

        assert good.merged is True
        assert [f["stage"] for f in ctx.all_findings] == ["good"]
        # P0-3：scan 抛异常意味着该引擎没有成功产出，必须 ran=False 且带 error，
        # 否则复测会把“引擎崩了导致 finding 消失”误判为 FIXED。
        bad_entry = next(s for s in summary if s["stage"] == "bad")
        assert bad_entry["ran"] is False
        assert bad_entry.get("error"), "扫描异常必须进入摘要，不能静默"

    def test_merge_exception_is_recorded(self):
        ctx = _ctx()
        bad = _FakeStage(ctx, "bad", merge_raises=True)
        good = _FakeStage(ctx, "good")

        summary = run_stages([bad, good])

        bad_entry = next(s for s in summary if s["stage"] == "bad")
        assert bad_entry.get("error"), "合并异常必须进入摘要，不能静默"
        assert [f["stage"] for f in ctx.all_findings] == ["good"]

    def test_all_disabled_returns_empty_summary(self):
        ctx = _ctx()
        stages = [_FakeStage(ctx, "a", enabled=False), _FakeStage(ctx, "b", enabled=False)]
        assert all(not s["ran"] for s in run_stages(stages))


class TestSingleEntryPoint:
    """防回退：编排只能有一处实现。"""

    def test_scan_engine_uses_run_stages(self):
        from opensca_scanner.cli import scan_engine as se

        source = inspect.getsource(se)
        assert "run_stages(" in source, "run() 必须通过 run_stages 执行引擎阶段"
        assert "build_default_stages(" in source

    @pytest.mark.parametrize(
        "inline_marker",
        [
            "SemgrepEngine(",
            "DepReachEngine(",
            "OSVScannerEngine(",
            "JellyEngine(",
            "ZizmorEngine(",
        ],
    )
    def test_engine_blocks_not_reinlined(self, inline_marker):
        """引擎实例化必须留在 Stage 里；scan_engine 里再出现就是又分叉了。"""
        from opensca_scanner.cli import scan_engine as se

        assert inline_marker not in inspect.getsource(se), (
            f"scan_engine 又内联了 {inline_marker}，请改为在 Stage 中实现"
        )

    def test_no_inline_engine_merge(self):
        """引擎结果合并（merge_to_findings*）只允许出现在 Stage/merger 内。"""
        from opensca_scanner.cli import scan_engine as se

        assert "merge_to_findings" not in inspect.getsource(se)

    def test_only_sbom_dependency_path_uses_trivy(self):
        """TrivyEngine 允许保留一处：SBOM 依赖边需要 cyclonedx 文档，不是扫描块。"""
        from opensca_scanner.cli import scan_engine as se

        source = inspect.getsource(se)
        assert source.count("TrivyEngine(") == 1, (
            "Trivy 的扫描实例化必须在 TrivyStage；剩余唯一允许的是 SBOM 依赖边"
        )
        assert "dependency_document(project_path)" in source

    def test_default_stage_registry_covers_documented_engines(self):
        ctx = _ctx()
        names = [s.name for s in build_default_stages(ctx)]
        for expected in ("trivy", "semgrep", "depreach", "osvscanner", "jelly",
                         "dast", "secret", "provenance", "zizmor"):
            assert expected in names, f"默认编排缺少阶段: {expected}"
