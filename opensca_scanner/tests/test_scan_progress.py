# -*- coding: utf-8 -*-
"""扫描进度链路测试：引擎报点契约、异常吞噬、runtime 透传、回调载荷。

对应"扫描进度条"实施（2026-11-01 用户确认的推荐方案）：
- ScanEngine._report_progress 是唯一报点出口（异常不影响扫描主流程）；
- ScannerRuntime.run_task 把 progress_callback 透传给 engine.run；
- _notify_callback 载荷带 progress/stageMessage（spring applyCallback 显式进度优先）。
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.scanner_runtime import ScannerRuntime


# ── 引擎报点契约 ──────────────────────────────────────────────

def test_report_progress_none_callback_is_noop():
    """callback 缺省（本地 CLI 调用）→ 不报错、不调用。"""
    ScanEngine._report_progress(None, 40, "任何消息")  # 不抛即通过


def test_report_progress_invokes_callback_with_clamped_percent():
    """百分比夹取到 0-100，消息原样透传。"""
    seen: list[tuple[int, str]] = []
    cb = lambda pct, msg: seen.append((pct, msg))  # noqa: E731 - 测试用二元回调
    ScanEngine._report_progress(cb, 140, "超上限")
    ScanEngine._report_progress(cb, -5, "超下限")
    ScanEngine._report_progress(cb, 40, "正常")
    assert seen == [(100, "超上限"), (0, "超下限"), (40, "正常")]


def test_report_progress_swallows_callback_errors():
    """回调异常（如 registry 记录已删）只记日志，不中断扫描。"""
    def boom(_pct, _msg):
        raise KeyError("task removed")

    ScanEngine._report_progress(boom, 40, "消息")  # 不抛即通过


def test_run_passes_progress_callback_to_engine_path(tmp_path):
    """run() 把 progress_callback 透传到执行链（monkeypatch wrapper 提前退出验证首报点）。"""
    engine = ScanEngine(mock=True)
    seen: list[tuple[int, str]] = []
    target = tmp_path / "proj"
    target.mkdir()

    with patch.object(OpenSCAWrapperProxy, "scan", side_effect=RuntimeError("提前退出")):
        with pytest.raises(RuntimeError):
            engine.run(str(target), ["json"], str(tmp_path / "out"),
                       progress_callback=lambda p, m: seen.append((p, m)))

    assert seen, "run() 应在解析阶段前发出首个报点"
    first_pct, first_msg = seen[0]
    assert first_pct == 15
    assert "解析" in first_msg


from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper as OpenSCAWrapperProxy  # noqa: E402


# ── runtime 透传 ──────────────────────────────────────────────

def test_runtime_run_task_forwards_progress_callback(tmp_path, monkeypatch):
    """runtime.run_task 把 progress_callback 原样传给 engine.run。"""
    runtime = ScannerRuntime.__new__(ScannerRuntime)  # 跳过 __init__ 的外部依赖
    runtime.artifact_store = MagicMock()
    req = ScannerTaskCreateRequest(
        business_task_id="b-1", input_object_key="in/x.json", output_prefix="results/b-1")

    def _fake_download(_key, dest):
        source = dest / "in.json"      # .json 后缀跳过解压；内容为空即可
        source.write_text("{}", encoding="utf-8")
        return source

    monkeypatch.setattr(runtime, "_download_input", _fake_download)
    captured: dict = {}

    class _FakeEngine:
        def run(self, project_path, formats, output_dir, progress_callback=None):
            captured["callback"] = progress_callback
            if progress_callback:
                progress_callback(40, "阶段")
            from types import SimpleNamespace
            return SimpleNamespace(overall_score=1.0, overall_level="low",
                                   total_components=0, all_findings=[])

    monkeypatch.setattr(runtime, "_build_engine", lambda req, out: _FakeEngine())
    with patch("opensca_scanner.service.scanner_runtime.JSONRenderer") as renderer_cls:
        renderer_cls.return_value.render_to_dict.return_value = {"overall_score": 1}
        result = runtime.run_task(req, progress_callback=lambda p, m: None)

    assert callable(captured["callback"])
    assert result.status in {"completed", "failed"}
