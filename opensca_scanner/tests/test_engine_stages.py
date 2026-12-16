"""A-01 引擎阶段注册表测试。

核心约束：**新增引擎不改编排器**——Stage 实现注册即生效；编排器
（scan_engine.run）只做「并行 scan → 串行 merge」，阶段次序由注册表决定。
"""

from __future__ import annotations

from opensca_scanner.core.engine_stages import build_default_stages
from opensca_scanner.core.engine_stages.base import EngineStage, StageContext


class _FakeEngine:
    trivy_path = ""
    semgrep_path = ""
    depreach_path = ""
    osvscanner_path = ""
    jelly_path = ""
    jelly_vulns_path = ""
    dast_url = ""
    dast_path = ""
    enable_secret_scan = False
    enable_provenance_check = False
    enable_misconfig_check = False
    enable_cicd_check = False
    enable_code_clone = False
    enable_iast = False
    iast_report_path = ""
    enable_fuzzing = False
    fuzzing_path = ""
    trivy_scan_type = "fs"
    semgrep_config = ""
    fingerprint_db_path = ""
    iast_path = ""
    fuzzing_corpus_path = ""
    zizmor_path = ""


class _RecordingStage(EngineStage):
    """最小 Stage：scan 返回名字，merge 写入 ctx（用于验证编排语义）。"""

    name = "recording"
    parallel = True

    def should_run(self) -> bool:
        return True

    def scan(self):
        return self.name

    def merge(self, results, ctx) -> None:
        if results:
            ctx.all_findings.append(results)


def test_registry_returns_all_default_stages_in_documented_order():
    ctx = StageContext(engine=_FakeEngine(), project_path="/tmp/x")
    stages = build_default_stages(ctx)
    names = [s.name for s in stages]
    # 与拆分前 run() 的引擎块顺序逐一对齐（合并次序 = 发现次序）；
    # cnVuln 是 2026-12-16 新增的管线规则型覆盖探针（国内漏洞库 SQLite 默认化）
    assert names == [
        "dast_precheck", "trivy", "semgrep", "depreach", "osvscanner",
        "jelly", "dast", "iast", "fuzzing", "code_clone",
        "secret", "provenance", "misconfig", "zizmor",
        "activityCheck", "containerCheck", "versionPolicy", "cnVuln",
    ]


def test_disabled_stage_skipped_by_orchestration_semantics():
    ctx = StageContext(engine=_FakeEngine(), project_path="/tmp/x")
    stages = build_default_stages(ctx)
    enabled = [s for s in stages if s.should_run()]
    # 引擎全关（FakeEngine 所有开关 false）→ 无阶段存活（预检也需要 dast 参数）
    assert [s.name for s in enabled] == []


def test_new_stage_registers_without_orchestrator_changes():
    """新增引擎 = 追加 Stage 实例，编排循环直接消费（鸭子类型）。"""
    ctx = StageContext(engine=_FakeEngine(), project_path="/tmp/x")
    stages = build_default_stages(ctx)
    custom = _RecordingStage(ctx)
    stages.append(custom)

    executed = []
    for s in stages:
        if not s.should_run():
            continue
        if s.parallel:
            executed.append(s.name)  # 并行阶段在真实编排里进线程池，这里记录语义
        results = s.scan()
        s.merge(results, ctx)

    assert "recording" in executed
    assert ctx.all_findings == ["recording"]


def test_parallel_flag_marks_cpu_bound_stages_serial():
    ctx = StageContext(engine=_FakeEngine(), project_path="/tmp/x")
    stages = {s.name: s for s in build_default_stages(ctx)}
    # 纯 Python CPU 密集（受 GIL 限制）必须串行
    assert stages["code_clone"].parallel is False
    assert stages["dast_precheck"].parallel is False
    # 子进程型引擎并行
    assert stages["trivy"].parallel is True
    assert stages["zizmor"].parallel is True
