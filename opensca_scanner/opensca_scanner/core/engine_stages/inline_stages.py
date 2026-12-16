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
            # FP-CLONE-01：许可证头匹配不是克隆。默认配置下引擎根本不产出
            # license_header 结果；若调用方显式 opt-in（enable_header_check=
            # True），这里把它改判为 license 类别（rule 前缀 LICENSE_HEADER_）
            # 上报，避免诊断输出再次污染 code_clone 流。
            license_header_items = [
                c for c in results["clones"]
                if c.get("match_type") == "license_header"
            ]
            clone_items = [
                c for c in results["clones"]
                if c.get("match_type") != "license_header"
            ]
            if license_header_items:
                logger.info(
                    "代码克隆引擎产出 %d 条许可证头匹配，改判为 license 类别上报",
                    len(license_header_items),
                )
            if clone_items:
                cc_findings = merger.merge_to_findings_code_clone(
                    clone_items, ctx.calculator
                )
                ctx.all_findings.extend(cc_findings)
            if license_header_items:
                lic_findings = merger.merge_to_findings_license_header(
                    license_header_items, ctx.calculator
                )
                ctx.all_findings.extend(lic_findings)
            logger.info(
                f"代码克隆检测完成: {len(clone_items)} 个克隆发现"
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


class _PipelineRuleStage:
    """管线规则型引擎的覆盖探针（P1-4）。

    这三个引擎（活跃度/容器配置/版本策略）不是外部 CLI 阶段，规则在
    ``pipeline.run()`` 里逐组件执行，发现早已进入 ``ctx.all_findings``。
    但它们同样是用户可勾选的"检测引擎"：启用却没有任何数据源/命中对象时
    必须如实报 ``ran=False`` + 原因，而不是静默 0 条。

    探针只查「规则是否已注册 + 数据源/前置条件是否成立」，不重复执行规则；
    命中数由 ``coverage_findings`` 按 rule_id 回填。
    """

    parallel = False
    name = ""
    rule_id = ""
    skip_reason: str | None = None

    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.skip_reason = None

    def _rule(self):
        pipeline = getattr(self.ctx, "pipeline", None)
        if pipeline is None:
            return None
        for rule in getattr(pipeline, "rules", []) or []:
            if getattr(rule, "rule_id", None) == self.rule_id:
                return rule
        return None

    def should_run(self) -> bool:
        return self._rule() is not None

    def scan(self) -> Any:
        rule = self._rule()
        if rule is None:
            self.skip_reason = "未启用"
            return None
        reason = self._unavailable_reason(rule)
        # 规则若已经产出了发现（如活跃度命中内置样例/缓存），就不能说它没运行；
        # 只有「前置条件不成立且 0 命中」才是用户会误读成“没风险”的情形。
        if reason and self._count_findings() == 0:
            self.skip_reason = reason
            return None
        return {"rule_loaded": True}

    def merge(self, results: Any, ctx) -> None:
        return None

    def coverage_findings(self, results: Any, ctx) -> int:
        return self._count_findings()

    def _count_findings(self) -> int:
        count = 0
        for finding in getattr(self.ctx, "all_findings", []) or []:
            rule_id = (
                finding.get("rule_id")
                if isinstance(finding, dict)
                else getattr(finding, "rule_id", "")
            )
            if self._matches(str(rule_id or "")):
                count += 1
        return count

    def _matches(self, rule_id: str) -> bool:
        return rule_id == self.rule_id

    def _unavailable_reason(self, rule) -> str | None:
        return None


class ActivityCheckStage(_PipelineRuleStage):
    """维护活跃度评分：没有任何可用数据源时如实标记未运行。"""

    name = "activityCheck"
    rule_id = "ACTIVITY_SCORE_001"

    def _unavailable_reason(self, rule) -> str | None:
        has_source = getattr(rule, "has_data_source", None)
        if callable(has_source) and not has_source():
            return "未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）"
        return None


class ContainerCheckStage(_PipelineRuleStage):
    """容器配置合规：规则只在组件 paths 里找容器配置文件（不在项目目录找）。"""

    name = "containerCheck"
    rule_id = "CONTAINER-CONFIG-001"

    def _matches(self, rule_id: str) -> bool:
        return rule_id.startswith("CONTAINER-")

    def _unavailable_reason(self, rule) -> str | None:
        finder = getattr(rule, "_find_dockerfiles", None)
        if not callable(finder):
            return None
        components = [
            getattr(ec, "component", None)
            for ec in getattr(self.ctx, "enhanced_components", []) or []
        ]
        if not any(comp is not None for comp in components):
            # 兜底：直接跑 pipeline 时组件在 last_context 里
            pipeline = getattr(self.ctx, "pipeline", None)
            last = getattr(pipeline, "last_context", {}) or {}
            components = list(last.get("components") or [])
        if not any(comp is not None and finder(comp) for comp in components):
            return "未发现容器配置文件（Dockerfile 等）"
        return None


class VersionPolicyStage(_PipelineRuleStage):
    """版本策略检测：纯规则，只要已加载且评估过就算运行（0 命中也是结论）。"""

    name = "versionPolicy"
    rule_id = "VERSION_POLICY_001"

    def coverage_note(self, results: Any, ctx) -> str | None:
        if self._count_findings() == 0:
            return "规则已加载，未命中"
        return None


class CNVulnStage(_PipelineRuleStage):
    """国内漏洞库匹配（cnVuln）覆盖探针（2026-12-16）。

    与 activityCheck 同语义：规则在 ``pipeline.run()`` 里逐组件执行，这里只探
    「规则是否注册 + 漏洞库是否可用」。区别在"库可用"的判定与说明来源——
    库的形态（SQLite 优先 / JSON 兜底）、记录条数与新鲜度都从
    ``Pipeline.data_readiness["cn_vuln_*"]`` 读取（create_default_pipeline 统一填好），
    探针不重复加载库文件。

    语义：
    - 规则未注册 → ``ran=false, error="未启用"``；
    - SQLite / JSON 均无产出能力（无库或 0 条记录）且 0 命中 → ``ran=false`` +
      原因（缺库必须显式可见，不能被读成"没有风险"）；
    - 任一库可用（或已命中）→ ``ran=true``，``note`` 携带记录条数与更新日期
      （对齐 versionPolicy 的 note 模式，UI 直接展示"库 N 条，更新于 X"）。
    """

    name = "cnVuln"
    rule_id = "CN_VULN_001"

    def _readiness(self, key: str) -> dict:
        pipeline = getattr(self.ctx, "pipeline", None)
        readiness = getattr(pipeline, "data_readiness", {}) or {}
        entry = readiness.get(key) or {}
        return entry if isinstance(entry, dict) else {}

    def _db_count(self, entry: dict) -> int:
        return int(entry.get("records") or 0)

    def _freshness(self, entry: dict) -> str:
        return str(entry.get("updated_at") or "")

    def _sqlite_entry(self) -> tuple[dict, str]:
        entry = self._readiness("cn_vuln_sqlite")
        return entry, str(entry.get("path") or "")

    def _json_entry(self) -> tuple[dict, str]:
        entry = self._readiness("cn_vuln_db")
        return entry, str(entry.get("path") or "")

    def _unavailable_reason(self, rule) -> str | None:
        # 有命中 → 不判不可用（如历史内置样例已产出）
        if self._count_findings() > 0:
            return None
        sqlite_entry, sqlite_path = self._sqlite_entry()
        json_entry, json_path = self._json_entry()
        sqlite_ok = bool(sqlite_path) and self._db_count(sqlite_entry) > 0
        json_ok = bool(json_path) and bool(json_entry.get("present")) and self._db_count(json_entry) > 0
        if not sqlite_ok and not json_ok:
            return (
                "国内漏洞库不可用：SQLite（"
                f"{sqlite_path or '未配置'}）与 JSON（{json_path or '未配置'}）"
                "均缺失或为空，CNVuln 未产出任何结论"
            )
        return None

    def coverage_note(self, results: Any, ctx) -> str | None:
        parts: list[str] = []
        sqlite_entry, sqlite_path = self._sqlite_entry()
        if sqlite_path and self._db_count(sqlite_entry) > 0:
            note = f"库 {self._db_count(sqlite_entry):,} 条"
            freshness = self._freshness(sqlite_entry)
            if freshness:
                note += f"，更新于 {freshness}"
            note += f"（SQLite：{sqlite_path}）"
            parts.append(note)
        json_entry, json_path = self._json_entry()
        if json_path and bool(json_entry.get("present")) and self._db_count(json_entry) > 0:
            note = f"JSON {self._db_count(json_entry):,} 条"
            freshness = self._freshness(json_entry)
            if freshness:
                note += f"，更新于 {freshness}"
            parts.append(note)
        if not parts:
            # 库在但 0 条 / 库空：给一条可读说明而不是静默
            if self._count_findings() == 0:
                return "规则已加载，漏洞库无记录"
            return None
        return "；".join(parts)


def _run_serial_stage(stage) -> Any:
    """串行阶段执行（scan 可能含子进程，但主线程直接调用）。"""
    try:
        return stage.scan()
    except Exception as exc:  # noqa: BLE001 —— 单引擎失败不阻断主扫描
        logger.warning(f"引擎 {stage.name} 串行阶段异常: {exc}")
        return None
