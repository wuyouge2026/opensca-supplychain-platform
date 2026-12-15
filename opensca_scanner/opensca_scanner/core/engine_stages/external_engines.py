"""外部引擎阶段（A-01）：10 个子进程型引擎的 scan/merge 封装。

代码从 ScanEngine.run() 原样搬移（P-03 并行化后形态），行为保持不变：
scan 阶段线程并行、merge 阶段主线程串行、日志口径与降级登记一致。
"""

from __future__ import annotations

import logging
import os
from typing import Any

from opensca_scanner.core import runtime_mode, scan_degradations
from opensca_scanner.core.engine_stages.base import EngineStage

logger = logging.getLogger(__name__)


class TrivyStage(EngineStage):
    name = "trivy"

    def should_run(self) -> bool:
        return bool(self.engine.trivy_path) and self.engine.is_engine_enabled("trivy")

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.trivy_engine import TrivyEngine

            trivy = TrivyEngine(
                trivy_path=self.engine.trivy_path,
                scan_type=self.engine.trivy_scan_type,
                offline=runtime_mode.is_offline(),
                cache_dir=runtime_mode.trivy_cache_dir(),
            )
            if not trivy.is_available():
                logger.warning(f"Trivy CLI 不可用，已跳过: {self.engine.trivy_path}")
                self.skip_reason = f"Trivy CLI 不可用: {self.engine.trivy_path}"
                return None
            logger.info("正在执行 Trivy 扫描...")
            if self.engine.trivy_scan_type == "image":
                return trivy.scan_image(self.project_path)
            return trivy.scan_fs(self.project_path)
        except Exception as e:  # noqa: BLE001 —— 单引擎失败不阻断主扫描
            logger.warning(f"Trivy 扫描失败: {e}")
            self.skip_reason = f"Trivy 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            trivy_findings = merger.merge_to_findings(results, ctx.calculator)
            ctx.all_findings.extend(trivy_findings)
            trivy_by_pkg: dict[str, list] = {}
            for f in trivy_findings:
                name = f.component_name
                if name not in trivy_by_pkg:
                    trivy_by_pkg[name] = []
                trivy_by_pkg[name].append(f)
            for ec in ctx.enhanced_components:
                name = ec.component.name
                if name in trivy_by_pkg:
                    ec.findings.extend(trivy_by_pkg[name])
            logger.info(f"Trivy 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Trivy 发现合并失败: {e}")


class SemgrepStage(EngineStage):
    name = "semgrep"

    def should_run(self) -> bool:
        return bool(self.engine.semgrep_path) and self.engine.is_engine_enabled("semgrep")

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.semgrep_engine import SemgrepEngine

            semgrep = SemgrepEngine(
                semgrep_path=self.engine.semgrep_path,
                # 离线模式改用包内规则目录（runtime_mode 负责判定是否启用）
                config=runtime_mode.semgrep_config(self.engine.semgrep_config),
            )
            if not semgrep.is_available():
                logger.warning(f"Semgrep CLI 不可用，已跳过: {self.engine.semgrep_path}")
                self.skip_reason = f"Semgrep CLI 不可用: {self.engine.semgrep_path}"
                return None
            logger.info("正在执行 Semgrep 扫描...")
            return semgrep.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Semgrep 扫描失败: {e}")
            self.skip_reason = f"Semgrep 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            semgrep_findings = merger.merge_to_findings_semgrep(results, ctx.calculator)
            ctx.all_findings.extend(semgrep_findings)
            # 按文件路径关联组件
            semgrep_by_file: dict[str, list] = {}
            for f in semgrep_findings:
                file_path = f.extra_data.get("file_path", "")
                if file_path not in semgrep_by_file:
                    semgrep_by_file[file_path] = []
                semgrep_by_file[file_path].append(f)
            for ec in ctx.enhanced_components:
                for comp_path in ec.component.paths:
                    norm_path = os.path.normpath(comp_path)
                    if norm_path in semgrep_by_file:
                        ec.findings.extend(semgrep_by_file[norm_path])
                        break
            logger.info(f"Semgrep 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Semgrep 发现合并失败: {e}")


class DepreachStage(EngineStage):
    name = "depreach"

    def should_run(self) -> bool:
        return bool(self.engine.depreach_path) and self.engine.is_engine_enabled("depreach")

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.depreach_engine import DepReachEngine

            depreach = DepReachEngine(depreach_path=self.engine.depreach_path)
            if not depreach.is_available():
                logger.warning(f"DepReach 模块不可用，已跳过: {self.engine.depreach_path}")
                self.skip_reason = f"DepReach 模块不可用: {self.engine.depreach_path}"
                return None
            logger.info("正在执行 DepReach 扫描...")
            return depreach.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"DepReach 扫描失败: {e}")
            self.skip_reason = f"DepReach 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            depreach_findings = merger.merge_to_findings_depreach(results, ctx.calculator)
            ctx.all_findings.extend(depreach_findings)
            depreach_by_pkg: dict[str, list] = {}
            for f in depreach_findings:
                name = f.component_name
                if name not in depreach_by_pkg:
                    depreach_by_pkg[name] = []
                depreach_by_pkg[name].append(f)
            for ec in ctx.enhanced_components:
                name = ec.component.name
                if name in depreach_by_pkg:
                    ec.findings.extend(depreach_by_pkg[name])
            logger.info(f"DepReach 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"DepReach 发现合并失败: {e}")


class OsvscannerStage(EngineStage):
    name = "osvscanner"

    def should_run(self) -> bool:
        return bool(self.engine.osvscanner_path) and self.engine.is_engine_enabled(
            "osvscanner"
        )

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine

            osvscanner = OSVScannerEngine(
                osvscanner_path=self.engine.osvscanner_path,
                offline=runtime_mode.is_offline(),
            )
            if not osvscanner.is_available():
                logger.warning(f"OSV-Scanner CLI 不可用，已跳过: {self.engine.osvscanner_path}")
                self.skip_reason = f"OSV-Scanner CLI 不可用: {self.engine.osvscanner_path}"
                return None
            logger.info("正在执行 OSV-Scanner 扫描...")
            return osvscanner.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"OSV-Scanner 扫描失败: {e}")
            self.skip_reason = f"OSV-Scanner 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            osvscanner_findings = merger.merge_to_findings_osvscanner(results, ctx.calculator)
            ctx.all_findings.extend(osvscanner_findings)
            osv_by_pkg: dict[str, list] = {}
            for f in osvscanner_findings:
                name = f.component_name
                if name not in osv_by_pkg:
                    osv_by_pkg[name] = []
                osv_by_pkg[name].append(f)
            for ec in ctx.enhanced_components:
                name = ec.component.name
                if name in osv_by_pkg:
                    ec.findings.extend(osv_by_pkg[name])
            logger.info(f"OSV-Scanner 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"OSV-Scanner 发现合并失败: {e}")


class JellyStage(EngineStage):
    name = "jelly"

    def should_run(self) -> bool:
        # 只要给了 jelly_path 就跑；漏洞模式文件未传时落到随包样例（见 JellyEngine）
        return bool(self.engine.jelly_path)

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.jelly_engine import JellyEngine

            jelly = JellyEngine(
                jelly_path=self.engine.jelly_path,
                vulnerabilities_path=self.engine.jelly_vulns_path,
            )
            if not jelly.is_available():
                logger.warning(f"Jelly CLI 不可用，已跳过: {self.engine.jelly_path}")
                self.skip_reason = f"Jelly CLI 不可用: {self.engine.jelly_path}"
                return None
            logger.info("正在执行 Jelly 扫描...")
            return jelly.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Jelly 扫描失败: {e}")
            self.skip_reason = f"Jelly 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            jelly_findings = merger.merge_to_findings_jelly(results, ctx.calculator)
            ctx.all_findings.extend(jelly_findings)
            # 按文件名关联组件
            jelly_by_file: dict[str, list] = {}
            for f in jelly_findings:
                file_path = f.extra_data.get("file_name", "")
                if file_path not in jelly_by_file:
                    jelly_by_file[file_path] = []
                jelly_by_file[file_path].append(f)
            for ec in ctx.enhanced_components:
                for comp_path in ec.component.paths:
                    norm_path = os.path.normpath(comp_path)
                    if norm_path in jelly_by_file:
                        ec.findings.extend(jelly_by_file[norm_path])
                        break
            logger.info(f"Jelly 扫描完成: {len(results)} 个匹配发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Jelly 发现合并失败: {e}")


class DastStage(EngineStage):
    name = "dast"

    def should_run(self) -> bool:
        return bool(self.engine.dast_url) and self.engine.is_engine_enabled("dast")

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.dast_engine import DASTEngine

            dast = DASTEngine(
                tool_path=self.engine.dast_path,
                target_url=self.engine.dast_url,
            )
            if not dast.is_available():
                scan_degradations.record(
                    "dast",
                    "DAST 工具不可用（本地 CLI 与 Docker 均不可用），本次未执行",
                    f"dast_path={self.engine.dast_path}",
                    "warning",
                )
                logger.warning(f"DAST 工具不可用，已跳过: {self.engine.dast_path}")
                self.skip_reason = "DAST 工具不可用（本地 CLI 与 Docker 均不可用）"
                return None
            logger.info(f"正在执行 DAST 扫描: {self.engine.dast_url}")
            return dast.scan()
        except Exception as e:  # noqa: BLE001
            scan_degradations.record(
                "dast", "DAST 执行失败，本次无动态测试结果", str(e), "error"
            )
            logger.warning(f"DAST 扫描失败: {e}")
            self.skip_reason = f"DAST 执行失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            dast_findings = merger.merge_to_findings_dast(results, ctx.calculator)
            ctx.all_findings.extend(dast_findings)
            logger.info(f"DAST 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"DAST 发现合并失败: {e}")


class SecretStage(EngineStage):
    name = "secret"

    def should_run(self) -> bool:
        return bool(self.engine.enable_secret_scan)

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.secret_engine import SecretEngine

            secret_engine = SecretEngine()
            if not secret_engine.is_available():
                logger.warning("Secret 扫描引擎不可用，已跳过")
                self.skip_reason = "Secret 扫描引擎不可用"
                return None
            logger.info("正在执行 Secret 扫描...")
            return secret_engine.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Secret 扫描失败: {e}")
            self.skip_reason = f"Secret 扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            secret_findings = merger.merge_to_findings_secret(results, ctx.calculator)
            ctx.all_findings.extend(secret_findings)
            logger.info(f"Secret 扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Secret 发现合并失败: {e}")


class ProvenanceStage(EngineStage):
    name = "provenance"

    def should_run(self) -> bool:
        return bool(self.engine.enable_provenance_check) and self.engine.is_engine_enabled(
            "provenance"
        )

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.provenance_engine import ProvenanceEngine

            provenance_engine = ProvenanceEngine()
            if not provenance_engine.is_available():
                logger.warning("来源证明检查引擎不可用，已跳过")
                self.skip_reason = "来源证明检查引擎不可用"
                return None
            logger.info("正在执行来源证明检查...")
            return provenance_engine.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"来源证明检查失败: {e}")
            self.skip_reason = f"来源证明检查失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            provenance_findings = merger.merge_to_findings_provenance(results, ctx.calculator)
            ctx.all_findings.extend(provenance_findings)
            logger.info(f"来源证明检查完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"来源证明发现合并失败: {e}")


class MisconfigStage(EngineStage):
    name = "misconfig"

    def should_run(self) -> bool:
        return bool(getattr(self.engine, "enable_misconfig_check", False)
                    and self.engine.trivy_path)

    def scan(self) -> Any:
        try:
            # P-02 实测（扫描 #90）：软件安装包目录里没有任何 IaC 文件，
            # trivy config 仍逐文件扫了 3m53s、产出为零。先做存在性预检，
            # 无 IaC 文件直接跳过（不再白耗时）。
            from opensca_scanner.cli.scan_engine import _has_iac_files
            from opensca_scanner.core.engines.trivy_engine import TrivyEngine

            if not _has_iac_files(self.project_path):
                logger.info(
                    "未发现 IaC/镜像配置文件（Dockerfile/K8s/Terraform），跳过 trivy config 扫描"
                )
                self.skip_reason = "未发现 IaC/镜像配置文件（Dockerfile/K8s/Terraform）"
                return None
            trivy_config_engine = TrivyEngine(trivy_path=self.engine.trivy_path)
            if not trivy_config_engine.is_available():
                logger.warning("Trivy CLI 不可用，已跳过 IaC/镜像配置合规扫描")
                self.skip_reason = "Trivy CLI 不可用，IaC/镜像配置合规扫描未执行"
                return None
            logger.info("正在执行 IaC/镜像配置合规扫描...")
            return trivy_config_engine.scan_config(self.project_path)
        except Exception as e:  # noqa: BLE001 —— 配置扫描失败不阻断主扫描
            logger.warning(f"IaC/镜像配置合规扫描失败: {e}")
            self.skip_reason = f"IaC/镜像配置合规扫描失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.models import Finding

            for m in results:
                ctx.all_findings.append(Finding(
                    rule_id=m["rule_id"],
                    rule_name=m["title"],
                    category="misconfig",
                    severity=m["severity"],
                    description=m["description"],
                    recommendation=m.get("recommendation", ""),
                    component_name=m.get("component_name", ""),
                    extra_data={"source": m["source"], "references": m.get("references", [])},
                ))
            logger.info(f"IaC/镜像配置合规扫描完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001 —— 配置合并失败不阻断主扫描
            logger.warning(f"IaC/镜像配置发现合并失败: {e}")


class ZizmorStage(EngineStage):
    name = "zizmor"

    def should_run(self) -> bool:
        return bool(self.engine.enable_cicd_check) and self.engine.is_engine_enabled("zizmor")

    def scan(self) -> Any:
        try:
            from opensca_scanner.core.engines.zizmor_engine import ZizmorEngine

            zizmor_engine = ZizmorEngine(zizmor_path=self.engine.zizmor_path)
            if not zizmor_engine.is_available():
                logger.warning("zizmor 不可用，已跳过 CI/CD 工作流安全检测")
                self.skip_reason = "zizmor 不可用"
                return None
            logger.info("正在执行 CI/CD 工作流安全检测...")
            return zizmor_engine.scan(self.project_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"CI/CD 工作流安全检测失败: {e}")
            self.skip_reason = f"CI/CD 工作流安全检测失败: {e}"
            return None

    def merge(self, results: Any, ctx) -> None:
        if not results:
            return
        try:
            from opensca_scanner.core.aggregator.result_merger import ResultMerger

            merger = ResultMerger()
            cicd_findings = merger.merge_to_findings_cicd(results, ctx.calculator)
            ctx.all_findings.extend(cicd_findings)
            logger.info(f"CI/CD 工作流安全检测完成: {len(results)} 个发现")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"CI/CD 发现合并失败: {e}")


class DastPrecheckStage(EngineStage):
    """DAST 参数预检（串行、无子进程）：只发降级登记，不产出发现。

    为什么存在：原编排器在 run() 里对「只给工具路径没给 URL」做显式降级提示，
    属于参数校验而非扫描，搬进 Stage 后仍需在并行阶段之前执行。
    """

    name = "dast_precheck"
    parallel = False

    def should_run(self) -> bool:
        return bool(self.engine.dast_url or self.engine.dast_path)

    def scan(self) -> Any:
        if self.engine.dast_url and not self.engine.dast_path:
            logger.info("DAST 未指定本地工具路径，尝试 Docker 镜像模式")
        elif not self.engine.dast_url and self.engine.dast_path:
            scan_degradations.record(
                "dast",
                "DAST 仅提供了工具路径、未提供目标 URL，本次未执行",
                "dast_url=(empty)",
                "warning",
            )
        return None

    def merge(self, results: Any, ctx) -> None:
        return None
