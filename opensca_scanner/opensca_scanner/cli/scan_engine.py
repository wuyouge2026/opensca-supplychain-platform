"""扫描引擎。

协调 OpenSCA 调用、管线执行、评分计算和报告生成，将各阶段串联成端到端流程。
"""

import hashlib
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper
from opensca_scanner.cli.parser import OpenSCAResultParser
from opensca_scanner.core import runtime_mode, scan_degradations
from opensca_scanner.core.aggregator.result_merger import normalize_severity
from opensca_scanner.core.models import (
    Component,
    DimensionScores,
    EnhancedComponent,
    Finding,
    Report,
)
from opensca_scanner.core.pipeline import (
    Pipeline,
    create_default_pipeline,
)
from opensca_scanner.core.report.html_renderer import HTMLRenderer
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.report.pdf_renderer import PDFRenderer
from opensca_scanner.core.report.renderer import ReportRenderer
from opensca_scanner.core.license_conflicts import evaluate_project_licenses
from opensca_scanner.core.scoring.calculator import ScoreCalculator
from opensca_scanner.core.typosquat import check_install_scripts, check_name

logger = logging.getLogger(__name__)

# 可用于反推组件的引擎：它们的 finding 带包名 + 版本
_COMPONENT_SOURCES = {"trivy", "osv-scanner", "depreach"}


def _direct_dependency_refs(trivy_doc: dict) -> set[str]:
    """G-17：从 trivy CycloneDX 文档提取「直接依赖」的匹配键集合。

    实测结构（扫描 #78 踩坑）：trivy 的图是「项目根 → 清单文件（pom.xml/package.json）
    → 包」两层，且 ref 大量使用 uuid —— 只取根的 dependsOn 会拿到一堆清单文件 ref，
    按包名匹配全部落空（7 → 0 的根因）。因此：

    1. 从根出发 BFS 两跳（根 → 清单 → 直接包）；
    2. 用文档 components 索引把 uuid/purl ref 翻译成 purl 与 name@version 两种键；
    3. 图结构缺失（无根/无边）时返回空集 = 不过滤（宁多不丢）。
    """
    doc = trivy_doc or {}
    deps = {
        str(d.get("ref") or ""): [str(x) for x in d.get("dependsOn") or []]
        for d in doc.get("dependencies") or []
        if isinstance(d, dict)
    }
    root = str(((doc.get("metadata") or {}).get("component") or {}).get("bom-ref") or "")
    if not root or root not in deps:
        return set()
    r1 = deps.get(root, [])
    r2: list[str] = []
    for ref in r1:
        r2.extend(deps.get(ref, []))
    raw = set(r1) | set(r2)
    if not raw:
        return set()

    # ref → 组件键翻译（trivy ref 可能是 uuid 或 purl）
    comp_index: dict[str, str] = {}
    for c in doc.get("components") or []:
        if not isinstance(c, dict):
            continue
        ref = str(c.get("bom-ref") or "")
        purl = str(c.get("purl") or "")
        name = str(c.get("name") or "")
        version = str(c.get("version") or "")
        key = purl or (f"{name}@{version}" if name and version else "")
        if not key:
            continue
        if ref:
            comp_index[ref] = key
        if purl:
            comp_index[purl] = key
        if name and version:
            comp_index[f"{name}@{version}"] = key

    keys: set[str] = set()
    for r in raw:
        if r in comp_index:
            keys.add(comp_index[r])
        keys.add(r)
        tail = r.rsplit("/", 1)[-1]
        if tail:
            keys.add(tail)
    return keys


def component_findings_from_dependency_document(
    dependency_document: dict[str, Any] | None,
) -> list[Finding]:
    """把 Trivy 的 CycloneDX 依赖文档转成「组件占位发现」，以复用既有的组件反推逻辑。

    为什么需要：现有反推逻辑（见下）从 trivy/osv 的**漏洞结果**倒推组件，一旦目标没有已知 CVE
    （或依赖解析被上游限流），组件清单就为空，随之 license / version_policy / lifecycle /
    activity / source_risk 这批「依赖类」规则全部无输入（实测：开满开关仍 0 产出）。
    依赖文档是**依赖清单本身**，与漏洞命中无关，是更可靠的组件来源。

    约定：这些记录**只用于补齐组件清单**（调用方不并入 all_findings），不会作为风险出现在报告里；
    ``extra_data.source`` 故意写 ``trivy``——既有反推函数只接受
    :data:`_COMPONENT_SOURCES` 里的来源。

    Args:
        dependency_document: CycloneDX 文档（trivy fs --format cyclonedx 的输出），可空。

    Returns:
        组件占位发现列表（用于 backfill_components_from_findings）。
    """
    findings: list[Finding] = []
    for item in (dependency_document or {}).get("components", []) or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if not name:
            continue
        findings.append(
            Finding(
                rule_id="DEPENDENCY_COMPONENT",
                rule_name="依赖清单组件（非风险项）",
                category="dependency",
                severity="info",
                description=f"依赖清单组件 {name} {version}".strip(),
                component_name=name,
                component_version=version,
                extra_data={
                    "source": "trivy",
                    # 生态必须按 backfill 读取的字段名落库：写入侧曾写 language、读取侧找 pkg_type，
                    # 结果是组件 language 恒为空（实测），进而让注册表许可证查询按“未知生态”直接放弃。
                    # 两个键都写：pkg_type 是反推逻辑的契约，language 保留给其它消费者。
                    "pkg_type": str(item.get("type") or ""),
                    "language": str(item.get("type") or ""),
                    "purl": str(item.get("purl") or ""),
                    "from_dependency_document": True,
                },
            )
        )
    return findings


def backfill_components_from_findings(
    enhanced_components: list[EnhancedComponent],
    all_findings: list[Finding],
) -> list[EnhancedComponent]:
    """用 SCA 引擎（trivy / osv-scanner / depreach）的漏洞结果反推组件清单。

    为什么需要：组件枚举原本只依赖 opensca-cli。当它不可用时（例如镜像里只有 Windows 版
    二进制），扫描能出风险却出不了组件清单，导致资产中心与 SBOM 的组件数恒为 0。
    这三个引擎的结果里都带「包名 + 版本」，足以还原组件清单。

    约定：
    - 只补齐「包名在当前清单里找不到」的组件，已有组件不重复添加；
    - 按 (包名小写, 版本) 去重，同一个包的多个漏洞归到同一个组件；
    - 语言/路径/purl 从 finding.extra_data 还原，不做猜测；
    - **不在这里打风险分**：后续统一评分步骤会按组件 findings 计算，避免两套口径。

    Args:
        enhanced_components: 现有组件清单（可能为空）
        all_findings: 各引擎产出的全部发现

    Returns:
        补齐后的组件清单（原地追加后返回）
    """
    known: set[tuple[str, str]] = {
        ((ec.component.name or "").strip().lower(), str(ec.component.version or "").strip())
        for ec in enhanced_components
    }
    grouped: dict[tuple[str, str], list[Finding]] = {}
    for finding in all_findings:
        # 去重步骤会把多引擎命中的同一条 finding 合并，source 变成 "osv-scanner+trivy" 这类组合，
        # 因此按来源集合判断，而不是整串相等比较（否则组合来源会被误过滤）。
        raw_source = str((finding.extra_data or {}).get("source") or "")
        sources = {part.strip() for part in raw_source.split("+") if part.strip()}
        if sources and not (sources & _COMPONENT_SOURCES):
            # 文件级/代码级发现（semgrep/jelly）没有包版本，不能拿来造组件
            continue
        name = (getattr(finding, "component_name", "") or "").strip()
        if not name:
            continue
        version = str(getattr(finding, "component_version", "") or "").strip()
        if (name.lower(), version) in known:
            continue
        grouped.setdefault((name.lower(), version), []).append(finding)

    for findings in grouped.values():
        first = findings[0]
        extra = first.extra_data or {}
        path = str(extra.get("pkg_path") or "")
        enhanced_components.append(
            EnhancedComponent(
                component=Component(
                    name=(first.component_name or "").strip(),
                    version=str(first.component_version or "").strip() or "unknown",
                    language=str(extra.get("pkg_type") or extra.get("ecosystem") or extra.get("language") or ""),
                    paths=[path] if path else [],
                    purl=str(extra.get("purl") or ""),
                    raw_metadata={
                        "component_source": str(extra.get("source") or ""),
                        "backfilled_from_findings": True,
                    },
                ),
                findings=list(findings),
            )
        )

    if grouped:
        logger.info(
            "组件清单反推：从 %d 条引擎发现中补齐 %d 个组件",
            len(all_findings),
            len(grouped),
        )
    return enhanced_components


class ScanEngine:
    """扫描引擎。

    协调全链路扫描流程：
    wrapper → parser → pipeline → calculator → renderer
    """

    def __init__(
        self,
        cli_path: str = "",
        mock: bool = True,
        db_demo_path: str = "",
        config_path: str = "",
        enable_cn_vuln: bool = True,
        enable_malicious: bool = True,
        enable_source_risk: bool = True,
        enable_version_policy: bool = True,
        enable_license_check: bool = True,
        trivy_path: str = "",
        trivy_scan_type: str = "fs",
        semgrep_path: str = "",
        semgrep_config: str = "auto",
        depreach_path: str = "",
        osvscanner_path: str = "",
        jelly_path: str = "",
        jelly_vulns_path: str = "",
        custom_rules_path: str = "",
        enable_ai: bool = False,
        report_template: str = "default",
        ai_model_path: str = "",
        ai_threshold: float = 0.8,
        enable_llm: bool = False,
        llm_api_key: str = "",
        llm_endpoint: str = "",
        cn_vuln_db: str = "",
        anonymize_paths: bool = False,
        audit_log: str = "",
        sbom_sign_key: str = "",
        dedup_strategy: str = "standard",
        enable_summary: bool = False,
        enable_compliance: bool = False,
        enable_container_check: bool = False,
        enable_lifecycle_check: bool = False,
        enable_activity_check: bool = False,
        dast_url: str = "",
        dast_path: str = "",
        enable_iast: bool = False,
        iast_path: str = "",
        iast_report_path: str = "",
        enable_fuzzing: bool = False,
        fuzzing_path: str = "",
        fuzzing_corpus_path: str = "",
        enable_secret_scan: bool = False,
        enable_provenance_check: bool = False,
        enable_code_clone: bool = False,
        fingerprint_db_path: str = "",
        enable_cicd_check: bool = False,
        zizmor_path: str = "",
        enable_misconfig_check: bool = False,
        # G-17：扫描范围 —— all（默认）| direct_only（仅直接依赖）；scope_ecosystems 生态白名单
        scan_scope: str = "all",
        scope_ecosystems: list[str] | None = None,
        # R-08a：VEX 文档（CycloneDX-VEX/OpenVEX 内联 JSON）——扫描期自动 triage
        vex_document: str = "",
        # R-07：ScanCode CLI 路径（许可证深度；空=禁用）
        scancode_path: str = "",
    ):
        """初始化扫描引擎。

        Args:
            cli_path: OpenSCA CLI 可执行文件路径
            mock: 是否使用 mock 模式
            db_demo_path: mock 模式下使用的 demo 数据路径
            config_path: 配置文件路径（可选）
            enable_cn_vuln: 启用 CN 漏洞检测
            enable_malicious: 启用恶意包检测
            enable_source_risk: 启用来源风险检测
            enable_version_policy: 启用版本策略检测
            enable_license_check: 启用许可证检测
            trivy_scan_type: Trivy 扫描模式（fs=文件系统扫描, image=Docker 镜像扫描）
            custom_rules_path: 自定义规则目录路径（可选）
            enable_ai: 启用 AI 分析功能
            ai_model_path: NLP 模型路径
            ai_threshold: AI 分析阈值
            cn_vuln_db: 国内漏洞库 SQLite 数据库路径（优先于 JSON 文件）
            enable_summary: 启用风险摘要生成
            enable_compliance: 启用等保合规检查
        """
        self.cli_path = cli_path
        self.mock = mock
        self.db_demo_path = db_demo_path
        self.config_path = config_path
        self.enable_cn_vuln = enable_cn_vuln
        self.enable_malicious = enable_malicious
        self.enable_source_risk = enable_source_risk
        self.enable_version_policy = enable_version_policy
        self.enable_license_check = enable_license_check
        self.trivy_path = trivy_path
        self.trivy_scan_type = trivy_scan_type
        self.semgrep_path = semgrep_path
        self.semgrep_config = semgrep_config
        self.depreach_path = depreach_path
        self.osvscanner_path = osvscanner_path
        self.jelly_path = jelly_path
        self.jelly_vulns_path = jelly_vulns_path
        self.custom_rules_path = custom_rules_path
        self.enable_ai = enable_ai
        self.ai_model_path = ai_model_path
        self.ai_threshold = ai_threshold
        self.enable_llm = enable_llm
        self.llm_api_key = llm_api_key
        self.llm_endpoint = llm_endpoint
        self.cn_vuln_db = cn_vuln_db
        self.report_template = report_template
        self.anonymize_paths = anonymize_paths
        self.audit_log = audit_log
        self.sbom_sign_key = sbom_sign_key
        self.dedup_strategy = dedup_strategy
        self.enable_summary = enable_summary
        # 各检测器的启用/可用状态（pipeline 在规则执行时写入，构建 Report 时附上）
        self._detector_status: dict[str, Any] = {}
        # 规则数据文件的就绪情况（存在/体积/mtime）：文件缺失时规则会静默 0 产出，
        # 必须让它与检测器状态一起露面
        self._data_readiness: dict[str, Any] = {}
        self.enable_compliance = enable_compliance
        self.enable_container_check = enable_container_check
        self.enable_lifecycle_check = enable_lifecycle_check
        self.enable_activity_check = enable_activity_check
        self.dast_url = dast_url
        self.dast_path = dast_path
        self.enable_iast = enable_iast
        self.iast_path = iast_path
        self.iast_report_path = iast_report_path
        self.enable_fuzzing = enable_fuzzing
        self.fuzzing_path = fuzzing_path
        self.fuzzing_corpus_path = fuzzing_corpus_path
        self.enable_secret_scan = enable_secret_scan
        self.enable_provenance_check = enable_provenance_check
        self.enable_code_clone = enable_code_clone
        self.fingerprint_db_path = fingerprint_db_path
        self.enable_cicd_check = enable_cicd_check
        self.zizmor_path = zizmor_path
        self.enable_misconfig_check = enable_misconfig_check
        self.scan_scope = (scan_scope or "all").lower()
        self.scope_ecosystems = [e.strip().lower() for e in (scope_ecosystems or []) if e.strip()]
        self.vex_document = vex_document or ""
        self.scancode_path = scancode_path or ""

    def run(
        self,
        project_path: str,
        output_formats: list[str],
        output_dir: str,
    ) -> Report:
        """执行完整扫描流程。

        Args:
            project_path: 待扫描的项目路径
            output_formats: 输出格式列表（如 ["html", "json"]）
            output_dir: 报告输出目录

        Returns:
            构建的 Report 对象

        Raises:
            ValueError: 路径无效
            FileNotFoundError: 项目路径不存在
        """
        # 0. 输入验证
        if not os.path.isdir(project_path) and not os.path.isfile(project_path):
            raise FileNotFoundError(f"项目路径不存在: {project_path}")
        if not output_formats:
            raise ValueError("至少指定一种输出格式")
        # 确保输出目录存在
        os.makedirs(output_dir, exist_ok=True)

        # 运行模式与取数根（online / offline 共用同一套代码，差异只在取数口）
        logger.info("运行模式: %s", runtime_mode.describe())

        # 1. wrapper.scan → raw dict
        wrapper = OpenSCAWrapper(
            cli_path=self.cli_path,
            config_path=self.config_path,
            mock=self.mock,
            db_demo_path=self.db_demo_path,
        )
        raw_data = wrapper.scan(project_path)

        # 2. parser.parse → OpenSCAResult
        parser = OpenSCAResultParser()
        opensca_result = parser.parse(raw_data)

        # 2a. 依赖清单预注入（必须在规则之前）
        # 为什么顺序关键：规则是「逐组件」驱动的，组件为空时 license/version_policy/lifecycle/
        # source_risk/activity 这批依赖类规则一次都不会被调用；而组件清单此前只在 pipeline **之后**
        # 由引擎结果反推，于是元数据铺得再全也看不到产出（实测 scan 57：EOL 表已加载 22 条，
        # 但规则阶段组件=0 → 0 产出）。CycloneDX 依赖文档是【依赖清单本身】，与漏洞命中无关，
        # 可以在规则前取得。backfill 自身幂等（按 name@version 跳过已知），所以后方再调一次不会重复。
        dependency_document_cache = self._collect_dependency_document(project_path)
        if dependency_document_cache:
            try:
                injected = backfill_components_from_findings(
                    [], component_findings_from_dependency_document(dependency_document_cache)
                )
                # 只取 component：占位 finding 不并入 all_findings（它们不是风险）
                opensca_result.components.extend(ec.component for ec in injected)
                if injected:
                    logger.info("依赖清单预注入组件：%d 个（规则前）", len(injected))
            except Exception as exc:  # noqa: BLE001
                logger.warning("依赖清单预注入失败: %s", exc)
        else:
            scan_degradations.record(
                "dependency",
                "未取到依赖清单（缺少锁文件或上游仓库不可达），依赖类规则（许可证/版本策略/生命周期/活跃度/来源风险）不会有结果",
                f"trivy_path={self.trivy_path or '(empty)'}",
                "warning",
            )

        # 2b. 许可证字段预补全（必须在规则之前）
        # 为什么顺序关键：许可证规则读的是 component.license_spdx_id / license_name。
        # 补全若发生在 pipeline.run 之后（历史上的顺序），规则永远看不到快照 / 本地 LICENSE /
        # 注册表的结果 —— 于是"把许可证快照放进 libpack"也不会多出一条产出。
        # 这里对 opensca_result.components 就地改写，而 Pipeline.run 正是遍历同一批对象，
        # 因此不需要额外传递。后面 4b-3 的调用保留：该函数跳过已有许可证的组件，天然幂等。
        try:
            from opensca_scanner.core.license_resolver import resolve_license_fields

            license_stats: dict[str, int] = {}
            resolved_before_rules = resolve_license_fields(
                opensca_result.components, project_path, stats=license_stats
            )
            if resolved_before_rules:
                logger.info("许可证预补全（规则前）：%d 个组件", resolved_before_rules)
            # 离线跳过注册表不能只停在日志里（与依赖清单缺失同一处理口径）
            if license_stats.get("skipped_offline"):
                scan_degradations.record(
                    "license",
                    "离线模式且未配置内网镜像：跳过包注册表查询，未命中的组件许可证会显示为未声明",
                    f"skippedOffline={license_stats['skipped_offline']}",
                    "info",
                )
        except Exception as e:
            logger.warning(f"许可证预补全失败（继续执行）: {e}")

        # 3. pipeline.run → enhanced_components, all_findings
        pipeline = self._create_pipeline()
        enhanced_components, all_findings = pipeline.run(opensca_result)
        # 规则数据就绪（存在/体积/mtime）：与检测器状态同一去处——
        # 数据表没到位时规则只会静默 0 产出，不露面就与“扫了没风险”无法区分
        self._data_readiness = dict(getattr(pipeline, "data_readiness", {}) or {})
        # 检测器状态：规则在 context 里写下「启用/可用/命中数」（见 core/nlp/health.py）。
        # 未启用 AI 时规则不会被注册，这里必须显式补一条「未启用」——否则界面上
        # 「AI 恶意包检测：0 条」会把「根本没查」伪装成「查了没问题」。
        self._detector_status = pipeline.detector_status()
        # 规则可能一次都没被调用（mock 模式下组件由 findings 反推、pipeline 阶段还没有组件），
        # 这时状态仍必须给出：直接问规则本身，别让「检测器状态」变成一片空白。
        for rule in pipeline.rules:
            rule_id = getattr(rule, "rule_id", "")
            status = getattr(rule, "status", None)
            if rule_id and rule_id not in self._detector_status and callable(status):
                try:
                    self._detector_status[rule_id] = status()
                except Exception as exc:  # 状态探测失败不能拖垮扫描
                    logger.warning("检测器状态探测失败 [%s]: %s", rule_id, exc)
        if not any(getattr(rule, "rule_id", "") == "AI_MALICIOUS" for rule in pipeline.rules):
            self._detector_status["AI_MALICIOUS"] = {
                "rule_id": "AI_MALICIOUS",
                "rule_name": "AI 恶意包检测",
                "kind": "ai",
                "state": "not_enabled",
                "reason": "未启用：未配置模型路径或总开关关闭（系统设置 → AI 大模型配置）",
                "hits": 0,
                "samples": [],
            }

        # 增强：版本范围提取（从漏洞描述中提取影响版本区间）
        try:
            from opensca_scanner.core.nlp.version_extractor import VersionRangeExtractor
            extractor = VersionRangeExtractor()
            for vuln in opensca_result.vulnerabilities:
                if vuln.description and not vuln.affected_version:
                    range_info = extractor.extract(vuln.description)
                    if range_info["affected_ranges"]:
                        ranges_str = "; ".join(
                            f"{r['start']} - {r['end']}"
                            for r in range_info["affected_ranges"]
                        )
                        vuln.affected_version = ranges_str

            # LLM 辅助版本范围抽取（对正则失败的回退）
            if self.enable_llm and self.llm_api_key:
                try:
                    from opensca_scanner.core.nlp.llm_extractor import LLMExtractor
                    llm_extractor = LLMExtractor(
                        api_key=self.llm_api_key,
                        api_endpoint=self.llm_endpoint,
                    )
                    for vuln in opensca_result.vulnerabilities:
                        if vuln.description and not vuln.affected_version:
                            # 先用正则提取（已有）
                            range_info = extractor.extract(vuln.description)
                            # 如果置信度低且无匹配，尝试 LLM
                            if range_info.get("confidence") == "low" and not range_info.get("raw_matches"):
                                llm_result = llm_extractor.extract(vuln.description)
                                if llm_result.get("affected_ranges"):
                                    ranges_str = "; ".join(
                                        f"{r['start']} - {r['end']}"
                                        for r in llm_result["affected_ranges"]
                                    )
                                    vuln.affected_version = ranges_str
                    llm_extractor.close()
                except Exception as e:
                    logger.warning(f"LLM 版本抽取失败: {e}")
        except Exception as e:
            logger.warning(f"版本范围提取失败: {e}")

        # 4. 使用新评分模型计算
        calculator = self._create_calculator()

        # Trivy 扫描（可选）
        if self.trivy_path:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.trivy_engine import TrivyEngine

                trivy = TrivyEngine(
                    trivy_path=self.trivy_path,
                    scan_type=self.trivy_scan_type,
                    offline=runtime_mode.is_offline(),
                    cache_dir=runtime_mode.trivy_cache_dir(),
                )
                if trivy.is_available():
                    logger.info("正在执行 Trivy 扫描...")
                    if self.trivy_scan_type == "image":
                        trivy_results = trivy.scan_image(project_path)
                    else:
                        trivy_results = trivy.scan_fs(project_path)

                    if trivy_results:
                        merger = ResultMerger()
                        # 将 Trivy 发现转为 Finding
                        trivy_findings = merger.merge_to_findings(
                            trivy_results, calculator
                        )
                        # 追加到全量发现
                        all_findings.extend(trivy_findings)
                        # 也追加到对应组件的 finding 中
                        trivy_by_pkg: dict[str, list] = {}
                        for f in trivy_findings:
                            name = f.component_name
                            if name not in trivy_by_pkg:
                                trivy_by_pkg[name] = []
                            trivy_by_pkg[name].append(f)

                        for ec in enhanced_components:
                            name = ec.component.name
                            if name in trivy_by_pkg:
                                ec.findings.extend(trivy_by_pkg[name])

                        logger.info(
                            f"Trivy 扫描完成: {len(trivy_results)} 个发现"
                        )
                else:
                    logger.warning(
                        f"Trivy CLI 不可用，已跳过: {self.trivy_path}"
                    )
            except Exception as e:
                logger.warning(f"Trivy 扫描失败: {e}")

        # Semgrep 扫描（可选）
        if self.semgrep_path:
            try:
                from opensca_scanner.core.engines.semgrep_engine import SemgrepEngine

                semgrep = SemgrepEngine(
                    semgrep_path=self.semgrep_path,
                    # 离线模式改用包内规则目录（runtime_mode 负责判定是否启用）
                    config=runtime_mode.semgrep_config(self.semgrep_config),
                )
                if semgrep.is_available():
                    logger.info("正在执行 Semgrep 扫描...")
                    semgrep_results = semgrep.scan(project_path)

                    if semgrep_results:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        # 使用新的 merge_to_findings_semgrep 方法
                        semgrep_findings = merger.merge_to_findings_semgrep(
                            semgrep_results, calculator
                        )
                        # 追加到全量发现
                        all_findings.extend(semgrep_findings)
                        # 也追加到对应组件的 finding 中（按 file_path 关联组件）
                        semgrep_by_file: dict[str, list] = {}
                        for f in semgrep_findings:
                            file_path = f.extra_data.get("file_path", "")
                            if file_path not in semgrep_by_file:
                                semgrep_by_file[file_path] = []
                            semgrep_by_file[file_path].append(f)

                        for ec in enhanced_components:
                            for comp_path in ec.component.paths:
                                norm_path = os.path.normpath(comp_path)
                                if norm_path in semgrep_by_file:
                                    ec.findings.extend(semgrep_by_file[norm_path])
                                    break

                        logger.info(
                            f"Semgrep 扫描完成: {len(semgrep_results)} 个发现"
                        )
                else:
                    logger.warning(
                        f"Semgrep CLI 不可用，已跳过: {self.semgrep_path}"
                    )
            except Exception as e:
                logger.warning(f"Semgrep 扫描失败: {e}")

        # DepReach 扫描（可选）
        if self.depreach_path:
            try:
                from opensca_scanner.core.engines.depreach_engine import DepReachEngine

                depreach = DepReachEngine(depreach_path=self.depreach_path)
                if depreach.is_available():
                    logger.info("正在执行 DepReach 扫描...")
                    depreach_results = depreach.scan(project_path)

                    if depreach_results:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        depreach_findings = merger.merge_to_findings_depreach(
                            depreach_results, calculator
                        )
                        # 追加到全量发现
                        all_findings.extend(depreach_findings)
                        # 按包名关联到组件
                        depreach_by_pkg: dict[str, list] = {}
                        for f in depreach_findings:
                            name = f.component_name
                            if name not in depreach_by_pkg:
                                depreach_by_pkg[name] = []
                            depreach_by_pkg[name].append(f)

                        for ec in enhanced_components:
                            name = ec.component.name
                            if name in depreach_by_pkg:
                                ec.findings.extend(depreach_by_pkg[name])

                        logger.info(
                            f"DepReach 扫描完成: {len(depreach_results)} 个发现"
                        )
                else:
                    logger.warning(
                        f"DepReach 模块不可用，已跳过: {self.depreach_path}"
                    )
            except Exception as e:
                logger.warning(f"DepReach 扫描失败: {e}")

        # OSV-Scanner 扫描（可选）
        if self.osvscanner_path:
            try:
                from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine

                osvscanner = OSVScannerEngine(
                    osvscanner_path=self.osvscanner_path,
                    offline=runtime_mode.is_offline(),
                )
                if osvscanner.is_available():
                    logger.info("正在执行 OSV-Scanner 扫描...")
                    osvscanner_results = osvscanner.scan(project_path)

                    if osvscanner_results:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        osvscanner_findings = merger.merge_to_findings_osvscanner(
                            osvscanner_results, calculator
                        )
                        # 追加到全量发现
                        all_findings.extend(osvscanner_findings)
                        # 按包名关联到组件
                        osv_by_pkg: dict[str, list] = {}
                        for f in osvscanner_findings:
                            name = f.component_name
                            if name not in osv_by_pkg:
                                osv_by_pkg[name] = []
                            osv_by_pkg[name].append(f)

                        for ec in enhanced_components:
                            name = ec.component.name
                            if name in osv_by_pkg:
                                ec.findings.extend(osv_by_pkg[name])

                        logger.info(
                            f"OSV-Scanner 扫描完成: {len(osvscanner_results)} 个发现"
                        )
                else:
                    logger.warning(
                        f"OSV-Scanner CLI 不可用，已跳过: {self.osvscanner_path}"
                    )
            except Exception as e:
                logger.warning(f"OSV-Scanner 扫描失败: {e}")

        # Jelly 扫描（可选）
        # 只要给了 jelly_path 就跑；漏洞模式文件未传时落到随包样例（见 JellyEngine）
        if self.jelly_path:
            try:
                from opensca_scanner.core.engines.jelly_engine import JellyEngine

                jelly = JellyEngine(
                    jelly_path=self.jelly_path,
                    vulnerabilities_path=self.jelly_vulns_path,
                )
                if jelly.is_available():
                    logger.info("正在执行 Jelly 扫描...")
                    jelly_results = jelly.scan(project_path)

                    if jelly_results:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        jelly_findings = merger.merge_to_findings_jelly(
                            jelly_results, calculator
                        )
                        # 追加到全量发现
                        all_findings.extend(jelly_findings)
                        # 按文件名关联到组件
                        jelly_by_file: dict[str, list] = {}
                        for f in jelly_findings:
                            file_path = f.extra_data.get("file_name", "")
                            if file_path not in jelly_by_file:
                                jelly_by_file[file_path] = []
                            jelly_by_file[file_path].append(f)

                        for ec in enhanced_components:
                            for comp_path in ec.component.paths:
                                norm_path = os.path.normpath(comp_path)
                                if norm_path in jelly_by_file:
                                    ec.findings.extend(jelly_by_file[norm_path])
                                    break

                        logger.info(
                            f"Jelly 扫描完成: {len(jelly_results)} 个匹配发现"
                        )
                else:
                    logger.warning(
                        f"Jelly CLI 不可用，已跳过: {self.jelly_path}"
                    )
            except Exception as e:
                logger.warning(f"Jelly 扫描失败: {e}")

        # 3h. DAST 扫描（可选）
        # “没跑”必须可区分（否则都是 0 条，会被读成“没漏洞”）：
        #   ① 只给了工具路径没给 URL ② 工具不可用（本地 CLI 与 Docker 均不可用）③ 执行报错
        # 注：门槛只看 URL —— 本地无 nuclei/ZAP 时引擎本来就会走 Docker 镜像模式，
        # 之前要求 dast_path 也非空，等于把“镜像通道”堵死了（只能填个假路径才能绕）。
        if self.dast_url:
            if not self.dast_path:
                logger.info("DAST 未指定本地工具路径，尝试 Docker 镜像模式")
        elif self.dast_path:
            scan_degradations.record(
                "dast",
                "DAST 仅提供了工具路径、未提供目标 URL，本次未执行",
                "dast_url=(empty)",
                "warning",
            )
        if self.dast_url:
            try:
                from opensca_scanner.core.engines.dast_engine import DASTEngine

                dast = DASTEngine(
                    tool_path=self.dast_path,
                    target_url=self.dast_url,
                )
                if dast.is_available():
                    logger.info(f"正在执行 DAST 扫描: {self.dast_url}")
                    dast_results = dast.scan()

                    if dast_results:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        dast_findings = merger.merge_to_findings_dast(
                            dast_results, calculator
                        )
                        all_findings.extend(dast_findings)

                        # DAST 发现按 URL 关联
                        for _ in enhanced_components:
                            # DAST 发现为全局性质，关联到所有组件
                            pass

                        logger.info(
                            f"DAST 扫描完成: {len(dast_results)} 个发现"
                        )
                else:
                    scan_degradations.record(
                        "dast",
                        "DAST 工具不可用（本地 CLI 与 Docker 均不可用），本次未执行",
                        f"dast_path={self.dast_path}",
                        "warning",
                    )
                    logger.warning(
                        f"DAST 工具不可用，已跳过: {self.dast_path}"
                    )
            except Exception as e:
                scan_degradations.record(
                    "dast", "DAST 执行失败，本次无动态测试结果", str(e), "error"
                )
                logger.warning(f"DAST 扫描失败: {e}")

        # IAST 结果接入（可选）
        if self.enable_iast or self.iast_report_path:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.iast_engine import IASTEngine

                iast = IASTEngine(
                    tool_path=self.iast_path,
                    report_path=self.iast_report_path,
                )
                if iast.is_available():
                    logger.info("正在执行 IAST 结果接入...")
                    iast_results = iast.scan(project_path)
                    if iast_results:
                        merger = ResultMerger()
                        iast_findings = merger.merge_to_findings_iast(
                            iast_results,
                            calculator,
                        )
                        all_findings.extend(iast_findings)
                        logger.info(f"IAST 接入完成: {len(iast_results)} 个发现")
            except Exception as e:
                logger.warning(f"IAST 接入失败: {e}")

        # Fuzzing 结果接入（可选）
        if self.enable_fuzzing or self.fuzzing_path:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.fuzzing_engine import FuzzingEngine

                fuzzing = FuzzingEngine(
                    tool_path=self.fuzzing_path,
                    corpus_path=self.fuzzing_corpus_path,
                )
                if fuzzing.is_available():
                    logger.info("正在执行 Fuzzing 结果接入...")
                    fuzzing_results = fuzzing.scan(project_path)
                    if fuzzing_results:
                        merger = ResultMerger()
                        fuzzing_findings = merger.merge_to_findings_fuzzing(
                            fuzzing_results,
                            calculator,
                        )
                        all_findings.extend(fuzzing_findings)
                        logger.info(f"Fuzzing 接入完成: {len(fuzzing_results)} 个发现")
            except Exception as e:
                logger.warning(f"Fuzzing 接入失败: {e}")

        # 代码克隆检测（可选）
        if self.enable_code_clone:
            try:
                from opensca_scanner.core.engines.scancode_engine import CodeCloneEngine

                cc_engine = CodeCloneEngine(
                    known_fingerprints_path=self.fingerprint_db_path,
                )
                if cc_engine.is_available():
                    logger.info("正在执行代码克隆检测...")
                    cc_result = cc_engine.analyze(project_path)

                    if cc_result["clones"]:
                        from opensca_scanner.core.aggregator.result_merger import ResultMerger
                        merger = ResultMerger()
                        cc_findings = merger.merge_to_findings_code_clone(
                            cc_result["clones"], calculator
                        )
                        all_findings.extend(cc_findings)
                        logger.info(
                            f"代码克隆检测完成: {len(cc_result['clones'])} 个发现"
                            f" (方法: {cc_result['method']})"
                        )
                else:
                    logger.warning("代码克隆检测引擎不可用，已跳过")
            except Exception as e:
                logger.warning(f"代码克隆检测失败: {e}")

        # Secret 扫描（限定 P2 更多检测引擎 1）
        if self.enable_secret_scan:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.secret_engine import SecretEngine

                secret_engine = SecretEngine()
                if secret_engine.is_available():
                    logger.info("正在执行 Secret 扫描...")
                    secret_results = secret_engine.scan(project_path)
                    if secret_results:
                        merger = ResultMerger()
                        secret_findings = merger.merge_to_findings_secret(
                            secret_results,
                            calculator,
                        )
                        all_findings.extend(secret_findings)
                        logger.info(f"Secret 扫描完成: {len(secret_results)} 个发现")
            except Exception as e:
                logger.warning(f"Secret 扫描失败: {e}")

        # Provenance 检查（限定 P2 更多检测引擎 2）
        if self.enable_provenance_check:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.provenance_engine import ProvenanceEngine

                provenance_engine = ProvenanceEngine()
                if provenance_engine.is_available():
                    logger.info("正在执行来源证明检查...")
                    provenance_results = provenance_engine.scan(project_path)
                    if provenance_results:
                        merger = ResultMerger()
                        provenance_findings = merger.merge_to_findings_provenance(
                            provenance_results,
                            calculator,
                        )
                        all_findings.extend(provenance_findings)
                        logger.info(
                            f"来源证明检查完成: {len(provenance_results)} 个发现"
                        )
            except Exception as e:
                logger.warning(f"来源证明检查失败: {e}")

        # IaC/镜像配置合规（G-14：trivy config —— Dockerfile/K8s/Terraform 等配置错误）
        if getattr(self, "enable_misconfig_check", False) and self.trivy_path:
            try:
                from opensca_scanner.core.models import Finding
                from opensca_scanner.core.engines.trivy_engine import TrivyEngine

                trivy_config_engine = TrivyEngine(
                    trivy_path=self.trivy_path,
                )
                if trivy_config_engine.is_available():
                    logger.info("正在执行 IaC/镜像配置合规扫描...")
                    mis_results = trivy_config_engine.scan_config(project_path)
                    for m in mis_results:
                        all_findings.append(Finding(
                            rule_id=m["rule_id"],
                            rule_name=m["title"],
                            category="misconfig",
                            severity=m["severity"],
                            description=m["description"],
                            recommendation=m.get("recommendation", ""),
                            component_name=m.get("component_name", ""),
                            extra_data={"source": m["source"], "references": m.get("references", [])},
                        ))
                    if mis_results:
                        logger.info(f"IaC/镜像配置合规扫描完成: {len(mis_results)} 个发现")
            except Exception as e:  # noqa: BLE001 —— 配置扫描失败不阻断主扫描
                logger.warning(f"IaC/镜像配置合规扫描失败: {e}")

        # CI/CD 工作流安全（zizmor，外部二进制，输出 SARIF）
        if self.enable_cicd_check:
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                from opensca_scanner.core.engines.zizmor_engine import ZizmorEngine

                zizmor_engine = ZizmorEngine(zizmor_path=self.zizmor_path)
                if zizmor_engine.is_available():
                    logger.info("正在执行 CI/CD 工作流安全检测...")
                    cicd_results = zizmor_engine.scan(project_path)
                    if cicd_results:
                        merger = ResultMerger()
                        cicd_findings = merger.merge_to_findings_cicd(
                            cicd_results,
                            calculator,
                        )
                        all_findings.extend(cicd_findings)
                        logger.info(f"CI/CD 工作流安全检测完成: {len(cicd_results)} 个发现")
                else:
                    logger.warning("zizmor 不可用，已跳过 CI/CD 工作流安全检测")
            except Exception as e:
                logger.warning(f"CI/CD 工作流安全检测失败: {e}")

        # 4a. Finding 级别去重（P1.1 / P1.3 — 受 dedup_strategy 控制）
        if self.dedup_strategy != "none":
            try:
                from opensca_scanner.core.aggregator.result_merger import ResultMerger
                merger = ResultMerger()
                component_keys = set()
                for ec in enhanced_components:
                    for finding in ec.findings:
                        component_keys.add(
                            (
                                finding.rule_id,
                                finding.component_name,
                                finding.component_version,
                            )
                        )
                project_level_findings = [
                    finding for finding in all_findings
                    if (
                        finding.rule_id,
                        finding.component_name,
                        finding.component_version,
                    ) not in component_keys
                ]
                for ec in enhanced_components:
                    ec.findings = merger.deduplicate_findings(
                        ec.findings,
                        strategy=self.dedup_strategy,
                    )
                # 重建 all_findings 保持一致性
                all_findings = []
                for ec in enhanced_components:
                    all_findings.extend(ec.findings)
                all_findings.extend(
                    merger.deduplicate_findings(
                        project_level_findings,
                        strategy=self.dedup_strategy,
                    )
                )
                logger.info(
                    f"Finding 去重完成，策略={self.dedup_strategy}, "
                    f"组件={len(enhanced_components)}, "
                    f"发现={len(all_findings)}"
                )
            except Exception as e:
                logger.warning(f"Finding 去重失败（继续执行）: {e}")

        # 4b-2. 组件清单反推：opensca-cli 未产出组件时，用 SCA 引擎结果补齐，
        # 否则会出现「有风险、没组件」——资产/SBOM 组件数恒为 0
        enhanced_components = backfill_components_from_findings(enhanced_components, all_findings)

        # 依赖清单补齐：trivy 的 CycloneDX 依赖文档是【依赖清单本身】，不依赖漏洞命中。
        # 此前它只用于 SBOM 依赖边，组件清单仍只从「漏洞结果」反推——目标无已知 CVE 或依赖解析被限流时，
        # 组件清单为空 → license/version_policy/lifecycle/activity/source_risk 这批依赖类规则集体无输入。
        # 依赖文档已在步骤 2a 采集（用于规则前注入组件），这里直接复用，不再重复跑一次 trivy
        if dependency_document_cache:
            try:
                synthetic = component_findings_from_dependency_document(dependency_document_cache)
                before = len(enhanced_components)
                enhanced_components = backfill_components_from_findings(
                    enhanced_components, all_findings + synthetic
                )
                logger.info(
                    "依赖清单补齐组件：%d -> %d（来自 CycloneDX 依赖文档）",
                    before,
                    len(enhanced_components),
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("依赖清单补齐组件失败: %s", exc)
        else:
            scan_degradations.record(
                "dependency",
                "未取到依赖清单（缺少锁文件或上游仓库不可达），依赖类规则（许可证/版本策略/生命周期/活跃度/来源风险）不会有结果",
                f"trivy_path={self.trivy_path or '(empty)'}",
                "warning",
            )

        # 4b-2b. 严重程度归一：部分引擎（OSV-Scanner/DepReach）给的是 CVSS 分值，
        # 直接入库会让「严重程度」显示成数字、统计卡与筛选失真
        for finding in all_findings:
            finding.severity = normalize_severity(finding.severity)

        # 4b-3. 许可证补全：本地 LICENSE 证据 → 包注册表元数据（两者都拿不到就保持为空，不猜）
        try:
            from opensca_scanner.core.license_resolver import resolve_component_licenses

            resolved = resolve_component_licenses(enhanced_components, project_path)
            if resolved:
                logger.info("许可证补全：%d 个组件", resolved)
        except Exception as e:
            logger.warning(f"许可证补全失败（继续执行）: {e}")

        # 4b-3.5. ScanCode 许可证深度（R-07）：版权声明 + 非标许可证识别，
        # 只回填 license_spdx_id 为空的组件，不覆盖既有结论；失败降级不阻断。
        if getattr(self, "scancode_path", ""):
            try:
                from opensca_scanner.core.engines.scancode_license import ScancodeLicenseEngine

                sc_engine = ScancodeLicenseEngine(scancode_path=self.scancode_path)
                if sc_engine.is_available():
                    logger.info("正在执行 ScanCode 许可证深度扫描...")
                    file_results = sc_engine.scan_licenses(project_path)
                    enriched = sc_engine.enrich_components(enhanced_components, file_results)
                    if enriched:
                        logger.info("ScanCode 许可证深度：%d 个组件回填（版权/非标许可证）", enriched)
            except Exception as e:  # noqa: BLE001 —— 深度扫描失败不阻断主扫描
                logger.warning(f"ScanCode 许可证深度扫描失败: {e}")

        # 4b-8.5. 扫描范围过滤（G-17）：direct_only 剔除传递依赖；scope_ecosystems 生态白名单。
        # 必须在评分与冲突检测之前：范围是口径，先定口径再算分。
        try:
            enhanced_components, all_findings = self._apply_scan_scope(
                enhanced_components, all_findings, dependency_document_cache
            )
        except Exception as e:  # noqa: BLE001 —— 范围过滤失败回落全量（宁多不丢）
            logger.warning("扫描范围过滤失败（回落全量）: %s", e)

        # 4b-9. 项目级许可证冲突检测（G-10）：在组件/许可证补齐后、评分前执行，
        # 冲突作为 license.incompatible 发现进入评分与报告（组件名写入 extra_data）
        try:
            lic_eval = evaluate_project_licenses([
                {
                    "name": ec.component.name,
                    "version": ec.component.version,
                    "license_spdx_id": ec.component.license_spdx_id or "",
                }
                for ec in enhanced_components
            ])
            for conflict in lic_eval.get("conflicts") or []:
                all_findings.append(Finding(
                    rule_id="license.incompatible",
                    rule_name="许可证组合冲突",
                    category="license",
                    severity=conflict.get("severity", "high"),
                    description=f"项目内同时存在 {conflict['a']} 与 {conflict['b']} 组件：{conflict['reason']}",
                    recommendation=(
                        f"调整 {conflict.get('b_components', [])[:3]} 或 {conflict.get('a_components', [])[:3]} 的许可证选择，"
                        "或在分发前取得双授权法务意见"
                    ),
                    component_name=(conflict.get("b_components") or conflict.get("a_components") or [""])[0],
                    extra_data={
                        "source": "license-conflict",
                        "conflict_licenses": [conflict["a"], conflict["b"]],
                        "a_components": conflict.get("a_components", [])[:5],
                        "b_components": conflict.get("b_components", [])[:5],
                    },
                ))
            if lic_eval.get("conflicts"):
                logger.info("许可证冲突检测：%d 组冲突", len(lic_eval["conflicts"]))
        except Exception as e:  # noqa: BLE001 —— 冲突检测失败不阻断扫描
            logger.warning("许可证冲突检测失败（继续执行）: %s", e)

        # 4b-10. typosquat/依赖混淆信号（G-11）：名称相似度 + 恶意库直配 + npm 安装脚本
        try:
            lp_root = str(runtime_mode.libpack_root() or "")
            for ec in enhanced_components:
                eco = (ec.component.language or "").lower()
                if not eco and ec.component.purl.startswith("pkg:"):
                    eco = (ec.component.purl.split("/")[0][4:] or "").lower()
                hit = check_name(ec.component.name, eco, libpack_root=lp_root)
                if hit:
                    all_findings.append(Finding(
                        rule_id="malicious.typosquat_suspect",
                        rule_name="疑似仿冒/依赖混淆包",
                        category="malicious",
                        severity=hit["severity"],
                        description=f"{ec.component.name}@{ec.component.version}: {hit['reason']}",
                        recommendation=(
                            f"核对包名拼写与官方源；若本意是 {hit.get('similar_to')}，请改为官方包名并锁定版本"
                        ),
                        component_name=ec.component.name,
                        extra_data={"source": "typosquat", **hit},
                    ))
            # 信号 C：npm 安装脚本（限定深度与数量，跳过 node_modules）
            scan_root = Path(project_path)
            checked = 0
            for pj in scan_root.rglob("package.json"):
                if "node_modules" in pj.parts:
                    continue
                if checked >= 200:
                    break
                checked += 1
                try:
                    hit = check_install_scripts(json.loads(pj.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    continue
                if hit:
                    all_findings.append(Finding(
                        rule_id="malicious.install_script",
                        rule_name="npm 安装脚本存在远程下载/执行",
                        category="malicious",
                        severity="high",
                        description=f"{pj.relative_to(scan_root)}: {hit['reason']}",
                        recommendation="审查安装脚本；移除 preinstall/postinstall 中的网络下载，改用锁定依赖",
                        component_name=str(pj.relative_to(scan_root)),
                        extra_data={"source": "typosquat", **hit},
                    ))
        except Exception as e:  # noqa: BLE001 —— 信号检测失败不阻断扫描
            logger.warning("typosquat 信号检测失败（继续执行）: %s", e)

        # 4c. 重新计算每个组件的风险分
        for ec in enhanced_components:
            ec.risk_score = calculator.calculate_component_score(ec.findings)
            from opensca_scanner.core.scoring.calculator import get_severity_label
            ec.risk_level = get_severity_label(ec.risk_score)

        # 4d. 计算项目综合风险分
        overall_score, overall_level = calculator.calculate_project_score(
            enhanced_components
        )

        # 4e. 计算维度评分
        dim_dict = calculator.calculate_dimension_scores(all_findings)
        dimension_scores = DimensionScores(
            malicious_risk=dim_dict.get("malicious", 0.0),
            vulnerability_density=dim_dict.get("vulnerability", 0.0),
            source_risk=dim_dict.get("source_risk", 0.0),
            version_policy=dim_dict.get("version_policy", 0.0),
            license_risk=dim_dict.get("license", 0.0),
            deprecated=dim_dict.get("deprecated", 0.0),
            exploit_difficulty=0.0,
        )

        # 5. 构建 Report
        report = self._build_report(
            opensca_result=opensca_result,
            enhanced_components=enhanced_components,
            all_findings=all_findings,
            overall_score=overall_score,
            dimension_scores=dimension_scores,
            overall_level=overall_level,
        )
        # 检测器状态附到报告上：随 result.json / 回调 summary 一起交给平台与前端
        report.detector_status = dict(self._detector_status)
        # 规则数据就绪：把"哪张表没到位"与"哪个检测器没跑"放在同一处，
        # 否则两者都表现为"0 条"，界面无法区分
        report.detector_status["dataReadiness"] = dict(self._data_readiness)
        # 降级项（缺陷 D9）：依赖解析被上游限流/失败时，报告必须显式说明结果可能不完整，
        # 而不是让用户以为「扫到了、没问题」
        degradations = scan_degradations.snapshot()
        if degradations:
            report.detector_status["degradations"] = degradations
            logger.warning(
                "本次扫描存在降级项: %s", [d.get("reason") for d in degradations]
            )

        # 4d.5. VEX 自动 triage（R-08a）：在评分与结论之前应用——
        # 供应商声明 not_affected/fixed 的发现不应继续参与评分与结论。
        if self.vex_document:
            try:
                from opensca_scanner.core.vex_consumer import apply_to_findings, load_vex

                vex_stats = apply_to_findings(report.all_findings, load_vex(self.vex_document))
                logger.info(
                    "VEX 已应用：命中 %d（not_affected %d / fixed %d）",
                    vex_stats.get("applied", 0), vex_stats.get("not_affected", 0),
                    vex_stats.get("fixed", 0),
                )
            except (ValueError, TypeError) as e:
                logger.warning("VEX 文档解析/应用失败（忽略，不影响扫描）: %s", e)

        # 5. 评价结论（G-16）：severity 计数 + 可配置阈值 → pass|warn|block
        #    已被 VEX 关闭（false_positive/closed）的发现不计入结论口径。
        try:
            from opensca_scanner.core.verdict import compute_verdict

            severity_counts: dict[str, int] = {}
            for f in report.all_findings:
                if (getattr(f, "status", "open") or "open") in ("false_positive", "closed"):
                    continue
                sev = (getattr(f, "severity", "") or "").lower()
                if sev:
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
            report.verdict = compute_verdict(severity_counts)
        except Exception as e:  # noqa: BLE001 —— 结论推导失败不影响扫描
            logger.warning("评价结论推导失败（继续执行）: %s", e)

        # 5b. 合规框架映射（G-15）：NIST SSDF / EU CRA / 等保 2.0 条款覆盖
        try:
            from opensca_scanner.core.compliance_frameworks import evaluate

            findings_for_map = [
                {"rule_id": getattr(f, "rule_id", "")} for f in report.all_findings
            ]
            report.compliance_mapping = evaluate(
                ["nist-ssdf", "eu-cra", "gb-djbh2"],
                findings_for_map,
                {"detector_status": report.detector_status},
            )
        except Exception as e:  # noqa: BLE001 —— 映射失败不影响扫描
            logger.warning("合规框架映射失败（继续执行）: %s", e)

        # 5a. 生成执行摘要（可选）— 附加到已构建的 Report 对象
        if self.enable_summary:
            try:
                from opensca_scanner.core.nlp.summarizer import RiskSummarizer
                summarizer = RiskSummarizer()
                executive_summary = summarizer.generate_executive_summary(report)
                report.executive_summary = executive_summary
                logger.info("执行摘要生成完成")
            except Exception as e:
                logger.warning(f"执行摘要生成失败: {e}")

        # 5b. 等保合规检查（可选）— 附加到已构建的 Report 对象
        if self.enable_compliance:
            try:
                from opensca_scanner.core.compliance.checker import ComplianceChecker
                checker = ComplianceChecker()
                compliance_results = checker.check(all_findings)
                report.compliance_results = compliance_results
                logger.info(f"等保合规检查完成: {len(compliance_results)} 个控制项")
            except Exception as e:
                logger.warning(f"等保合规检查失败: {e}")

        # 6. 渲染报告

        # 6. 渲染报告
        renderers = self._create_renderers(output_formats)
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        generated_files: list[str] = []
        for fmt, renderer in renderers.items():
            file_name = f"{Path(project_path).stem or 'report'}_{fmt}.{fmt}"
            file_path = str(output_path / file_name)
            renderer.render(report, file_path)
            generated_files.append(file_path)
            logger.info(f"报告已生成: {file_path}")

        # 7. SBOM 生成（如果格式包含 cyclonedx）
        if "cyclonedx" in output_formats:
            try:
                from opensca_scanner.core.report.sbom.cyclonedx_ext import generate_cyclonedx_sbom
                from opensca_scanner.core.report.sbom.gb_t_43698 import (
                    map_component_to_gb,
                    validate_gb_sbom,
                )

                gb_entries = []
                for ec in enhanced_components:
                    gb_entry = map_component_to_gb(ec.component, ec.findings)
                    gb_entries.append(gb_entry)

                # 校验
                errors = validate_gb_sbom(gb_entries)
                if errors:
                    logger.warning(f"SBOM 国标校验发现 {len(errors)} 个问题")

                # 依赖关系（供应链拓扑的边来源）：用 trivy 的 CycloneDX 输出。
                # 失败只告警——SBOM 仍要出，只是不含依赖边（页面上会说明原因）。
                trivy_dependencies = None
                try:
                    # 用别名导入：函数内 `import runtime_mode` 会把它变成局部名，
                    # 遮蔽本文件其它地方对同名模块的引用（实测直接 UnboundLocalError）
                    from opensca_scanner.core import runtime_mode as runtime_mode_mod
                    from opensca_scanner.core.engines.trivy_engine import TrivyEngine

                    # 复用前面为组件清单取过的依赖文档（同一次扫描同一目标，不必重复跑 Trivy）
                    trivy_dependencies = dependency_document_cache
                    if trivy_dependencies is None:
                        trivy_dependencies = TrivyEngine(
                            trivy_path=self.trivy_path,
                            offline=runtime_mode_mod.is_offline(),
                            cache_dir=runtime_mode_mod.trivy_cache_dir(),
                        ).dependency_document(project_path)
                    if not trivy_dependencies:
                        logger.warning(
                            "未取到依赖关系：SBOM 将不含依赖边（供应链拓扑只能显示孤立节点）"
                        )
                except Exception as exc:
                    logger.warning("依赖关系获取失败（SBOM 不含依赖边）: %s", exc)

                sbom_data = generate_cyclonedx_sbom(
                    project_name=report.project_name,
                    components=enhanced_components,
                    gb_entries=gb_entries,
                    opensca_result=opensca_result,
                    trivy_dependencies=trivy_dependencies,
                )

                # 签名
                if self.sbom_sign_key:
                    from opensca_scanner.core.report.sbom.cyclonedx_ext import sign_sbom
                    sbom_data = sign_sbom(
                        sbom_data,
                        private_key_path=self.sbom_sign_key,
                    )

                sbom_path = os.path.join(output_dir, f"{Path(project_path).stem}_sbom.json")
                with open(sbom_path, "w", encoding="utf-8") as f:
                    json.dump(sbom_data, f, ensure_ascii=False, indent=2)
                logger.info(f"SBOM 已生成: {sbom_path}")
            except Exception as e:
                logger.warning(f"SBOM 生成失败: {e}")

        # 7b. SPDX SBOM（另一种交付格式：部分招标/开源合规流程只收 SPDX）
        # 与 CycloneDX 共用同一份组件清单与依赖边，不重复取数；失败只告警，不影响报告
        if "spdx" in output_formats:
            try:
                from opensca_scanner.core.report.sbom.spdx_ext import generate_spdx_sbom

                spdx_data = generate_spdx_sbom(
                    project_name=report.project_name,
                    components=enhanced_components,
                    trivy_dependencies=dependency_document_cache,
                )
                spdx_path = os.path.join(output_dir, f"{Path(project_path).stem}_sbom.spdx.json")
                with open(spdx_path, "w", encoding="utf-8") as f:
                    json.dump(spdx_data, f, ensure_ascii=False, indent=2)
                logger.info(f"SPDX SBOM 已生成: {spdx_path}")
            except Exception as e:
                logger.warning(f"SPDX SBOM 生成失败: {e}")

        # 8. 审计日志
        if self.audit_log:
            try:
                audit_entry = {
                    "timestamp": datetime.now().isoformat(),
                    "scan_id": hashlib.md5(f"{project_path}_{datetime.now().isoformat()}".encode()).hexdigest()[:12],  # noqa: S324
                    "project_path": project_path if not self.anonymize_paths else self._anonymize_path(project_path),
                    "total_components": report.total_components,
                    "total_findings": len(report.all_findings),
                    "overall_score": report.overall_score,
                    "overall_level": report.overall_level,
                    "engines_used": self._get_used_engines(),
                }

                audit_path = Path(self.audit_log)
                audit_path.parent.mkdir(parents=True, exist_ok=True)

                # 追加模式
                if audit_path.exists():
                    with open(audit_path, encoding="utf-8") as f:
                        try:
                            existing = json.load(f)
                        except json.JSONDecodeError:
                            existing = []
                else:
                    existing = []

                existing.append(audit_entry)
                with open(audit_path, "w", encoding="utf-8") as f:
                    json.dump(existing, f, ensure_ascii=False, indent=2)

                logger.info(f"审计日志已写入: {self.audit_log}")
            except Exception as e:
                logger.warning(f"审计日志写入失败: {e}")

        logger.info(
            f"扫描完成：{report.total_components} 个组件，"
            f"{len(report.all_findings)} 个发现，"
            f"综合评分：{report.overall_score:.1f}/100 ({report.overall_level})"
        )

        return report

    def render_report_to_json(self, report: Report) -> str:
        """将 Report 对象序列化为 JSON 字符串。

        Args:
            report: Report 对象

        Returns:
            JSON 字符串
        """
        renderer = JSONRenderer()
        data = renderer.render_to_dict(report)
        return json.dumps(data, ensure_ascii=False, indent=2)

    def _collect_dependency_document(self, project_path: str) -> dict[str, Any] | None:
        """取 trivy 的 CycloneDX 依赖文档（依赖清单本身，与漏洞命中无关）。

        抽成方法的原因：这份文档要在**规则之前**用（注入组件清单），
        而它原先只在 pipeline 之后采集，导致规则阶段没有组件可分析。
        """
        if not self.trivy_path:
            return None
        try:
            from opensca_scanner.core.engines.trivy_engine import TrivyEngine as _TrivyEngine

            return _TrivyEngine(
                trivy_path=self.trivy_path,
                offline=runtime_mode.is_offline(),
                cache_dir=runtime_mode.trivy_cache_dir(),
            ).dependency_document(project_path)
        except Exception as exc:  # noqa: BLE001
            logger.warning("依赖文档获取失败: %s", exc)
            return None

    def _create_pipeline(self) -> Pipeline:
        """创建并配置管线。

        基于 create_default_pipeline() 构建基础管线，
        按配置禁用规则并添加自定义/AI 规则。

        Returns:
            配置后的 Pipeline 实例
        """
        import os

        os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "rules"
        )

        # 构建 AI 配置
        ai_config = None
        if self.enable_ai and self.ai_model_path and os.path.isdir(self.ai_model_path):
            ai_config = {
                "model_path": self.ai_model_path,
                "threshold": self.ai_threshold,
            }
        elif self.enable_ai and self.ai_model_path:
            logger.warning(
                f"AI 模型路径无效: {self.ai_model_path}，跳过 AI 规则"
            )

        pipeline = create_default_pipeline(
            config_path=self.config_path,
            ai_config=ai_config,
            cn_vuln_db=self.cn_vuln_db,
            enable_container_check=self.enable_container_check,
            enable_lifecycle_check=self.enable_lifecycle_check,
            enable_activity_check=self.enable_activity_check,
            enable_license_compat=True,
        )

        # 按配置禁用特定规则
        _disable_map = {
            "enable_cn_vuln": "CN_VULN_001",
            "enable_malicious": "MALICIOUS_001",
            "enable_source_risk": "SOURCE_RISK_001",
            "enable_version_policy": "VERSION_POLICY_001",
            "enable_license_check": "LICENSE_CHECK_001",
        }
        for attr, rule_id in _disable_map.items():
            if not getattr(self, attr, True):
                pipeline.remove_rule(rule_id)

        # 加载自定义规则
        if self.custom_rules_path and os.path.isdir(self.custom_rules_path):
            pipeline.load_custom_rules(self.custom_rules_path)
            logger.info(f"已加载自定义规则: {self.custom_rules_path}")

        return pipeline

    def _create_calculator(self) -> ScoreCalculator:
        """创建评分计算器。

        Returns:
            ScoreCalculator 实例
        """
        weights_path = self.config_path
        if weights_path:
            # 尝试从配置路径加载权重
            alt_path = os.path.join(
                os.path.dirname(weights_path), "weights.yaml"
            )
            if os.path.exists(alt_path):
                return ScoreCalculator(weights_path=alt_path)
        return ScoreCalculator()

    def _create_renderers(
        self, formats: list[str]
    ) -> dict[str, ReportRenderer]:
        """创建输出格式对应的渲染器。

        Args:
            formats: 输出格式列表

        Returns:
            格式名到渲染器的映射
        """
        template_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "templates"
        )

        renderers: dict[str, ReportRenderer] = {}
        for fmt in formats:
            fmt_lower = fmt.lower().strip()
            if fmt_lower == "html":
                template_name = "evaluation/index.html" if self.report_template == "evaluation" else "report.html"
                renderers["html"] = HTMLRenderer(
                    template_dir=template_dir,
                    template_name=template_name,
                )
            elif fmt_lower == "json":
                renderers["json"] = JSONRenderer()
            elif fmt_lower == "pdf":
                eval_template = "evaluation/index.html" if self.report_template == "evaluation" else "report.html"
                renderers["pdf"] = PDFRenderer(
                    html_renderer=HTMLRenderer(template_dir=template_dir, template_name=eval_template)
                )
            else:
                logger.warning(f"不支持的输出格式: {fmt}")
        return renderers

    def _build_report(
        self,
        opensca_result: Any,
        enhanced_components: list[Any],
        all_findings: list[Any],
        overall_score: float,
        dimension_scores: DimensionScores,
        overall_level: str,
    ) -> Report:
        """构建 Report 对象。

        Args:
            opensca_result: OpenSCAResult 对象
            enhanced_components: 增强组件列表
            all_findings: 所有发现列表
            overall_score: 综合评分
            dimension_scores: 维度评分
            overall_level: 风险等级

        Returns:
            Report 对象
        """
        # 生成 SBOM 条目
        sbom_entries: list[dict[str, Any]] = []
        for ec in enhanced_components:
            comp = ec.component
            sbom_entries.append(
                {
                    "name": comp.name,
                    "vendor": comp.vendor,
                    "version": comp.version,
                    "license_name": comp.license_name,
                    "license_spdx_id": comp.license_spdx_id,
                    "purl": comp.purl,
                    "paths": comp.paths,
                }
            )

        total_components = len(enhanced_components)
        vulnerable_components = sum(
            1
            for ec in enhanced_components
            if any(f.category == "vulnerability" for f in ec.findings)
            or ec.matched_vulnerabilities
        )

        scan_time = datetime.now()
        if opensca_result.scan_time:
            scan_time = opensca_result.scan_time

        return Report(
            project_name=Path(
                opensca_result.raw_json.get("project_path", "project")
            ).stem
            if hasattr(opensca_result, "raw_json")
            else "project",
            scan_time=scan_time,
            engine_version=opensca_result.tool_version
            or "1.0.0",
            total_components=total_components,
            vulnerable_components=vulnerable_components,
            overall_score=overall_score,
            overall_level=overall_level,
            dimension_scores=dimension_scores,
            enhanced_components=enhanced_components,
            all_findings=all_findings,
            sbom_entries=sbom_entries,
            tool_name=opensca_result.tool_name
            or "OpenSCA Scanner",
            tool_version=opensca_result.tool_version or "1.0.0",
        )

    def _apply_scan_scope(self, enhanced_components, all_findings, trivy_doc):
        """G-17：按扫描范围收窄组件与发现。

        - direct_only：用 trivy CycloneDX 的「根 → 直接依赖」边确定直接组件集合，
          其余（传递依赖）剔除；取不到依赖边时保持全量（宁多不丢）。
        - scope_ecosystems：白名单过滤（组件 language / purl 前缀生态）。
        - 发现同步收窄：被剔除组件的组件级发现一并剔除；文件级发现（无组件名）保留。
        """
        kept = list(enhanced_components)
        if self.scan_scope == "direct_only" and trivy_doc:
            direct_refs = _direct_dependency_refs(trivy_doc)
            if direct_refs:
                def _is_direct(ec) -> bool:
                    purl = ec.component.purl or ""
                    if purl and purl in direct_refs:
                        return True
                    tail = f"{ec.component.name}@{ec.component.version}"
                    return tail in direct_refs
                kept = [ec for ec in kept if _is_direct(ec)]
                logger.info(
                    "扫描范围 scope=direct_only：组件 %d → %d",
                    len(enhanced_components), len(kept),
                )
        if self.scope_ecosystems:
            def _in_eco(ec) -> bool:
                eco = (ec.component.language or "").lower()
                if not eco and (ec.component.purl or "").startswith("pkg:"):
                    eco = (ec.component.purl.split(":", 2)[-1].split("/", 1)[0] or "").lower()
                return eco in self.scope_ecosystems
            kept = [ec for ec in kept if _in_eco(ec)]
            logger.info("扫描范围 scope_ecosystems=%s：剩余组件 %d", self.scope_ecosystems, len(kept))
        if len(kept) != len(enhanced_components):
            kept_names = {ec.component.name for ec in kept}
            all_findings = [
                f for f in all_findings
                if not getattr(f, "component_name", "") or getattr(f, "component_name", "") in kept_names
            ]
        return kept, all_findings

    def _anonymize_path(self, path: str) -> str:
        """脱敏处理路径。

        Args:
            path: 原始路径

        Returns:
            脱敏后的路径
        """
        if not self.anonymize_paths or not path:
            return path

        # 替换绝对路径中的用户相关部分
        # 例如: /home/user/project/sub/file.js → [...]/project/sub/file.js
        parts = path.replace("\\", "/").split("/")
        if len(parts) >= 2:
            # 保留最后三级目录+文件名
            short = "/".join(parts[-3:]) if len(parts) >= 3 else "/".join(parts[-2:])
            return f"[...]/{short}"
        return path

    def _get_used_engines(self) -> list[str]:
        """获取本次扫描启用的外部引擎列表。

        Returns:
            引擎名称列表
        """
        engines = []
        if self.trivy_path:
            engines.append("trivy")
        if self.semgrep_path:
            engines.append("semgrep")
        if self.depreach_path:
            engines.append("depreach")
        if self.osvscanner_path:
            engines.append("osv-scanner")
        if self.jelly_path:
            engines.append("jelly")
        if self.dast_path or self.dast_url:
            engines.append("dast")
        if self.enable_iast or self.iast_report_path:
            engines.append("iast")
        if self.enable_fuzzing or self.fuzzing_path:
            engines.append("fuzzing")
        if self.enable_secret_scan:
            engines.append("secret")
        if self.enable_provenance_check:
            engines.append("provenance")
        if self.enable_cicd_check:
            engines.append("cicd")
        return engines
