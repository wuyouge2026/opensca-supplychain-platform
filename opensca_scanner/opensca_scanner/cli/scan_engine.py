"""扫描引擎。

协调 OpenSCA 调用、管线执行、评分计算和报告生成，将各阶段串联成端到端流程。
"""

import hashlib
import json
import logging
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper
from opensca_scanner.cli.parser import OpenSCAResultParser
from opensca_scanner.core import runtime_mode
from opensca_scanner.core.aggregator.result_merger import normalize_severity
from opensca_scanner.core.engine_selection import validate_enabled_engines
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
from opensca_scanner.core.purl_normalizer import full_name_from_purl
from opensca_scanner.core.report.html_renderer import HTMLRenderer
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.report.pdf_renderer import PDFRenderer
from opensca_scanner.core.report.renderer import ReportRenderer
from opensca_scanner.core.scoring.calculator import ScoreCalculator

logger = logging.getLogger(__name__)

# 可用于反推组件的引擎：它们的 finding 带包名 + 版本
# ``dependency-document`` 是「依赖文档 → 组件清单」这条路（问题清单第 1 项补齐：
# 该函数此前只在测试里被引用，实现却是缺失的）。
_DEPENDENCY_DOCUMENT_SOURCE = "dependency-document"
_COMPONENT_SOURCES = {"trivy", "osv-scanner", "depreach", _DEPENDENCY_DOCUMENT_SOURCE}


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
                    language=str(extra.get("pkg_type") or extra.get("ecosystem") or ""),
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


def _iter_dependency_components(document: dict):
    """从 CycloneDX 依赖文档产出「合法组件条目」（缺 name / 非 dict 一律丢弃）。

    单独抽出来的原因：占位 Finding（供反推组件）与 Component（供规则前置注入）
    必须走同一套字段解析与同一套边界判定，否则两条路会各丢一批组件。
    """
    if not isinstance(document, dict):
        return
    raw_components = document.get("components")
    if not isinstance(raw_components, list):
        return
    for item in raw_components:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        purl = str(item.get("purl") or "").strip()
        # 与 opensca-cli 结果解析同一口径：上游 CycloneDX 的 name 会丢 npm 作用域
        # （@napi-rs/canvas → canvas），purl 是完整的，用它回填后再产出组件，
        # 避免规则按裸名把合法包误判成抢注包/误命中黑名单。
        name = full_name_from_purl(purl) or name
        yield {
            "name": name,
            "version": str(item.get("version") or "").strip(),
            "purl": purl,
            "pkg_type": str(item.get("type") or "").strip(),
            "bom_ref": str(item.get("bom-ref") or "").strip(),
        }


def component_findings_from_dependency_document(document: dict) -> list[Finding]:
    """把依赖文档（CycloneDX）里的组件转成「占位发现」，供反推组件使用。

    为什么需要：当 opensca-cli 不可用时，组件清单的唯一来源是各引擎产物。Trivy 的
    ``--format cyclonedx`` 输出本身就是一份完整依赖文档；把它直接转成组件比"从漏洞
    反推组件"更完整（没有漏洞的组件也能进清单）。

    合同（与 tests/test_dependency_path_fixtures.py 一致）：
    - 缺 name / name 为空 / 非 dict 项 → 丢弃，不造组件；
    - 缺 version、缺 purl 但 name 合法 → 保留（version 由反推侧补 ``unknown``）；
    - 幂等：同一份文档注入两次不会产生重复组件（去重在反推侧按 (name, version)）；
    - **占位 finding 不并入 all_findings**：它们只用于反推组件清单，一旦进了发现流
      就会污染去重、评分与风险统计（"组件存在"不等于"存在风险"）。

    Args:
        document: CycloneDX 依赖文档（``components[]``）

    Returns:
        占位 Finding 列表；输入非法时返回空列表（不抛异常）
    """
    findings: list[Finding] = []
    for entry in _iter_dependency_components(document):
        findings.append(
            Finding(
                rule_id="DEPENDENCY_COMPONENT",
                rule_name="依赖清单组件",
                category="dependency",
                severity="info",
                description=(
                    f"依赖文档中的组件：{entry['name']}"
                    f"{'@' + entry['version'] if entry['version'] else ''}"
                ),
                component_name=entry["name"],
                component_version=entry["version"],
                extra_data={
                    "source": _DEPENDENCY_DOCUMENT_SOURCE,
                    "purl": entry["purl"],
                    "pkg_type": entry["pkg_type"],
                    "bom_ref": entry["bom_ref"],
                    "component_placeholder": True,
                },
            )
        )
    return findings


def components_from_dependency_document(document: dict) -> list[Component]:
    """把依赖文档里的组件转成 :class:`Component`（用于**规则之前**注入组件清单）。

    与 :func:`component_findings_from_dependency_document` 的区别：那个产出占位
    Finding 供"从漏洞反推组件"，这个直接产出组件本体，可以喂给 ``Pipeline.run``
    之前的 ``OpenSCAResult.components``。

    为什么必须在规则之前：规则是逐组件驱动的，组件为空时依赖类规则一次都不会被
    调用——顺序错了不报错，只表现为"规则 0 产出"（见 tests/test_cli.py 的
    TestDependencyComponentInjection）。

    Args:
        document: CycloneDX 依赖文档

    Returns:
        组件列表；缺版本的组件按 ``unknown`` 保留（不丢，也不猜版本）
    """
    return [
        Component(
            name=entry["name"],
            version=entry["version"] or "unknown",
            language=entry["pkg_type"],
            purl=entry["purl"],
            raw_metadata={
                "component_source": _DEPENDENCY_DOCUMENT_SOURCE,
                "bom_ref": entry["bom_ref"],
            },
        )
        for entry in _iter_dependency_components(document)
    ]


def _direct_dependency_refs(document: dict) -> set[str]:
    """从 CycloneDX 依赖图取「直接依赖」键集合（``name@version``）。

    背景（G-17）：trivy 的 CycloneDX 是**两层图**——根节点 → 清单文件
    （``pom.xml`` / ``package.json`` 等 ``type=file``）→ 真正的包。只取根节点
    的 ``dependsOn`` 会拿到一堆清单文件名，拿不到任何包；需要多展开一跳。

    为什么不做全量传递闭包：本函数只回答"直接引入的是哪些"，间接依赖由调用方
    按自己的口径处理；把全部后代都算成直接依赖会把风险归因搞错。

    Args:
        document: CycloneDX 依赖文档

    Returns:
        ``{name@version}``；缺图 / 缺根节点 / 结构异常时返回空集合（不猜）
    """
    if not isinstance(document, dict):
        return set()

    metadata = document.get("metadata")
    root_component = metadata.get("component") if isinstance(metadata, dict) else None
    root_ref = ""
    if isinstance(root_component, dict):
        root_ref = str(root_component.get("bom-ref") or "").strip()

    components = document.get("components")
    dependencies = document.get("dependencies")
    if not root_ref or not isinstance(components, list) or not isinstance(dependencies, list):
        return set()

    by_ref: dict[str, dict] = {}
    for item in components:
        if isinstance(item, dict):
            ref = str(item.get("bom-ref") or "").strip()
            if ref:
                by_ref[ref] = item

    edges: dict[str, list[str]] = {}
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        ref = str(dep.get("ref") or "").strip()
        if not ref:
            continue
        children = dep.get("dependsOn")
        edges[ref] = [str(c) for c in children if isinstance(c, str)] if isinstance(children, list) else []

    def _key(ref: str) -> str:
        item = by_ref.get(ref) or {}
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        return f"{name}@{version}" if version else name

    keys: set[str] = set()
    for first_ref in edges.get(root_ref, []):
        first = by_ref.get(first_ref) or {}
        children = edges.get(first_ref, [])
        # 清单文件（type=file）或多层清单：展开一跳取其子节点
        if str(first.get("type") or "").strip().lower() == "file" or children:
            for child_ref in children:
                key = _key(child_ref)
                if key:
                    keys.add(key)
            continue
        key = _key(first_ref)
        if key:
            keys.add(key)
    keys.discard("")
    return keys


# IaC / 镜像配置文件嗅探时跳过的目录（避免在依赖目录里空转）
_IAC_SKIP_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
}


def _has_iac_files(project_path: str, *, max_files: int = 2000) -> bool:
    """预检项目里是否存在 IaC / 镜像配置文件。

    为什么需要：``trivy config`` 会逐文件扫，而普通软件安装包里往往一个 IaC 文件都
    没有——实测空扫 3m53s、产出为零（扫描 #90）。先做存在性预检，没有就直接跳过。

    识别范围：Dockerfile/Containerfile、``*.dockerfile``、Terraform（``.tf``/``.tfvars``）、
    docker-compose / compose 文件、以及内容里含 ``apiVersion`` + ``kind`` 的 YAML（K8s 清单）。

    Args:
        project_path: 项目根目录
        max_files: 最多检查多少个文件（防止超大目录把预检本身变成瓶颈）

    Returns:
        存在 IaC 文件返回 True；目录不存在、无法读取或超限均返回 False（不抛异常）
    """
    if not project_path or not os.path.isdir(project_path):
        return False

    scanned = 0
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d.lower() not in _IAC_SKIP_DIRS]
        for filename in files:
            scanned += 1
            if scanned > max_files:
                logger.debug("IaC 预检达到文件上限(%d)，按未发现处理", max_files)
                return False
            lower = filename.lower()
            if lower in {"dockerfile", "containerfile"} or lower.endswith(".dockerfile"):
                return True
            if lower.endswith(".tf") or lower.endswith(".tfvars"):
                return True
            if lower.startswith("docker-compose") and lower.endswith((".yml", ".yaml")):
                return True
            if lower.endswith((".yml", ".yaml")):
                try:
                    with open(
                        os.path.join(root, filename), encoding="utf-8", errors="ignore"
                    ) as handle:
                        head = handle.read(4096)
                except OSError:
                    continue
                if "apiVersion:" in head and "kind:" in head:
                    return True
    return False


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
        vex_document: str = "",
        enable_misconfig_check: bool = False,
        enabled_engines: set[str] | list[str] | None = None,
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
            enabled_engines: 本次要跑的引擎名集合；``None``（缺省）= 全部引擎按
                现有逻辑跑（零行为变化），非空集合 = 只跑集合内的引擎。合法值见
                :mod:`opensca_scanner.core.engine_selection`；空集合/未知引擎名会在
                构造时抛 ``InvalidEngineSelectionError``（不静默忽略）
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
        # VEX 文档（G-09/R-08a）：CycloneDX/OpenVEX 的 JSON 字符串或文件路径；
        # 为空表示不做 VEX 消费。命中"不受影响/已修复"的发现会被标记为误报，
        # 从而不计入 verdict（否则已声明不受影响的漏洞会一直挂在整改清单上）。
        self.vex_document = vex_document
        # IaC/镜像配置扫描（trivy config）开关：默认关闭。
        # 此前 MisconfigStage 读的是 getattr(engine, "enable_misconfig_check", False)，
        # 而引擎根本没有这个属性——于是该阶段永久不运行，合规映射里的 misconfig.*
        # 永远对不上。现在显式暴露成参数（CLI/服务端均可开）。
        self.enable_misconfig_check = enable_misconfig_check
        # per-engine selection（2026-12-14）：None = 未指定，所有引擎按现有逻辑跑
        # （向后兼容老调用方）；非 None = 只跑这些引擎。校验放在构造期：非法值必须
        # 在扫描开始前就报出来，而不是跑到一半才发现某个引擎名写错了。
        validated_engines = validate_enabled_engines(enabled_engines)
        self.enabled_engines: set[str] | None = (
            None if validated_engines is None else set(validated_engines)
        )

    def is_engine_enabled(self, name: str) -> bool:
        """本次扫描是否允许运行名为 ``name`` 的引擎。

        这是 ``EngineStage.should_run()`` 的新增维度：环境具备（路径/开关）只表示
        "能跑"，这里才表示"这次要不要跑"。

        Args:
            name: Stage 的 ``name``（见 :data:`SELECTABLE_ENGINES`）

        Returns:
            ``enabled_engines`` 为 ``None``（未指定）时恒为 ``True``——既有
            调用方与既有测试的行为逐字不变；否则只看集合是否包含该引擎。
        """
        return self.enabled_engines is None or name in self.enabled_engines

    def _collect_dependency_document(self, project_path: str) -> dict:
        """取项目的 CycloneDX 依赖文档（组件与依赖边的唯一取数口）。

        为什么单独成方法：run() 里有两处需要它（规则前注入组件、SBOM 依赖边），
        且测试需要能替换取数而不启动真实 trivy 二进制。

        Args:
            project_path: 项目根目录

        Returns:
            CycloneDX 文档；未配置 trivy、trivy 不可用或取数失败时返回空 dict
        """
        if not self.trivy_path:
            return {}
        try:
            # 别名导入：函数内 `import runtime_mode` 会遮蔽本文件其它同名模块引用
            from opensca_scanner.core import runtime_mode as runtime_mode_mod
            from opensca_scanner.core.engines.trivy_engine import TrivyEngine

            engine = TrivyEngine(
                trivy_path=self.trivy_path,
                offline=runtime_mode_mod.is_offline(),
                cache_dir=runtime_mode_mod.trivy_cache_dir(),
            )
            if not engine.is_available():
                return {}
            return engine.dependency_document(project_path) or {}
        except Exception as exc:  # noqa: BLE001 - 取不到就回落，绝不造边
            logger.warning("依赖文档获取失败: %s", exc)
            return {}

    def _inject_dependency_components(self, opensca_result: Any, project_path: str) -> int:
        """在规则执行前把依赖文档里的组件并入 ``opensca_result.components``。

        为什么需要（scan 57 根因）：组件清单原本只在 pipeline 之后由引擎结果反推，
        而规则是逐组件驱动的——组件为空时 EOL/许可证等规则一次都不会被调用，
        表现为"规则表已加载却没产出"。同一份文档注入两次不会重复（按名+版本去重）。

        Args:
            opensca_result: 解析结果（原地追加 components）
            project_path: 项目根目录

        Returns:
            实际注入的组件数
        """
        document = self._collect_dependency_document(project_path)
        if not document:
            return 0
        existing = {
            ((c.name or "").strip().lower(), str(c.version or "").strip())
            for c in opensca_result.components
        }
        injected = 0
        for component in components_from_dependency_document(document):
            key = (component.name.lower(), str(component.version or "").strip())
            if key in existing:
                continue
            opensca_result.components.append(component)
            existing.add(key)
            injected += 1
        if injected:
            logger.info(
                "依赖文档注入组件：%d 个（规则阶段即可见）", injected
            )
        return injected

    def _resolve_licenses_before_rules(
        self, opensca_result: Any, project_path: str
    ) -> dict[str, int]:
        """在规则执行前补全组件许可证字段。

        为什么必须在规则之前：许可证规则读的就是 license_name/license_spdx_id；
        只在 pipeline 之后补全，规则永远看不到结果——"铺好离线快照也没多一条产出"。

        降级不静默：离线跳过注册表查询时记一条 ``license`` 降级，随报告露出，
        否则现场只会看到"许可证全是未声明"。

        Args:
            opensca_result: 解析结果（原地改写组件许可证字段）
            project_path: 项目根目录（本地 LICENSE 证据）

        Returns:
            统计字典（resolved / skipped_due_to_cap / skipped_offline）
        """
        stats: dict[str, int] = {}
        try:
            from opensca_scanner.core import license_resolver

            license_resolver.resolve_license_fields(
                opensca_result.components, project_path, stats=stats
            )
        except Exception as exc:  # noqa: BLE001 - 许可证补全是增强，不阻断扫描
            logger.warning("许可证前置补全失败: %s", exc)
            return stats

        offline_skipped = int(stats.get("skipped_offline") or 0)
        if offline_skipped:
            try:
                from opensca_scanner.core import scan_degradations

                scan_degradations.record(
                    "license",
                    f"离线模式跳过包注册表许可证查询：{offline_skipped} 个组件",
                    "可提供 license-snapshot.json 或配置内网镜像",
                    "warning",
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("许可证降级登记失败: %s", exc)
        return stats

    def _apply_vex(self, findings: list[Any]) -> int:
        """按 VEX 文档标记"不受影响/已修复"的发现（G-09/R-08a）。

        Args:
            findings: 全部发现（原地改写 status）

        Returns:
            被标记的发现数
        """
        if not self.vex_document:
            return 0
        try:
            from opensca_scanner.core.vex_consumer import apply_to_findings, load_vex

            source = self.vex_document.strip()
            # 文件路径 vs JSON 文本：load_vex 对"不存在的路径"会退化成当 JSON 解析，
            # 报出来的错误会误导人（Expecting value: line 1 column 1）。这里先判定一次，
            # 文件不存在就明确说"文件不存在"，不静默降级。
            if source and not source.startswith(("{", "[")):
                vex_path = Path(source)
                if not vex_path.exists():
                    logger.warning("VEX 文件不存在，跳过 VEX 消费: %s", source)
                    return 0
                vex_index = load_vex(vex_path)
            else:
                vex_index = load_vex(source)
            if not vex_index:
                logger.warning("VEX 文档为空或无法解析，跳过 VEX 消费")
                return 0
            counts = apply_to_findings(findings, vex_index)
            total = sum(int(v or 0) for v in counts.values())
            if total:
                logger.info("VEX 消费完成：%s", counts)
            return total
        except Exception as exc:  # noqa: BLE001 - VEX 是增强，不阻断扫描
            logger.warning("VEX 消费失败: %s", exc)
            return 0

    def _build_detector_status(self, pipeline: Pipeline, license_stats: dict[str, int]) -> dict:
        """组装随报告上报的检测器状态（"没查"与"没问题"必须能区分）。

        Returns:
            ``{检测器: 状态, "dataReadiness": {...}, "degradations": [...]}``
        """
        status: dict[str, Any] = {}
        try:
            status.update(pipeline.detector_status())
        except Exception as exc:  # noqa: BLE001
            logger.debug("读取检测器状态失败: %s", exc)
        status["dataReadiness"] = getattr(pipeline, "data_readiness", {}) or {}
        try:
            from opensca_scanner.core import scan_degradations

            status["degradations"] = scan_degradations.snapshot()
        except Exception as exc:  # noqa: BLE001
            logger.debug("读取降级记录失败: %s", exc)
            status["degradations"] = []
        if license_stats:
            status["licenseStats"] = dict(license_stats)
        return status

    @staticmethod
    def _report_progress(callback: Callable[[int, str], None] | None,
                         percent: int, message: str) -> None:
        """阶段进度报点。

        进度上报属于旁路能力：callback 缺省直接跳过；回调抛出的任何异常
        （如任务被取消后 registry 记录已删除）都只记日志，不中断扫描主流程。
        """
        if callback is None:
            return
        try:
            callback(max(0, min(100, int(percent))), str(message))
        except Exception:  # noqa: BLE001 - 进度上报失败不应中断扫描
            logger.warning("进度上报失败（已忽略）: %s %s", percent, message, exc_info=True)

    def run(
        self,
        project_path: str,
        output_formats: list[str],
        output_dir: str,
        progress_callback: Callable[[int, str], None] | None = None,
    ) -> Report:
        """执行完整扫描流程。

        Args:
            project_path: 待扫描的项目路径
            output_formats: 输出格式列表（如 ["html", "json"]）
            output_dir: 报告输出目录
            progress_callback: 可选进度回调（percent 0-100, message）；任何异常由
                _report_progress 吞掉，不影响扫描主流程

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
        self._report_progress(progress_callback, 15, "正在解析项目依赖…")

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

        # 2a. 组件来源前置：依赖文档 → 组件清单（必须在规则之前）
        #     规则是逐组件驱动的，组件为空时依赖类规则一次都不会被调用；
        #     此前组件只在引擎结果之后反推，顺序错了不报错、只表现为"规则 0 产出"。
        self._inject_dependency_components(opensca_result, project_path)

        # 2b. 许可证前置补全（同样必须在规则之前，否则许可证规则永远看不到结果）
        license_stats = self._resolve_licenses_before_rules(opensca_result, project_path)

        # 3. pipeline.run → enhanced_components, all_findings
        pipeline = self._create_pipeline()
        enhanced_components, all_findings = pipeline.run(opensca_result)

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

        # 外部引擎编排（问题清单第 1 项：接上 A-01 的 Stage 化与并行）
        #
        # 此前这里是 413 行内联块（10 个引擎各自 try/import/scan/merge），
        # 而 core/engine_stages 那套 Stage 抽象只有测试在引用——等于维护两份
        # 编排逻辑、并且"并行"只存在于注释里。现在统一由 run_stages 执行：
        #   - scan 阶段线程并行（子进程/IO 等待互相重叠）
        #   - merge 阶段按注册顺序串行（共享 ctx，发现次序与去重/评分口径不变）
        from opensca_scanner.core.engine_stages import build_default_stages, run_stages
        from opensca_scanner.core.engine_stages.base import StageContext

        stage_ctx = StageContext(
            engine=self,
            project_path=project_path,
            all_findings=all_findings,
            enhanced_components=enhanced_components,
            calculator=calculator,
            pipeline=pipeline,
        )
        engine_summary = run_stages(
            build_default_stages(stage_ctx),
            progress_callback=progress_callback,
        )
        # 阶段内可能整表替换列表（防御性回读，避免与 ctx 脱钩）
        all_findings = stage_ctx.all_findings
        enhanced_components = stage_ctx.enhanced_components
        logger.info(
            "外部引擎阶段执行完成：运行 %d 个，新增 %d 条发现",
            sum(1 for item in engine_summary if item.get("ran")),
            sum(int(item.get("findings") or 0) for item in engine_summary),
        )
        for item in engine_summary:
            if not item.get("ran") and item.get("error") and item["error"] != "未启用":
                logger.warning("引擎阶段 %s 未运行: %s", item["stage"], item["error"])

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

        # 4b-4. VEX 消费（可选）：把声明为"不受影响/已修复"的发现标记掉，
        #       否则已确认不受影响的漏洞会一直挂在整改清单里，并拉高综合分
        self._apply_vex(all_findings)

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
            # 问题清单第 6 项：此前恒填 0，雷达图该维度是假的；现按 KEV/EPSS/严重程度计算
            exploit_difficulty=dim_dict.get("exploit", 0.0),
        )

        self._report_progress(progress_callback, 88, "引擎执行完成，正在计算评分与生成报告…")
        # 5. 构建 Report
        report = self._build_report(
            opensca_result=opensca_result,
            enhanced_components=enhanced_components,
            all_findings=all_findings,
            overall_score=overall_score,
            dimension_scores=dimension_scores,
            overall_level=overall_level,
        )
        # 5c. 检测器状态随报告露出（问题清单续修）：
        #     "未启用 / 不可用 / 启用但零命中"在界面上都是 0 条，必须能区分，
        #     否则用户会把"没查"读成"没问题"。同时带上数据文件就绪情况与降级记录。
        report.detector_status = self._build_detector_status(pipeline, license_stats)
        # 复测有效性门禁（P0-3）：每个引擎阶段是否真的运行必须随报告/回调摘要传给平台，
        # 否则复测任务里某引擎跳过会被读成“问题已消失 → FIXED”。
        report.engine_coverage = list(engine_summary)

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

                # 依赖关系（供应链拓扑的边来源）：与"规则前注入组件"共用同一取数口。
                # 失败只告警——SBOM 仍要出，只是不含依赖边（页面上会说明原因）。
                trivy_dependencies = None
                try:
                    trivy_dependencies = self._collect_dependency_document(project_path)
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

        self._report_progress(progress_callback, 96, "报告渲染完成，正在归档产物…")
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
