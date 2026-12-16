"""增强管线编排器。

负责按优先级顺序注册和执行所有风险检测规则，
将原始 OpenSCAResult 增强为包含规则发现和漏洞匹配的 EnhancedComponent 列表。
"""

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from opensca_scanner.core.fix_advisor import suggest_for_component
from opensca_scanner.core.models import (
    Component,
    EnhancedComponent,
    Finding,
    OpenSCAResult,
    Vulnerability,
)
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)


def describe_data_files(paths: dict[str, str]) -> dict[str, dict[str, Any]]:
    """规则数据文件的就绪情况（存在 / 体积 / mtime）。

    为什么需要它：文件缺失时 ``BaseRule._load_json_db`` 只打 warning 后返回空表，
    规则随之 0 产出 —— 对外表现与"扫了但没风险"完全一致，是最难从现象反推的一类故障。

    为什么放在报告层而不是做成 Finding：Finding 会进评分与去重，会把"引擎没数据"
    伪装成"项目有风险"。也不让规则感知 ``is_offline()``：online 但内网不通同样没数据，
    模式判定 ≠ 数据可用性 —— 数据可不可用只该由"文件在不在"回答。

    Args:
        paths: 数据名 → 文件路径

    Returns:
        数据名 → ``{path, present, sizeBytes, mtime}``（不可用时体积为 0、mtime 为空串）
    """
    readiness: dict[str, dict[str, Any]] = {}
    for name, path in paths.items():
        entry: dict[str, Any] = {"path": str(path or ""), "present": False, "sizeBytes": 0, "mtime": ""}
        readiness[name] = entry
        # 空路径必须算“未就绪”：Path("") 会解析成当前目录且 stat 成功，会误报就绪
        if not path:
            continue
        try:
            stat = Path(path).stat()
        except OSError:
            continue
        entry["present"] = True
        entry["sizeBytes"] = stat.st_size
        entry["mtime"] = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
    return readiness

class Pipeline:
    """增强管线编排器。

    管理规则生命周期：注册、排序、执行。
    每条规则按 priority 升序执行（数值越小优先级越高）。
    """

    def __init__(self) -> None:
        """初始化空管线。"""
        self.rules: list[BaseRule] = []

    def register_rule(self, rule: BaseRule) -> None:
        """注册规则并按 priority 排序。

        Args:
            rule: 要注册的规则实例
        """
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r.priority)
        logger.info(
            f"注册规则: {rule.rule_id} ({rule.rule_name}), "
            f"优先级: {rule.priority}"
        )

    def remove_rule(self, rule_id: str) -> None:
        """根据 rule_id 移除已注册的规则。

        Args:
            rule_id: 要移除的规则 ID
        """
        before = len(self.rules)
        self.rules = [r for r in self.rules if r.rule_id != rule_id]
        if len(self.rules) < before:
            logger.info(f"移除规则: {rule_id}")
        else:
            logger.debug(f"未找到要移除的规则: {rule_id}")

    #: 最近一次 run() 的规则上下文（含各检测器的启用/可用状态）。类属性只是默认值，
    #: 每次 run 都会覆盖为本次实例的上下文；引擎在扫描结束后读它并随结果上报。
    last_context: dict = {}

    #: 规则所依赖的数据文件就绪情况（存在/体积/mtime），由 create_default_pipeline 填充。
    #: 文件缺失时规则只会静默 0 产出，因此必须让引擎能把它随报告上报出去。
    data_readiness: dict[str, Any] = {}

    def detector_status(self) -> dict:
        """本次扫描中各检测器的状态（未启用 / 不可用+原因 / 已启用+命中数）。"""
        return dict(self.last_context.get("detector_status", {}))

    def run(
        self, opensca_result: OpenSCAResult
    ) -> tuple[list[EnhancedComponent], list[Finding]]:
        """执行所有已注册规则，返回增强后的组件和所有发现。

        流程：
        1. 构建规则执行上下文
        2. 对每个组件依次执行所有规则
        3. 收集规则返回的 Finding
        4. 构建 EnhancedComponent

        Args:
            opensca_result: OpenSCA 解析结果

        Returns:
            (增强后的组件列表, 所有发现的 Finding 列表)
        """
        context = self._create_context(opensca_result)
        # 留给引擎读：规则把「检测器启用/可用状态」写在 context 里（见 core/nlp/health.py），
        # 扫描结束后必须随结果上报——否则三种完全不同的情况在界面上都是一个「0 条」。
        self.last_context = context
        enhanced_components: list[EnhancedComponent] = []
        all_findings: list[Finding] = []

        # 构建组件名到漏洞的映射
        component_vulns: dict[str, list[Vulnerability]] = {}
        for vuln in opensca_result.vulnerabilities:
            if vuln.component_name:
                if vuln.component_name not in component_vulns:
                    component_vulns[vuln.component_name] = []
                component_vulns[vuln.component_name].append(vuln)

        for component in opensca_result.components:
            component_findings: list[Finding] = []
            component_vulnerabilities: list[Vulnerability] = []

            # 找到与此组件关联的漏洞
            component_vulnerabilities.extend(
                component_vulns.get(component.name, [])
            )

            # 执行所有规则
            for rule in self.rules:
                try:
                    rule_findings = rule.analyze(component, context)
                    component_findings.extend(rule_findings)
                    all_findings.extend(rule_findings)

                    # 如果是漏洞类规则，提取匹配到的漏洞
                    for finding in rule_findings:
                        if finding.category == "vulnerability":
                            vuln_data = finding.extra_data
                            if vuln_data:
                                rule_vuln = self._finding_to_vulnerability(
                                    finding, vuln_data
                                )
                                if rule_vuln:
                                    component_vulnerabilities.append(
                                        rule_vuln
                                    )
                except Exception as e:
                    logger.warning(
                        f"规则 {rule.rule_id} 执行失败: {e}"
                    )
                    continue

            # 计算组件风险分（简化版本：统计发现数量）
            risk_score = self._calculate_component_risk(
                component_findings
            )
            risk_level = self._determine_risk_level(risk_score)

            enhanced = EnhancedComponent(
                component=component,
                matched_vulnerabilities=component_vulnerabilities,
                findings=component_findings,
                risk_score=risk_score,
                risk_level=risk_level,
            )
            # G-05：对有匹配漏洞的组件生成精确版本升级建议（基于受影响区间并集推导最小安全版本）
            if component_vulnerabilities:
                try:
                    enhanced.suggested_fix = suggest_for_component(
                        component.name,
                        component.version,
                        [
                            {
                                "affected_version": v.affected_version,
                                "cve_id": v.cve_id or v.id,
                            }
                            for v in component_vulnerabilities
                        ],
                    )
                except Exception as e:  # noqa: BLE001 —— 建议失败不影响扫描主流程
                    logger.warning("升级建议生成失败（组件 %s）: %s", component.name, e)
            enhanced_components.append(enhanced)

        return enhanced_components, all_findings

    def _create_context(
        self, result: OpenSCAResult
    ) -> dict[str, Any]:
        """创建规则执行上下文。

        Args:
            result: OpenSCA 解析结果

        Returns:
            上下文字典，包含组件映射表
        """
        component_map: dict[str, Component] = {}
        for comp in result.components:
            key = f"{comp.name}:{comp.version}"
            component_map[key] = comp

        return {
            "component_map": component_map,
            "components": result.components,
            "all_components": result.components,  # 给 LicenseCompatibilityRule 使用
            "vulnerabilities": result.vulnerabilities,
        }

    def _calculate_component_risk(
        self, findings: list[Finding]
    ) -> float:
        """计算组件的风险评分。

        使用新评分公式：MIN(100, 最高发现分 + Σ(其他发现分) × 0.35)

        Args:
            findings: 该组件的所有 Finding

        Returns:
            风险评分 (0-100)，越高越危险
        """
        from opensca_scanner.core.scoring.calculator import ScoreCalculator
        calc = ScoreCalculator()
        return calc.calculate_component_score(findings)

    def _determine_risk_level(self, score: float) -> str:
        """根据评分确定风险等级。

        Args:
            score: 风险评分

        Returns:
            风险等级字符串
        """
        from opensca_scanner.core.scoring.calculator import get_severity_label
        return get_severity_label(score).lower()

    def load_custom_rules(self, custom_rules_dir: str) -> None:
        """加载并注册自定义规则。

        Args:
            custom_rules_dir: 自定义规则目录路径
        """
        from opensca_scanner.core.rules.custom_rule import (
            CustomRuleLoader,
        )

        loader = CustomRuleLoader(custom_rules_dir)
        custom_rules = loader.load_all()
        for rule in custom_rules:
            self.register_rule(rule)

    def _finding_to_vulnerability(
        self, finding: Finding, vuln_data: dict[str, Any]
    ) -> Vulnerability | None:
        """将 Finding 中的漏洞数据转换为 Vulnerability 对象。

        Args:
            finding: 包含漏洞数据的 Finding
            vuln_data: 漏洞数据字典

        Returns:
            Vulnerability 对象或 None
        """
        return Vulnerability(
            id=vuln_data.get("vuln_id", finding.rule_id),
            cve_id=vuln_data.get("cve_id", ""),
            cnnvd_id=vuln_data.get("cnnvd_id", ""),
            cnvd_id=vuln_data.get("cnvd_id", ""),
            name=finding.description,
            description=finding.description,
            suggestion=finding.recommendation,
            source=finding.category,
        )


def _cn_vuln_db_stats(path: str) -> tuple[int, str]:
    """读取 CN 漏洞库的记录条数与更新时间（覆盖摘要 note 的数据源）。

    形态防御：SQLite 打不开 / JSON 解析失败 / 文件中途被换走 → 返回 (0, "")，
    覆盖探针按"库不可用"如实报告，绝不抛异常拖垮扫描。
    """
    import json as _json
    import sqlite3 as _sqlite3
    from datetime import datetime as _datetime

    target = str(path or "")
    if not target:
        return 0, ""
    try:
        if target.lower().endswith(".sqlite") or "vulndb.sqlite" in target:
            with _sqlite3.connect(target) as conn:
                row = conn.execute("SELECT COUNT(*) FROM cn_vuln").fetchone()
                record_count = int(row[0]) if row else 0
        else:
            with open(target, encoding="utf-8") as fh:
                data = _json.load(fh)
            items = data if isinstance(data, list) else (
                data.get("vulnerabilities") or data.get("records") or [])
            record_count = len(items)
    except Exception as exc:  # noqa: BLE001 —— 统计失败不影响扫描主流程
        logger.debug("CN 漏洞库统计失败 %s: %s", target, exc)
        return 0, ""
    try:
        mtime = _datetime.fromtimestamp(
            Path(target).stat().st_mtime, tz=timezone.utc
        )
        updated_at = mtime.strftime("%Y-%m-%d")
    except OSError:
        updated_at = ""
    return record_count, updated_at


def create_default_pipeline(
    config_path: str = "",
    ai_config: dict[str, Any] | None = None,
    cn_vuln_db: str = "",
    enable_container_check: bool = False,
    enable_lifecycle_check: bool = False,
    enable_activity_check: bool = False,
    enable_license_compat: bool = True,
) -> Pipeline:
    """创建预配置的默认管线，注册所有内置规则。

    按优先级注册：
    - CNVulnRule (priority=10)
    - MaliciousRule (priority=20)
    - AIMaliciousRule (priority=25, 仅当 ai_config 提供 model_path)
    - SourceRiskRule (priority=30)
    - VersionPolicyRule (priority=40)
    - LicenseCheckRule (priority=50)

    Args:
        config_path: 配置文件路径（当前未使用，保留参数接口）
        ai_config: AI 配置字典，包含 model_path, threshold, device 等键
                   如果提供且 model_path 存在，则注册 AIMaliciousRule

    Returns:
        已注册所有默认规则的 Pipeline 实例
    """
    import os

    from opensca_scanner.core.cn_vuln_db import resolve_default_cn_vuln_db
    from opensca_scanner.core.rules.cn_vuln import CNVulnRule
    from opensca_scanner.core.rules.license_check import LicenseCheckRule
    from opensca_scanner.core.rules.malicious import MaliciousRule
    from opensca_scanner.core.rules.source_risk import SourceRiskRule
    from opensca_scanner.core.rules.version_policy import VersionPolicyRule

    # 规则目录可被环境变量 / 离线库包覆盖（断网环境下规则随包分发）；
    # 默认仍是包内 rules，保持既有行为
    from opensca_scanner.core.runtime_mode import rules_dir as _resolve_rules_dir

    rules_dir = _resolve_rules_dir()

    # 规则所依赖的数据文件：单一事实源。既用于注册，也用于「数据就绪」诊断——
    # 否则两处各拼一遍路径，改一处漏一处时只会表现为“某个规则静默 0 产出”。
    data_files = {
        "cn_vuln_db": os.path.join(rules_dir, "cn_vuln_db.json"),
        "malicious_packages": os.path.join(rules_dir, "malicious_packages.json"),
        "source_risk_domains": os.path.join(rules_dir, "source_risk_domains.json"),
        "license_db": os.path.join(rules_dir, "license_db.json"),
    }
    if enable_lifecycle_check:
        data_files["eol_db"] = os.path.join(rules_dir, "eol-db.json")
    if enable_activity_check:
        data_files["activity_snapshot"] = os.path.join(rules_dir, "activity-snapshot.json")
    # cn_vuln_sqlite 占位：在 CNVulnRule 注册前按默认链解析后填入
    # （见下方 resolve_default_cn_vuln_db；describe_data_files 只统计存在的键）

    pipeline = Pipeline()
    # SQLite 默认化（2026-12-16）：显式参数为空时按 OPENSCA_CN_VULN_DB →
    # rules_dir()/vulndb.sqlite 解析默认库；全链无 SQLite 时保持 JSON 兜底。
    # 解析出的路径同时写入 data_readiness 供覆盖摘要读取（cnVuln 探针）。
    cn_vuln_sqlite = resolve_default_cn_vuln_db(cn_vuln_db)
    data_files["cn_vuln_sqlite"] = cn_vuln_sqlite
    pipeline.register_rule(        CNVulnRule(
            db_path=data_files["cn_vuln_db"],
            sqlite_db_path=cn_vuln_sqlite,
        )
    )
    pipeline.register_rule(
        MaliciousRule(blacklist_path=data_files["malicious_packages"])
    )
    pipeline.register_rule(
        SourceRiskRule(domain_list_path=data_files["source_risk_domains"])
    )
    pipeline.register_rule(VersionPolicyRule())

    # 组件生命周期检测规则（可选）
    if enable_lifecycle_check:
        from opensca_scanner.core.rules.component_lifecycle import ComponentLifecycleRule
        # EOL 表外置：断网现场可随 libpack 的 platform/eol-db.json 更新，不必发版重建镜像；
        # 文件缺失/损坏时规则内部回落内置表（行为与改动前一致）
        pipeline.register_rule(
            ComponentLifecycleRule(eol_db_path=data_files["eol_db"])
        )
        logger.info("组件生命周期检测已启用")

    pipeline.register_rule(
        LicenseCheckRule(license_db_path=data_files["license_db"])
    )

    # 多许可证兼容性检测规则（默认启用）
    if enable_license_compat:
        from opensca_scanner.core.rules.license_compatibility import LicenseCompatibilityRule
        pipeline.register_rule(LicenseCompatibilityRule())
        logger.debug("多许可证兼容性检测已注册")

    # 组件维护活跃度评分规则（默认关闭，需显式启用 enable_activity_check）
    if enable_activity_check:
        from opensca_scanner.core.rules.activity_score import ActivityScoreRule
        # 取数：断网现场靠 platform/activity-snapshot.json（带 dataDate）出数；
        # 配了 GITHUB_TOKEN 才启用实时 GitHub API（没 token 时 API 无意义，保持关闭）。
        # 两者都没有时引擎不产出结论，覆盖摘要会如实报 ran=false（P1-4）。
        activity_token = os.environ.get("GITHUB_TOKEN", "")
        pipeline.register_rule(ActivityScoreRule(
            github_token=activity_token,
            enable_api=bool(activity_token),
            snapshot_path=data_files["activity_snapshot"],
        ))
        logger.debug("组件维护活跃度评分已注册")

    # 容器配置合规检测规则（可选）
    if enable_container_check:
        from opensca_scanner.core.rules.container_config import ContainerConfigRule
        pipeline.register_rule(ContainerConfigRule())
        logger.info("容器配置合规检测已启用")

    # AI 恶意包检测规则（可选）
    if ai_config and ai_config.get("model_path"):
        model_path = ai_config["model_path"]
        if os.path.isdir(model_path):
            from opensca_scanner.core.rules.ai_malicious import AIMaliciousRule
            pipeline.register_rule(
                AIMaliciousRule(
                    model_path=model_path,
                    threshold=ai_config.get("threshold", 0.8),
                    device=ai_config.get("device", "cpu"),
                )
            )
            logger.info(f"AI 恶意包检测已启用，模型: {model_path}")
        else:
            logger.warning(f"AI 模型路径不存在: {model_path}")

    # 数据就绪诊断：缺失的数据文件必须显式可查，否则现场只会看到“某规则 0 产出”
    pipeline.data_readiness = describe_data_files(data_files)
    # 未解析到 SQLite 时（空路径）该键对“缺失清单”是噪音——默认化设计里 JSON
    # 兜底即可，不算缺文件；只有路径非空但文件缺失才是真异常。
    if not data_files.get("cn_vuln_sqlite"):
        pipeline.data_readiness.pop("cn_vuln_sqlite", None)
    # cnVuln 覆盖摘要需要记录条数与新鲜度（note: "库 N 条，更新于 X"）。
    # 统一在这里补齐（cn_vuln_db.json + cn_vuln_sqlite 两个键）：探针只读不加载。
    for key in ("cn_vuln_db", "cn_vuln_sqlite"):
        entry = pipeline.data_readiness.get(key)
        if not entry or not entry.get("path"):
            continue
        records, updated_at = _cn_vuln_db_stats(entry["path"])
        entry["records"] = records
        entry["updated_at"] = updated_at
    missing = sorted(name for name, info in pipeline.data_readiness.items() if not info["present"])
    if missing:
        logger.warning(
            "以下规则数据文件未就绪，对应规则将无产出: %s（rules_dir=%s）",
            ", ".join(missing),
            rules_dir,
        )

    return pipeline
