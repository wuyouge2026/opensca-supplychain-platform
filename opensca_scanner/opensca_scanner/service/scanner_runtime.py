"""Runtime helpers for scanner tasks."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.scan_guard import safe_audit_log_path, validate_scan_request_paths
from opensca_scanner.service.artifacts import ArtifactStore, create_artifact_store
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest

logger = logging.getLogger(__name__)


@dataclass
class ScannerTaskResult:
    status: str
    summary: dict[str, Any] = field(default_factory=dict)
    result_object_key: str = ""
    report_object_keys: list[str] = field(default_factory=list)
    error: str = ""
    local_output_dir: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "summary": self.summary,
            "result_object_key": self.result_object_key,
            "report_object_keys": list(self.report_object_keys),
            "error": self.error,
        }


class ScannerRuntime:
    """Execute scan tasks against an artifact store."""

    def __init__(self, artifact_store: ArtifactStore | None = None):
        self.artifact_store = artifact_store or create_artifact_store()

    def _build_engine(self, req: ScannerTaskCreateRequest, output_dir: str) -> ScanEngine:
        """根据请求构建扫描引擎。

        Args:
            req: 内部扫描任务请求。
            output_dir: 本任务输出目录（审计日志、报告均落在此目录内）。

        Raises:
            UnsafeInputError: 请求中的工具/输入路径不满足安全约束。
        """
        validate_scan_request_paths(req)
        return ScanEngine(
            cli_path=os.getenv("OPEN_SCA_CLI_PATH", ""),
            mock=not bool(os.getenv("OPEN_SCA_CLI_PATH", "")),
            db_demo_path="",
            config_path="",
            enable_cn_vuln=req.enable_cn_vuln,
            enable_malicious=req.enable_malicious,
            enable_source_risk=req.enable_source_risk,
            enable_version_policy=req.enable_version_policy,
            enable_license_check=req.enable_license_check,
            trivy_path=req.trivy_path,
            trivy_scan_type=req.trivy_scan_type,
            semgrep_path=req.semgrep_path,
            semgrep_config=req.semgrep_config,
            depreach_path=req.depreach_path,
            osvscanner_path=req.osvscanner_path,
            jelly_path=req.jelly_path,
            jelly_vulns_path=req.jelly_vulns_path,
            custom_rules_path=req.custom_rules_path,
            enable_ai=req.enable_ai,
            ai_model_path=req.ai_model_path,
            ai_threshold=req.ai_threshold,
            enable_llm=req.enable_llm,
            llm_api_key=req.llm_api_key,
            llm_endpoint=req.llm_endpoint,
            cn_vuln_db=req.cn_vuln_db,
            report_template=req.report_template,
            anonymize_paths=req.anonymize_paths,
            audit_log=safe_audit_log_path(req.audit_log, output_dir),
            dedup_strategy=req.dedup_strategy,
            enable_summary=req.enable_summary,
            enable_compliance=req.enable_compliance,
            enable_container_check=req.enable_container_check,
            enable_lifecycle_check=req.enable_lifecycle_check,
            enable_activity_check=req.enable_activity_check,
            dast_url=req.dast_url,
            dast_path=req.dast_path,
            enable_iast=req.enable_iast,
            iast_path=req.iast_path,
            iast_report_path=req.iast_report_path,
            enable_fuzzing=req.enable_fuzzing,
            fuzzing_path=req.fuzzing_path,
            fuzzing_corpus_path=req.fuzzing_corpus_path,
            enable_secret_scan=req.enable_secret_scan,
            enable_provenance_check=req.enable_provenance_check,
            enable_code_clone=req.enable_code_clone,
            fingerprint_db_path=req.fingerprint_db_path,
            enable_cicd_check=req.enable_cicd_check,
            zizmor_path=req.zizmor_path,
            enable_misconfig_check=req.enable_misconfig_check,
            scan_scope=req.scan_scope,
            scope_ecosystems=req.scope_ecosystems,
            vex_document=req.vex_document,
            # R-07：请求未显式给出时回退部署环境变量（无需 Java 侧变更即可供给）
            scancode_path=req.scancode_path or os.getenv("SCANNER_SCANCODE_PATH", ""),
        )

    def _download_input(self, object_key: str, work_dir: Path) -> Path:
        destination = work_dir / Path(object_key).name
        return self.artifact_store.download_file(object_key, destination)

    def _clone_repo_input(self, req: ScannerTaskCreateRequest, work_dir: Path) -> Path:
        """把代码仓库 clone 到工作目录并作为扫描目标。

        为什么需要：CI/PR 触发时平台上没有上传制品，但扫描结果必须回流平台
        （风险中心/报告/门禁/自动复测才看得到），所以“按仓库扫描”要与手动扫描走
        **完全同一条**流程。地址仍走同一套 SSRF 护栏与凭据注入（见 ``clone_repo``）。

        失败直接抛错：让任务以可读原因失败，绝不能静默去扫一个空目录。
        """
        from opensca_scanner.core.analysis.webhook_handler import clone_repo

        target = work_dir / "repo"
        target.mkdir(parents=True, exist_ok=True)
        if not clone_repo(req.repo_url, req.repo_branch, str(target)):
            raise ValueError(
                f"代码仓库 clone 失败：{req.repo_url}（分支 {req.repo_branch or '默认'}）"
            )
        logger.info("代码仓库已 clone：%s（分支 %s）", req.repo_url, req.repo_branch or "默认")
        return target

    def run_task(self, req: ScannerTaskCreateRequest) -> ScannerTaskResult:
        with tempfile.TemporaryDirectory(prefix="opensca-scan-") as tmpdir:
            work_dir = Path(tmpdir)
            output_dir = work_dir / "output"
            output_dir.mkdir(parents=True, exist_ok=True)

            # 输入来源二选一：代码仓库（CI/PR 触发）或上传制品（平台手动扫描）
            if req.repo_url:
                project_path = self._clone_repo_input(req, work_dir)
            elif req.input_object_key:
                input_file = self._download_input(req.input_object_key, work_dir)
                project_path = input_file
                if input_file.suffix.lower() in {".zip", ".jar", ".war", ".tgz", ".gz", ".tar"}:
                    project_path = self._extract_archive(input_file, work_dir / "project")
            else:
                # 既没有制品也没有仓库：扫出来只会是“0 条”，毫无意义
                raise ValueError("扫描任务缺少输入：input_object_key 与 repo_url 至少提供一个")

            engine = self._build_engine(req, str(output_dir))
            report = engine.run(str(project_path), req.formats, str(output_dir))
            json_renderer = JSONRenderer()
            report_payload = json_renderer.render_to_dict(report)
            result_path = output_dir / "result.json"
            result_path.write_text(
                json.dumps(
                    {
                        "business_task_id": req.business_task_id,
                        "project_id": req.project_id,
                        "project_name": req.project_name,
                        "overall_score": report.overall_score,
                        "overall_level": report.overall_level,
                        "total_components": report.total_components,
                        "total_findings": len(report.all_findings),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            report_json_path = output_dir / "report.json"
            report_json_path.write_text(
                json.dumps(report_payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

            result_object = self.artifact_store.upload_file(
                result_path,
                f"{req.output_prefix.rstrip('/')}/result.json",
                content_type="application/json",
            )
            report_objects = self.artifact_store.upload_directory(
                output_dir,
                req.output_prefix.rstrip("/"),
            )
            report_object_keys = [obj.key for obj in report_objects]

            return ScannerTaskResult(
                status="completed",
                summary={
                    "overall_score": report.overall_score,
                    "overall_level": report.overall_level,
                    "total_components": report.total_components,
                    "total_findings": len(report.all_findings),
                    # 检测器状态随 summary 入库（scan_task.summary_json），给「0 条」提供上下文：
                    # 未启用 / 不可用（带原因与探针证据）/ 已启用但零命中 / 已启用且命中 N 条。
                    "detector_status": report.detector_status,
                    # G-16：评价结论；G-15：合规框架覆盖（随 summary_json 落库，前端/CI 门禁消费）
                    "verdict": report.verdict,
                    "compliance_mapping": report.compliance_mapping,
                },
                result_object_key=result_object.key,
                report_object_keys=report_object_keys,
                local_output_dir=str(output_dir),
            )

    def _extract_archive(self, archive_path: Path, destination_dir: Path) -> Path:
        destination_dir.mkdir(parents=True, exist_ok=True)
        if archive_path.suffix.lower() == ".zip":
            import zipfile

            with zipfile.ZipFile(archive_path) as zf:
                for member in zf.infolist():
                    target = (destination_dir / member.filename).resolve()
                    if not str(target).startswith(str(destination_dir.resolve())):
                        raise ValueError(f"Unsafe zip member path: {member.filename}")
                zf.extractall(destination_dir)
        else:
            try:
                import tarfile

                with tarfile.open(archive_path) as tf:
                    for member in tf.getmembers():
                        target = (destination_dir / member.name).resolve()
                        if not str(target).startswith(str(destination_dir.resolve())):
                            raise ValueError(f"Unsafe tar member path: {member.name}")
                    tf.extractall(destination_dir)
            except tarfile.TarError as exc:
                logger.warning("Archive extraction failed, using raw file: %s", exc)
                return archive_path

        entries = [path for path in destination_dir.iterdir()]
        if len(entries) == 1 and entries[0].is_dir():
            return entries[0]
        return destination_dir
