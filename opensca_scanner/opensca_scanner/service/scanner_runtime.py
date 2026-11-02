"""Runtime helpers for scanner tasks."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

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
        )

    def _download_input(self, object_key: str, work_dir: Path) -> Path:
        destination = work_dir / Path(object_key).name
        return self.artifact_store.download_file(object_key, destination)

    def run_task(
        self,
        req: ScannerTaskCreateRequest,
        progress_callback: Callable[[int, str], None] | None = None,
    ) -> ScannerTaskResult:
        """执行扫描任务。

        Args:
            req: 任务创建请求
            progress_callback: 可选阶段进度回调（percent 0-100, message），
                由调用方决定落地方式（如写任务注册表并上报）；异常不影响扫描。
        """
        with tempfile.TemporaryDirectory(prefix="opensca-scan-") as tmpdir:
            work_dir = Path(tmpdir)
            input_file = self._download_input(req.input_object_key, work_dir)
            project_path = input_file
            output_dir = work_dir / "output"
            output_dir.mkdir(parents=True, exist_ok=True)

            if input_file.suffix.lower() in {".zip", ".jar", ".war", ".tgz", ".gz", ".tar"}:
                project_path = self._extract_archive(input_file, work_dir / "project")

            engine = self._build_engine(req, str(output_dir))
            report = engine.run(
                str(project_path), req.formats, str(output_dir),
                progress_callback=progress_callback,
            )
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