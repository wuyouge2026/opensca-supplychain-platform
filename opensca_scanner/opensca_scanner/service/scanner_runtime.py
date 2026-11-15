"""Runtime helpers for scanner tasks."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from collections.abc import Callable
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
            vex_document=req.vex_document,
            enable_misconfig_check=req.enable_misconfig_check,
        )

    def _download_input(self, object_key: str, work_dir: Path) -> Path:
        destination = work_dir / Path(object_key).name
        return self.artifact_store.download_file(object_key, destination)

    #: 需要先解包再扫的制品后缀
    _ARCHIVE_SUFFIXES = frozenset({".zip", ".jar", ".war", ".tgz", ".gz", ".tar"})

    def _clone_repo_input(self, req: ScannerTaskCreateRequest, work_dir: Path) -> Path:
        """按仓库扫描：clone 到 ``<work_dir>/repo`` 并作为扫描目标。

        为什么需要（docs/decisions 决定 6）：CI/PR 触发的扫描若只落在扫描器内部存储、
        不回调平台，findings 就进不了平台库，"升级 PR → 自动复测"闭环断掉。让平台能
        直接下发"按仓库扫描"，与手动扫描走同一条流程。

        凭据：不在请求里传 token（避免凭据进任务表/日志），由 ``clone_repo`` 回落到
        ``OPENSCA_SCM_TOKEN`` / ``OPENSCA_SCM_USERNAME`` 环境变量。

        Args:
            req: 任务请求（需含 ``repo_url``；``repo_branch`` 可空）
            work_dir: 本任务工作目录

        Returns:
            clone 后的项目目录

        Raises:
            ValueError: clone 失败（地址不可达/凭据缺失/分支不存在）
        """
        from opensca_scanner.core.analysis import webhook_handler

        target_dir = Path(work_dir) / "repo"
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        branch = (req.repo_branch or "").strip()

        ok = webhook_handler.clone_repo(req.repo_url, branch, str(target_dir))
        if not ok:
            raise ValueError(
                f"仓库 clone 失败：{req.repo_url}（分支 {branch or '默认'}）。"
                "请检查地址可达性、内网仓库是否在 OPENSCA_ALLOWED_OUTBOUND_HOSTS 放行、"
                "凭据（OPENSCA_SCM_TOKEN）与分支是否存在。"
            )
        logger.info("按仓库扫描：已 clone %s（分支 %s）", req.repo_url, branch or "默认")
        return target_dir

    def _resolve_project_input(self, req: ScannerTaskCreateRequest, work_dir: Path) -> Path:
        """决定本次扫描目标：仓库 clone 优先，其次上传制品。

        两个来源都为空时**报错而不是扫空目录**——空目录会产出"0 条发现"，
        在界面上和"很干净"完全一样，是最难从现象反推的一类误判。

        Args:
            req: 任务请求
            work_dir: 本任务工作目录

        Returns:
            扫描目标路径（目录或制品文件）

        Raises:
            ValueError: 缺少输入
        """
        if (req.repo_url or "").strip():
            return self._clone_repo_input(req, work_dir)

        if (req.input_object_key or "").strip():
            input_file = self._download_input(req.input_object_key, work_dir)
            if input_file.suffix.lower() in self._ARCHIVE_SUFFIXES:
                return self._extract_archive(input_file, work_dir / "project")
            return input_file

        raise ValueError(
            "缺少输入：repo_url 与 input_object_key 都为空——拒绝扫描空目录"
            '（空目录产出的"0 条"会被误读成"很干净"）'
        )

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
            output_dir = work_dir / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            # 输入二选一：仓库 clone / 上传制品；都为空则明确报错（见 _resolve_project_input）
            project_path = self._resolve_project_input(req, work_dir)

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
