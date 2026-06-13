"""批量扫描器。

支持从文件读取多个项目路径，逐个扫描，并生成合并报告概要。
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from opensca_scanner.cli.scan_engine import ScanEngine

logger = logging.getLogger(__name__)


class BatchScanner:
    """批量扫描器。

    接收项目列表文件，逐个执行扫描流程，
    将各项目结果汇总为合并报告。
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
        enable_ai: bool = False,
        ai_model_path: str = "",
        ai_threshold: float = 0.8,
        custom_rules_path: str = "",
        cn_vuln_db: str = "",
        report_template: str = "default",
    ):
        """初始化批量扫描器。

        Args:
            cli_path: OpenSCA CLI 二进制路径
            mock: 是否使用 mock 模式
            db_demo_path: mock 模式下使用的 demo 数据路径
            config_path: 配置文件路径（可选）
            enable_cn_vuln: 启用 CN 漏洞检测
            enable_malicious: 启用恶意包检测
            enable_source_risk: 启用来源风险检测
            enable_version_policy: 启用版本策略检测
            enable_license_check: 启用许可证检测
            enable_ai: 启用 AI 分析
            ai_model_path: AI 模型路径
            ai_threshold: AI 检测阈值
            custom_rules_path: 自定义规则目录路径
            cn_vuln_db: 国内漏洞库 SQLite 数据库路径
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
        self.enable_ai = enable_ai
        self.ai_model_path = ai_model_path
        self.ai_threshold = ai_threshold
        self.custom_rules_path = custom_rules_path
        self.cn_vuln_db = cn_vuln_db
        self.report_template = report_template

    def scan_all(
        self,
        project_paths: list[str],
        output_dir: str,
        formats: list[str] | None = None,
    ) -> dict[str, Any]:
        """批量扫描所有项目。

        Args:
            project_paths: 项目路径列表
            output_dir: 输出目录
            formats: 输出格式列表

        Returns:
            合并报告摘要
            {
                "batch_scan": {...},
                "projects": [...]
            }
        """
        if formats is None:
            formats = ["json"]

        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        results: list[dict[str, Any]] = []
        total_components = 0
        total_findings = 0
        total_score = 0.0
        success_count = 0
        fail_count = 0

        for project_path in project_paths:
            project_path = project_path.strip()
            if not project_path:
                continue

            logger.info(f"批量扫描项目: {project_path}")
            project_out = str(output_path / Path(project_path).name)

            try:
                engine = ScanEngine(
                    cli_path=self.cli_path,
                    mock=self.mock,
                    db_demo_path=self.db_demo_path,
                    config_path=self.config_path,
                    enable_cn_vuln=self.enable_cn_vuln,
                    enable_malicious=self.enable_malicious,
                    enable_source_risk=self.enable_source_risk,
                    enable_version_policy=self.enable_version_policy,
                    enable_license_check=self.enable_license_check,
                    enable_ai=self.enable_ai,
                    ai_model_path=self.ai_model_path,
                    ai_threshold=self.ai_threshold,
                    custom_rules_path=self.custom_rules_path,
                    cn_vuln_db=self.cn_vuln_db,
                    report_template=self.report_template,
                )

                report = engine.run(project_path, formats, project_out)

                result = {
                    "project_path": project_path,
                    "project_name": report.project_name,
                    "status": "success",
                    "overall_score": report.overall_score,
                    "overall_level": report.overall_level,
                    "total_components": report.total_components,
                    "total_findings": len(report.all_findings),
                    "report_dir": project_out,
                }
                results.append(result)
                total_components += report.total_components
                total_findings += len(report.all_findings)
                total_score += report.overall_score
                success_count += 1

            except Exception as e:
                logger.error(f"批量扫描失败 [{project_path}]: {e}")
                results.append({
                    "project_path": project_path,
                    "status": "failed",
                    "error": str(e),
                })
                fail_count += 1

        # 计算平均分
        avg_score = total_score / success_count if success_count > 0 else 0.0

        # 保存合并报告
        summary = {
            "batch_scan": {
                "scan_time": datetime.now().isoformat(),
                "total_projects": len(project_paths),
                "success_count": success_count,
                "fail_count": fail_count,
                "total_components": total_components,
                "total_findings": total_findings,
                "average_score": round(avg_score, 2),
            },
            "projects": results,
        }

        summary_path = output_path / "batch_summary.json"
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)
        logger.info(f"批量扫描汇总报告: {summary_path}")

        return summary

    @staticmethod
    def load_project_list(file_path: str) -> list[str]:
        """从文件加载项目列表。

        支持：
        - 文本文件（每行一个路径）
        - JSON 文件（项目路径数组）

        Args:
            file_path: 项目列表文件路径

        Returns:
            项目路径列表

        Raises:
            FileNotFoundError: 文件不存在
            ValueError: 文件格式无法解析
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"项目列表文件不存在: {file_path}")

        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if not content:
            return []

        # 尝试 JSON 格式（仅当内容可能是 JSON 数组时）
        if content.startswith("[") and content.endswith("]"):
            try:
                data = json.loads(content)
                if isinstance(data, list):
                    return [str(p) for p in data]
                raise ValueError("JSON 文件应为数组格式")
            except json.JSONDecodeError:
                pass  # 不是有效 JSON，回退到文本模式

        # 文本格式（每行一个路径）
        return [line.strip() for line in content.split("\n") if line.strip()]
