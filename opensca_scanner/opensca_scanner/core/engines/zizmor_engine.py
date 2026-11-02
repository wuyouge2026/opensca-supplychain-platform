"""CI/CD 工作流安全检测引擎（zizmor）。

为什么需要这个引擎：平台此前只能"被 CI 事件触发"（`core/analysis/webhook_handler.py`），
却不检查 workflow 文件本身。``.github/workflows/*.yml`` 里的高危写法
（``pull_request_target`` + 检出 PR 代码、未固定版本的 action、``${{ }}`` 注入、
权限过宽的 ``GITHUB_TOKEN``）在评审里几乎必问，而现有 SAST 规则集不覆盖这块。

设计约束（对齐 secret_engine 的既有做法）：
1. 外部二进制，**不可用即跳过并告警**，绝不阻断整体扫描；
2. 项目里没有 workflow 目录 → 返回空列表，不算失败；
3. zizmor 规则内置在二进制内，离线无需下载规则库，直接 ``--offline`` 运行；
4. 输出统一是 SARIF，交给 ``core/aggregator/sarif_reader.py`` 解析（不在本模块里手写字段映射）。
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess

from opensca_scanner.core.childenv import build_engine_env
from pathlib import Path
from typing import Any

from opensca_scanner.core.aggregator.sarif_reader import parse_sarif

logger = logging.getLogger(__name__)

DEFAULT_BINARY = "zizmor"
DEFAULT_TIMEOUT = 300
#: 工作流目录（相对项目根）
WORKFLOW_DIR = Path(".github") / "workflows"


class ZizmorEngine:
    """GitHub Actions 工作流安全检测（外部二进制 + SARIF 输出）。"""

    def __init__(self, zizmor_path: str = "", timeout: int = DEFAULT_TIMEOUT):
        """
        Args:
            zizmor_path: zizmor 可执行文件路径；留空则从 PATH 查找
            timeout: 单次执行超时（秒）
        """
        self.zizmor_path = (zizmor_path or DEFAULT_BINARY).strip()
        self.timeout = timeout
        self._binary: str | None = None

    # ── 可用性 ────────────────────────────────────────────

    def _resolve_binary(self) -> str:
        """解析可执行文件：显式路径优先，否则查 PATH。结果缓存。"""
        if self._binary is None:
            candidate = self.zizmor_path
            if Path(candidate).is_file():
                self._binary = candidate
            else:
                self._binary = shutil.which(candidate) or ""
        return self._binary

    def is_available(self) -> bool:
        return bool(self._resolve_binary())

    # ── 目标识别 ──────────────────────────────────────────

    def workflow_targets(self, project_path: str) -> list[str]:
        """返回待分析的工作流目录；没有 workflow 文件时返回空列表。"""
        base = Path(project_path)
        if base.is_file():
            return []
        workflows = base / WORKFLOW_DIR
        if not workflows.is_dir():
            return []
        if not any(workflows.glob("*.y*ml")):
            return []
        return [str(workflows)]

    # ── 扫描 ──────────────────────────────────────────────

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """扫描项目内的 workflow 文件，返回 Finding 字段列表。"""
        targets = self.workflow_targets(project_path)
        if not targets:
            logger.debug("未发现 .github/workflows，跳过 CI/CD 工作流检测")
            return []

        binary = self._resolve_binary()
        if not binary:
            logger.warning(
                "未找到 zizmor 可执行文件，跳过 CI/CD 工作流检测（可设置 --zizmor-path 或把 zizmor 加入 PATH）"
            )
            return []

        project_root = Path(project_path)
        findings: list[dict[str, Any]] = []
        for target in targets:
            sarif_text = self._run(binary, target)
            if not sarif_text.strip():
                continue
            try:
                sarif = json.loads(sarif_text)
            except json.JSONDecodeError as exc:
                logger.warning("zizmor 输出不是合法 JSON，已跳过：%s", exc)
                continue
            parsed = parse_sarif(sarif, source="zizmor", category="cicd")
            for item in parsed:
                item["file_path"] = self._resolve_report_path(
                    str(item.get("file_path") or ""), project_root, Path(target)
                )
            findings.extend(parsed)
        if findings:
            logger.info("CI/CD 工作流检测完成: %d 个发现", len(findings))
        return findings

    def _run(self, binary: str, target: str) -> str:
        """执行 zizmor 并返回 SARIF 文本；失败只告警不抛异常。"""
        cmd = [binary, "--offline", "--format", "sarif", target]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                # A-09：最小环境——引擎崩溃日志不再携带父进程业务凭据
                env=build_engine_env("zizmor"),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("zizmor 执行失败: %s", exc)
            return ""

        stdout = proc.stdout or ""
        if proc.returncode != 0 and not stdout.strip():
            # 有发现时 zizmor 也会返回非 0，因此只有"非 0 且无输出"才算真失败
            logger.warning(
                "zizmor 返回码 %s 且无输出: %s",
                proc.returncode,
                (proc.stderr or "").strip()[:500],
            )
            return ""
        return stdout

    @staticmethod
    def _resolve_report_path(uri: str, project_root: Path, target: Path) -> str:
        """把 SARIF 里的相对 uri 还原成文件路径。

        为什么需要这一步：zizmor 的 ``artifactLocation.uri`` 有两种形态——
        相对仓库根（``.github/workflows/ci.yml``）或相对它自己的扫描目标（``ci.yml``）。
        两者都实测出现过，因此按前缀判断基准目录，避免拼出
        ``<workflows>/.github/workflows/ci.yml`` 这种畸形路径。
        """
        if not uri:
            return ""
        path = Path(uri)
        if path.is_absolute():
            return str(path)
        looks_root_relative = uri.replace("\\", "/").startswith(".github/")
        base = project_root if looks_root_relative else target
        return str(base / path)
