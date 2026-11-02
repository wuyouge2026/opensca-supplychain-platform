"""Jelly 扫描引擎封装。

通过 subprocess 调用 Jelly CLI 进行 JavaScript/TypeScript 代码的
调用图构建和漏洞暴露分析，解析 matches-file JSON 输出。
"""

import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from opensca_scanner.core.childenv import build_engine_env

logger = logging.getLogger(__name__)

# E-01 实测（扫描 #90）：Jelly 运行失败时 matches 文件为空/非 JSON，
# 原 _parse_matches 直接 json.loads 抛 JSONDecodeError → ERROR 级日志，
# 发现静默丢失且无降级痕迹。改为：空输出视为"无匹配"，坏输出降级登记。
try:
    from opensca_scanner.core import scan_degradations
except ImportError:  # pragma: no cover - 测试环境无包上下文时允许缺失
    scan_degradations = None


DEFAULT_VULNERABILITIES_FILENAME = "jelly-vulnerabilities.json"


def default_vulnerabilities_path() -> str:
    """随包分发的默认 JS/TS 漏洞模式样例路径。

    用 ``runtime_mode.rules_dir()`` 解析，与 ``cn_vuln_db`` / ``malicious_packages`` 同一套优先级：
    ``OPENSCA_RULES_DIR`` → libpack 的 ``platform/`` → 包内 ``rules/``。

    Returns:
        漏洞模式 JSON 的绝对路径（文件不存在时调用方会 warning 并跳过扫描）
    """
    try:
        from opensca_scanner.core.runtime_mode import rules_dir

        rules = rules_dir()
    except ImportError as exc:  # pragma: no cover - 仅在包安装不完整时走到
        rules = str(Path(__file__).resolve().parents[2] / "rules")
        logger.warning("规则目录模块不可用（%s），回落包内 rules：%s", exc, rules)
    # 规则目录里没有时（例如 libpack 的 platform/ 没放这份文件）回落到随包那份，
    # 保证“默认样例一定可用”；同时保留 libpack / 环境变量覆盖能力。
    preferred = os.path.join(rules, DEFAULT_VULNERABILITIES_FILENAME)
    packaged = str(
        Path(__file__).resolve().parents[2] / "rules" / DEFAULT_VULNERABILITIES_FILENAME
    )
    if os.path.isfile(preferred):
        return preferred
    if os.path.isfile(packaged):
        return packaged
    logger.warning("未找到漏洞模式样例：%s / %s", preferred, packaged)
    return packaged


class JellyEngine:
    """Jelly 扫描引擎封装。

    通过 subprocess 调用 Jelly CLI 对 JavaScript/TypeScript 项目进行
    调用图分析和漏洞匹配，返回标准化的发现列表。
    """

    def __init__(
        self,
        jelly_path: str = "jelly",
        vulnerabilities_path: str = "",
        ignore_dependencies: bool = True,
        timeout: int = 300,
    ):
        """初始化 JellyEngine。

        Args:
            jelly_path: Jelly 可执行文件路径
            vulnerabilities_path: 漏洞模式 JSON 文件路径
            ignore_dependencies: 是否忽略依赖分析（更快）
            timeout: CLI 调用超时（秒）
        """
        self.jelly_path = jelly_path
        # 未显式传漏洞模式文件时用随包分发的默认样例：
        # 这样“只设了 jelly_path、没设 --jelly-vulns”也能扫，而不是直接跳过。
        self.vulnerabilities_path = vulnerabilities_path or default_vulnerabilities_path()
        self.vulnerabilities_from_default = not vulnerabilities_path
        self.ignore_dependencies = ignore_dependencies
        self.timeout = timeout

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """执行 Jelly 扫描。

        Args:
            project_path: 待扫描的项目目录或入口文件

        Returns:
            标准化发现列表
        """
        if not self.vulnerabilities_path:
            logger.warning("Jelly 漏洞模式文件未设置，跳过扫描")
            return []

        if not os.path.isfile(self.vulnerabilities_path):
            logger.warning(f"Jelly 漏洞模式文件不存在: {self.vulnerabilities_path}")
            return []

        # 创建临时 matches-file
        fd, matches_path = tempfile.mkstemp(suffix="_jelly_matches.json")
        os.close(fd)

        cmd = self._build_command(project_path, matches_path)

        try:
            logger.info(f"执行 Jelly 扫描: {project_path}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                # A-09：最小环境——引擎崩溃日志不再携带父进程业务凭据
                env=build_engine_env("jelly"),
            )

            if result.returncode not in (0, 1):
                logger.warning(
                    f"Jelly 返回非零退出码: {result.returncode}"
                )
                if result.stderr:
                    logger.warning(f"Jelly stderr: {result.stderr[:500]}")

            # 读取 matches 文件（E-01：空文件是运行失败的常见痕迹，与"不存在"同口径处理）
            if os.path.exists(matches_path):
                with open(matches_path, encoding="utf-8") as f:
                    matches_data = f.read()
                findings = self._parse_matches(matches_data)
            else:
                logger.warning("Jelly matches 文件不存在")
                findings = []

            return findings

        except FileNotFoundError:
            logger.error(f"Jelly 可执行文件未找到: {self.jelly_path}")
            raise
        except subprocess.TimeoutExpired:
            logger.error(f"Jelly 扫描超时（{self.timeout}秒）")
            raise
        except Exception as e:
            logger.error(f"Jelly 扫描失败: {e}")
            raise
        finally:
            try:
                if os.path.exists(matches_path):
                    os.unlink(matches_path)
            except OSError as e:
                logger.warning(f"清理临时文件失败: {e}")

    def _build_command(self, project_path: str, matches_path: str) -> list[str]:
        """构建 Jelly 命令。

        Args:
            project_path: 项目路径
            matches_path: 匹配结果输出路径

        Returns:
            命令参数列表
        """
        cmd = [self.jelly_path]
        cmd.extend(["--vulnerabilities", self.vulnerabilities_path])
        cmd.extend(["--matches-file", matches_path])
        cmd.extend(["--timeout", str(self.timeout)])

        if self.ignore_dependencies:
            cmd.append("--ignore-dependencies")

        # Jelly 把入口文件/目录作为位置参数
        cmd.append(project_path)

        return cmd

    def _parse_matches(self, matches_data: str) -> list[dict[str, Any]]:
        """解析 Jelly matches-file JSON 输出。

        Args:
            matches_data: matches-file JSON 字符串

        Returns:
            标准化发现列表
        """
        findings = []
        stripped = (matches_data or "").strip()
        if not stripped:
            # E-01：空输出通常是 Jelly 进程失败/超时后的痕迹，属"无结果"而非坏数据；
            # 记 warning + 降级登记（可观测），不再抛 ERROR
            logger.warning("Jelly matches 输出为空（进程可能未正常完成），按无匹配处理")
            if scan_degradations is not None:
                scan_degradations.record(
                    "jelly",
                    "Jelly 调用图分析无输出（进程未正常完成），本次 JS/TS 暴露分析结果缺失",
                    "matches-file empty",
                    "warning",
                )
            return findings

        try:
            matches = json.loads(stripped)
        except json.JSONDecodeError as e:
            logger.error(f"解析 Jelly matches JSON 失败: {e}")
            if scan_degradations is not None:
                scan_degradations.record(
                    "jelly",
                    "Jelly 输出无法解析为 JSON，本次 JS/TS 暴露分析结果缺失",
                    f"{e}; head={stripped[:120]!r}",
                    "warning",
                )
            return findings

        if not isinstance(matches, dict):
            logger.warning("Jelly matches 格式异常，应为 dict")
            return findings

        for vuln_id, locations in matches.items():
            if not locations:
                continue

            # 判断是否为 CVE
            is_cve = vuln_id.startswith("CVE-")

            # 从第一个位置提取文件名作为包名
            first_loc = locations[0] if locations else ""
            file_name = first_loc.split(":")[0] if first_loc else ""

            finding = {
                "id": vuln_id,
                "title": f"Jelly: {vuln_id}",
                "description": (
                    f"Jelly 在 {len(locations)} 个位置检测到 {vuln_id} 匹配"
                    if is_cve
                    else f"Jelly 检测到 {vuln_id} 模式匹配，共 {len(locations)} 处"
                ),
                "severity": "high" if is_cve else "medium",
                "cvss_score": 7.0 if is_cve else 5.0,
                "vuln_id": vuln_id,
                "locations": locations,
                "match_count": len(locations),
                "file_name": file_name,
                "source": "jelly",
            }
            findings.append(finding)

        return findings

    def is_available(self) -> bool:
        """检查 Jelly CLI 是否可用。"""
        try:
            result = subprocess.run(
                [self.jelly_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                env=build_engine_env("jelly"),
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 Jelly 扫描结果（用于测试/演示）。"""
        return [
            {
                "id": "CVE-2024-0001",
                "title": "Jelly: CVE-2024-0001",
                "description": "Jelly 在 2 个位置检测到 CVE-2024-0001 匹配",
                "severity": "high",
                "cvss_score": 7.0,
                "vuln_id": "CVE-2024-0001",
                "locations": [
                    "src/app.js:15:5:15:40",
                    "src/utils.js:42:10:42:25",
                ],
                "match_count": 2,
                "file_name": "src/app.js",
                "source": "jelly",
            },
            {
                "id": "GHSA-xxxx-xxxx-xxxx",
                "title": "Jelly: GHSA-xxxx-xxxx-xxxx",
                "description": "Jelly 检测到 GHSA-xxxx-xxxx-xxxx 模式匹配，共 1 处",
                "severity": "medium",
                "cvss_score": 5.0,
                "vuln_id": "GHSA-xxxx-xxxx-xxxx",
                "locations": [
                    "src/router.js:100:1:100:50",
                ],
                "match_count": 1,
                "file_name": "src/router.js",
                "source": "jelly",
            },
        ]
