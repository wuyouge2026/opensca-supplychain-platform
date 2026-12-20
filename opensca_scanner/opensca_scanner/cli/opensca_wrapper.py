"""OpenSCA CLI 调用封装。

使用 subprocess 调用 OpenSCA Go 二进制，获取依赖扫描和漏洞匹配的 JSON 输出。
"""

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from opensca_scanner.core import scan_degradations

logger = logging.getLogger(__name__)

# 真 OpenSCA CLI 是几十 MB 的 Go 二进制；仓库里 docker/cli/opensca-cli 只是个说明性 shim（几 KB）。
# 小于该阈值一律当“占位/未接入”处理，而不是把 shim 当真 CLI 去跑（跑了也只会失败回退到 demo）。
_MIN_REAL_CLI_BYTES = 1024 * 1024


class OpenSCAWrapper:
    """OpenSCA CLI 调用封装。

    管理 OpenSCA 二进制执行、参数构建和输出解析。
    支持 mock 模式用于开发和测试环境。
    """

    def __init__(
        self,
        cli_path: str,
        config_path: str = "",
        timeout: int = 300,
        mock: bool = False,
        db_demo_path: str = "",
    ):
        """初始化 OpenSCAWrapper。

        Args:
            cli_path: OpenSCA CLI 可执行文件路径
            config_path: OpenSCA 原生配置文件路径
            timeout: CLI 调用超时时间（秒）
            mock: 是否使用 mock 模式（不使用真实 CLI）
            db_demo_path: mock 模式下使用的 demo 数据路径
        """
        self.cli_path = cli_path
        self.config_path = config_path
        self.timeout = timeout
        self.mock = mock
        self.db_demo_path = db_demo_path

    def scan(self, project_path: str) -> dict[str, Any]:
        """调用 OpenSCA CLI 扫描项目依赖。

        使用 subprocess.run() 执行 CLI，返回原始 JSON 输出。
        如果 CLI 调用失败或处于 mock 模式，回退到 demo 数据。

        Args:
            project_path: 待扫描的项目路径

        Returns:
            CLI 输出的原始 JSON 字典

        Raises:
            subprocess.TimeoutExpired: CLI 调用超时
        """
        if self.mock:
            logger.info("Mock 模式：使用 demo 数据模拟 CLI 输出")
            # 不再静默：核心 SCA 走 demo 数据时必须显式登记降级，随 summary/报告出给用户
            scan_degradations.record(
                "opensca",
                "核心 SCA 引擎未接入真实 CLI，本次组件/漏洞结果由 demo 数据模拟",
                f"mock=true cli_path={self.cli_path or '(empty)'}",
                "error",
            )
            return self._load_mock_data()

        cli_path = Path(self.cli_path or os.environ.get("OPEN_SCA_CLI_PATH", "") or os.environ.get("OPENSCA_CLI_PATH", ""))
        if not cli_path.exists():
            logger.warning(
                f"CLI 二进制不存在: {self.cli_path}，回退到 mock 模式"
            )
            scan_degradations.record(
                "opensca",
                "核心 SCA CLI 不存在，已回退到 demo 数据；请配置 OPEN_SCA_CLI_PATH 或放入真实二进制",
                f"cli_path={self.cli_path or '(empty)'}",
                "error",
            )
            return self._load_mock_data()

        # 占位 shim 不能被当成真 CLI（否则会先跑失败再静默回退，根因被掩盖）
        try:
            if cli_path.is_file() and cli_path.stat().st_size < _MIN_REAL_CLI_BYTES:
                logger.warning("CLI 文件过小（%d B），疑似占位 shim: %s", cli_path.stat().st_size, cli_path)
                scan_degradations.record(
                    "opensca",
                    "核心 SCA CLI 为占位文件（非真实二进制），本次结果由 demo 数据模拟",
                    f"cli_path={cli_path} size={cli_path.stat().st_size}",
                    "error",
                )
                return self._load_mock_data()
        except OSError as exc:
            logger.warning("检查 CLI 文件失败: %s", exc)

        # 每次扫描使用独立临时目录与绝对输出路径：固定相对 output.json 会让并发任务
        # 互相覆盖，或在 CLI 失败时读到上一次扫描的陈旧结果（组件/漏洞错挂）。
        output_dir = tempfile.mkdtemp(prefix="opensca-cli-")
        output_path = Path(output_dir) / "output.json"
        cmd = self._build_command(project_path, output_path)
        logger.info(f"执行 CLI 命令: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            if result.returncode != 0:
                logger.warning(
                    f"CLI 返回非零退出码: {result.returncode}"
                )
                if result.stderr:
                    logger.warning(f"CLI stderr: {result.stderr}")

            # 尝试解析 stdout 为 JSON。
            # E-03 实测（扫描 #90）：OpenSCA CLI v3 会把 banner/logo 写进 stdout、
            # 真正的 JSON 走 -out 指定的 output.json —— 每次扫描都刷
            # "stdout 不是有效 JSON" 警告。修复：先取首个 { 起始的 JSON 子串
            # （兼容 stdout 混写 banner + JSON 的形态），仍失败则 debug 级
            # 记录后走 output.json 主通道，不再刷无意义的 warning。
            if result.stdout:
                stdout_text = result.stdout
                brace_pos = stdout_text.find("{")
                candidates = [stdout_text, stdout_text[brace_pos:]] if brace_pos >= 0 else [stdout_text]
                for candidate in candidates:
                    try:
                        parsed, _ = json.JSONDecoder().raw_decode(candidate)
                        if isinstance(parsed, dict):
                            return parsed
                    except (json.JSONDecodeError, ValueError):
                        continue
                logger.debug("stdout 非 JSON（CLI banner/logo），转 output.json 主通道")

            # 检查本任务专属的输出文件（不读工作目录里可能陈旧的 output.json）
            if output_path.exists():
                with open(output_path, encoding="utf-8") as f:
                    return json.loads(f.read())

            logger.warning(
                "CLI 未返回有效 JSON 输出，回退到 mock 模式"
            )
            # 失败不能伪装成“干净结果”：登记降级（含退出码），报告/复测门禁据此不判 FIXED。
            scan_degradations.record(
                "opensca",
                "核心 SCA CLI 未返回有效 JSON，已回退到 demo 数据（扫描结果不可信）",
                f"cli_path={cli_path} returncode={result.returncode}",
                "error",
            )
            return self._load_mock_data()

        except subprocess.TimeoutExpired:
            logger.error(f"CLI 调用超时（{self.timeout}秒）")
            raise
        except (FileNotFoundError, OSError) as exc:
            logger.warning(
                "CLI 无法执行: %s，回退到 mock 模式",
                exc,
            )
            scan_degradations.record(
                "opensca",
                "核心 SCA CLI 无法执行，已回退到 demo 数据",
                f"cli_path={cli_path} error={exc}",
                "error",
            )
            return self._load_mock_data()
        finally:
            shutil.rmtree(output_dir, ignore_errors=True)

    def can_execute_cli(self) -> bool:
        """Return whether the configured CLI can run in the current container."""
        cli_path = Path(self.cli_path)
        return bool(self.cli_path) and cli_path.exists() and os.access(cli_path, os.X_OK)

    def generate_sbom(self, project_path: str) -> dict[str, Any]:
        """生成 SBOM（调用 CLI 的 SBOM 功能）。

        Args:
            project_path: 项目路径

        Returns:
            SBOM JSON 字典
        """
        logger.info(f"生成 SBOM: {project_path}")
        # 当前阶段暂未实现独立 SBOM 生成
        # 复用 scan 结果中的组件列表
        return self.scan(project_path)

    def _build_command(self, project_path: str, output_path: Path | str | None = None) -> list[str]:
        """构建 CLI 调用命令。

        Args:
            project_path: 项目路径
            output_path: 本次扫描专属的 JSON 输出路径；缺省为相对 output.json（仅为兼容旧调用方）

        Returns:
            命令参数列表
        """
        cmd = [str(Path(self.cli_path).resolve())]

        # 添加路径参数
        cmd.extend(["-path", project_path])

        # 添加配置文件路径
        if self.config_path:
            cmd.extend(["-config", str(Path(self.config_path).resolve())])

        # 添加输出路径（scan() 总是传绝对路径，避免跨任务共享 output.json）
        cmd.extend(["-out", str(output_path) if output_path is not None else "output.json"])

        return cmd

    def _load_mock_data(self) -> dict[str, Any]:
        """加载 mock 数据。

        从 db_demo_path 加载 demo JSON 数据，构造模拟 CLI 输出格式。

        Returns:
            模拟的 CLI 输出 JSON 字典
        """
        if self.db_demo_path:
            demo_path = Path(self.db_demo_path)
            if demo_path.exists():
                with open(demo_path, encoding="utf-8") as f:
                    demo_data = json.load(f)
                return self._convert_demo_to_output(demo_data)

        # 返回空结果
        return {
            "info": {
                "tool": "opensca-cli",
                "version": "mock",
                "time": "",
            },
            "depends": [],
        }

    def _convert_demo_to_output(
        self, demo_data: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """将 demo 漏洞数据转换为模拟的 CLI 输出格式。

        Args:
            demo_data: db-demo.json 数据列表

        Returns:
            模拟 CLI 输出字典
        """
        from datetime import datetime

        depends: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        for entry in demo_data:
            product = entry.get("product", "")
            version = entry.get("version", "")
            vendor = entry.get("vendor", "")
            language = entry.get("language", "")
            vuln_name = entry.get("name", "")
            vuln_id = entry.get("id", "")

            component_key = (vendor, product)
            if component_key not in seen:
                seen.add(component_key)
                depends.append({
                    "name": product,
                    "vendor": vendor,
                    "version": "0.0.0",
                    "language": language or "",
                    "path": [],
                    "licenses": [],
                    "vulnerabilities": [],
                })

            vuln = {
                "id": vuln_id,
                "cve_id": entry.get("cve_id", ""),
                "cnnvd_id": entry.get("cnnvd_id", ""),
                "cnvd_id": entry.get("cnvd_id", ""),
                "name": vuln_name,
                "description": entry.get("description", ""),
                "suggestion": entry.get("suggestion", ""),
                "attack_type": entry.get("attack_type", ""),
                "release_date": entry.get("release_date", ""),
                "security_level_id": entry.get("security_level_id", 0),
                "exploit_level_id": entry.get("exploit_level_id", 0),
                "version": version,
            }

            if depends:
                depends[-1]["vulnerabilities"].append(vuln)

        return {
            "info": {
                "tool": "opensca-cli",
                "version": "v3.0.11",
                "time": datetime.now().isoformat(),
            },
            "depends": depends,
        }
