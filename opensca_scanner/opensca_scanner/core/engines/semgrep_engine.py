"""Semgrep 扫描引擎封装。

调用 semgrep CLI 进行代码静态分析，解析 `semgrep scan --json` 输出为结构化发现数据。
"""

import json
import logging
import subprocess
from typing import Any

logger = logging.getLogger(__name__)


class SemgrepEngine:
    """Semgrep 扫描引擎封装。

    通过 subprocess 调用 semgrep CLI 对项目目录进行代码静态分析，
    返回标准化的代码质量/安全发现列表。

    使用方式：
        engine = SemgrepEngine(semgrep_path="/usr/local/bin/semgrep")
        findings = engine.scan("/path/to/project")
    """

    def __init__(
        self,
        semgrep_path: str = "semgrep",
        config: str = "auto",
        timeout: int = 300,
        max_memory: int = 0,
        severity: str = "ERROR,WARNING,INFO",
    ):
        """初始化 SemgrepEngine。

        Args:
            semgrep_path: semgrep 可执行文件路径
            config: "auto"=内置规则，或规则目录/文件路径
            timeout: CLI 调用超时（秒）
            max_memory: 最大内存限制，0=不限，否则以 MB 为单位
            severity: 要筛选的严重级别，逗号分隔
        """
        self.semgrep_path = semgrep_path
        self.config = config
        self.timeout = timeout
        self.max_memory = max_memory
        self.severity = severity

    def scan(self, project_path: str) -> list[dict[str, Any]]:
        """执行 semgrep scan --json 扫描。

        Args:
            project_path: 待扫描的项目目录路径

        Returns:
            解析后的发现列表，每项包含：
            - id: 规则 ID（check_id）
            - title: 规则名（前 80 字符）
            - description: 发现描述（extra.message）
            - severity: high/medium/low/info
            - category: code_quality/security/...
            - file_path: 文件路径
            - start_line: 起始行号
            - end_line: 结束行号
            - code_snippet: 代码片段
            - fix: 修复建议
            - cve: CVE 编号（如果有）
            - source: "semgrep"
            - references: 参考链接列表
        """
        cmd = self._build_command(project_path)

        try:
            logger.info(f"执行 Semgrep 扫描: {project_path}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            if result.returncode != 0:
                logger.warning(
                    f"Semgrep 返回非零退出码: {result.returncode}"
                )
                if result.stderr:
                    logger.warning(f"Semgrep stderr: {result.stderr}")

            if result.stdout:
                return self._parse_output(result.stdout)
            logger.warning("Semgrep 无输出")
            return []

        except FileNotFoundError:
            logger.error(
                f"Semgrep 可执行文件未找到: {self.semgrep_path}"
            )
            raise
        except subprocess.TimeoutExpired:
            logger.error(f"Semgrep 扫描超时（{self.timeout}秒）")
            raise
        except Exception as e:
            logger.error(f"Semgrep 扫描失败: {e}")
            raise

    def _build_command(self, project_path: str) -> list[str]:
        """构建 semgrep scan 命令。

        Args:
            project_path: 项目路径

        Returns:
            命令参数列表
        """
        cmd = [self.semgrep_path, "scan", "--json"]

        # 严重级别筛选
        # semgrep 的 --severity 只接受单个值（INFO/WARNING/ERROR），逗号串会直接报错退出；
        # 历史上这里传的是 "ERROR,WARNING,INFO" 整串，导致 SAST 一直 0 结果，因此逐个展开
        if self.severity:
            for level in [s.strip() for s in str(self.severity).split(",") if s.strip()]:
                cmd.extend(["--severity", level])

        # 不忽略 .gitignore 中的文件
        cmd.append("--no-git-ignore")

        # 保持原始 rule ID 不变
        cmd.append("--no-rewrite-rule-ids")

        # 规则配置
        if self.config and self.config != "auto":
            cmd.extend(["--config", self.config])

        # 最大内存限制
        if self.max_memory > 0:
            cmd.extend(["--max-memory", str(self.max_memory)])

        # 目标路径
        cmd.append(project_path)

        return cmd

    def _parse_output(self, stdout: str) -> list[dict[str, Any]]:
        """解析 Semgrep JSON 输出。

        Args:
            stdout: semgrep CLI 的 stdout 输出

        Returns:
            标准化发现列表
        """
        findings: list[dict[str, Any]] = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as e:
            logger.error(f"解析 Semgrep JSON 输出失败: {e}")
            return findings

        for result in data.get("results", []):
            check_id = result.get("check_id", "")
            path = result.get("path", "")
            start = result.get("start", {})
            end = result.get("end", {})
            extra = result.get("extra", {})

            message = extra.get("message", "")
            severity = extra.get("severity", "INFO")
            metadata = extra.get("metadata", {}) or {}
            lines = extra.get("lines", "")
            fixed_lines = extra.get("fixed_lines", [])

            # 从 metadata 中提取 CVE、references、fix
            cve = metadata.get("cve", "")
            references = metadata.get("references", [])
            fix_meta = metadata.get("fix", "")

            # 修复建议优先级：metadata.fix > fixed_lines
            fix = fix_meta or ("\n".join(fixed_lines) if fixed_lines else "")

            # 从 check_id 推断分类（按约定前缀）
            category = self._infer_category(check_id)

            # 生成标题（取消息前 80 字符或规则 ID）
            title = (message[:80] if message else check_id)

            finding = {
                "id": check_id,
                "title": title,
                "description": message,
                "severity": self._normalize_severity(severity),
                "category": category,
                "file_path": path,
                "start_line": start.get("line", 0),
                "end_line": end.get("line", 0),
                "code_snippet": lines,
                "fix": fix,
                "cve": cve,
                "source": "semgrep",
                "references": references,
            }
            findings.append(finding)

        return findings

    def _infer_category(self, check_id: str) -> str:
        """从 check_id 推断发现分类。

        Args:
            check_id: Semgrep 规则 ID

        Returns:
            分类名：security / code_quality / 等
        """
        check_lower = check_id.lower()
        if ".security." in check_lower:
            return "security"
        if ".bugfix." in check_lower or ".bug-safety." in check_lower:
            return "bug"
        if ".performance." in check_lower:
            return "performance"
        if ".best-practice." in check_lower:
            return "best_practice"
        if ".maintainability." in check_lower:
            return "maintainability"
        return "code_quality"

    def _normalize_severity(self, severity: str) -> str:
        """标准化严重级别。

        Semgrep 严重级别：ERROR / WARNING / INFO
        映射为：high / medium / info

        Args:
            severity: Semgrep 输出的严重级别

        Returns:
            标准化后的级别
        """
        mapping = {
            "ERROR": "high",
            "WARNING": "medium",
            "INFO": "info",
        }
        return mapping.get(severity.upper(), severity.lower())

    def is_available(self) -> bool:
        """检查 semgrep CLI 是否可用。

        Returns:
            True 如果 semgrep 可执行
        """
        try:
            result = subprocess.run(
                [self.semgrep_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 Semgrep 扫描结果（用于测试/演示）。

        Returns:
            模拟的发现列表
        """
        return [
            {
                "id": "python.lang.security.audit.audit-eval-use",
                "title": "检测到 eval() 使用，可能导致远程代码执行",
                "description": (
                    "Audit: `eval()` detected. "
                    "Using eval may lead to remote code execution."
                ),
                "severity": "high",
                "category": "security",
                "file_path": "src/app.py",
                "start_line": 15,
                "end_line": 15,
                "code_snippet": "eval(user_input)",
                "fix": "Use `ast.literal_eval()` instead",
                "cve": "",
                "source": "semgrep",
                "references": [],
            },
            {
                "id": "python.lang.correctness.assert-on-tuple",
                "title": "Detected assert on a tuple literal",
                "description": (
                    "Assert is always True when applied to a non-empty tuple."
                ),
                "severity": "medium",
                "category": "code_quality",
                "file_path": "src/utils.py",
                "start_line": 42,
                "end_line": 42,
                "code_snippet": "assert (1 == 2, 'msg')",
                "fix": "Remove parentheses to evaluate the condition correctly",
                "cve": "",
                "source": "semgrep",
                "references": [
                    "https://example.com/assert-on-tuple"
                ],
            },
            {
                "id": "generic.secrets.security.detected-private-key",
                "title": "Detected a private key",
                "description": (
                    "A private key is detected in the repository. "
                    "This is a security risk."
                ),
                "severity": "info",
                "category": "code_quality",
                "file_path": "config/keys/id_rsa",
                "start_line": 1,
                "end_line": 5,
                "code_snippet": "-----BEGIN RSA PRIVATE KEY-----",
                "fix": "Remove the private key from the repository",
                "cve": "CVE-2024-9999",
                "source": "semgrep",
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-9999"
                ],
            },
        ]
