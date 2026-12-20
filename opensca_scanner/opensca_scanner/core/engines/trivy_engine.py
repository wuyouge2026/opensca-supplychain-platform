"""Trivy 扫描引擎封装。

调用 trivy CLI 进行文件系统或镜像扫描，解析 JSON 输出为结构化漏洞数据。
"""

import json
import logging
import subprocess
from typing import Any

from opensca_scanner.core import scan_degradations

logger = logging.getLogger(__name__)


class TrivyEngine:
    """Trivy 扫描引擎封装。

    通过 subprocess 调用 trivy CLI 进行漏洞扫描，
    支持文件系统扫描（trivy fs）和 Docker 镜像扫描（trivy image），
    返回标准化的漏洞发现列表。

    使用方式：
        engine = TrivyEngine(trivy_path="/usr/local/bin/trivy")
        findings = engine.scan_fs("/path/to/project")

        engine_img = TrivyEngine(trivy_path="/usr/local/bin/trivy", scan_type="image")
        findings = engine_img.scan_image("alpine:3.18")
    """

    def __init__(
        self,
        trivy_path: str = "trivy",
        severity: str = "CRITICAL,HIGH,MEDIUM,LOW",
        vuln_type: str = "library",
        timeout: int = 300,
        scan_type: str = "fs",
        offline: bool = False,
        cache_dir: str = "",
        db_repository: str = "",
    ):
        """初始化 TrivyEngine。

        Args:
            trivy_path: trivy 可执行文件路径
            severity: 要筛选的严重级别，逗号分隔
            vuln_type: 漏洞类型（library=应用依赖, os=OS包, both=全部）
            timeout: CLI 调用超时（秒）
            scan_type: 扫描模式（fs=文件系统扫描, image=Docker 镜像扫描）
        """
        self.trivy_path = trivy_path
        self.severity = severity
        self.vuln_type = vuln_type
        self.timeout = timeout
        self.scan_type = scan_type
        # 离线（断网）模式：不更新数据库、用包内缓存目录；默认关闭以保持既有联网行为
        self.offline = offline
        self.cache_dir = cache_dir
        self.db_repository = db_repository

    def scan_fs(self, project_path: str) -> list[dict[str, Any]]:
        """扫描文件系统项目目录。

        调用 trivy fs 命令，返回解析后的漏洞列表。

        Args:
            project_path: 项目目录路径

        Returns:
            漏洞发现列表，每项包含：
            - id: CVE ID 或漏洞唯一标识
            - title: 漏洞标题
            - description: 漏洞描述
            - severity: critical/high/medium/low
            - cvss_score: CVSS 评分
            - package_name: 受影响包名
            - package_version: 安装版本
            - fixed_version: 修复版本
            - source: "trivy"
            - pkg_path: 包路径（如果适用）
            - references: 参考链接列表
        """
        # 构建命令
        cmd = self._build_command(project_path)

        try:
            logger.info(f"执行 Trivy 扫描: {project_path}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            if result.returncode != 0:
                logger.warning(
                    f"Trivy 返回非零退出码: {result.returncode}"
                )
                if result.stderr:
                    logger.warning(f"Trivy stderr: {result.stderr}")

            if result.stdout:
                return self._parse_output(result.stdout)
            if result.returncode != 0:
                # 非零退出且无输出（典型：漏洞库下载失败/网络受限）：不能当作“扫描成功、0 漏洞”
                # 上报——阶段应标记 skipped 并登记降级，否则复测会把消失的基线漏洞误判为已修复。
                detail = (result.stderr or "").strip().replace("\n", " ")[:300]
                raise RuntimeError(
                    f"Trivy 扫描失败（退出码 {result.returncode}，无输出）: {detail or '无 stderr'}"
                )
            logger.warning("Trivy 无输出")
            return []

        except FileNotFoundError:
            logger.error(
                f"Trivy 可执行文件未找到: {self.trivy_path}"
            )
            raise
        except subprocess.TimeoutExpired:
            logger.error(f"Trivy 扫描超时（{self.timeout}秒）")
            raise
        except Exception as e:
            logger.error(f"Trivy 扫描失败: {e}")
            raise

    def scan_image(self, image_name: str) -> list[dict[str, Any]]:
        """扫描 Docker 镜像。

        临时切换 scan_type 为 image，复用 scan_fs 的执行和解析逻辑。

        Args:
            image_name: 镜像名称（如 alpine:3.18, nginx:latest）

        Returns:
            标准化漏洞列表
        """
        orig_type = self.scan_type
        self.scan_type = "image"
        try:
            return self.scan_fs(image_name)
        finally:
            self.scan_type = orig_type

    def _build_command(self, target: str) -> list[str]:
        """构建 trivy 扫描命令。

        Args:
            target: 目标路径（fs 模式）或镜像名（image 模式）

        Returns:
            命令参数列表
        """
        if self.scan_type == "image":
            cmd = [self.trivy_path, "image", target]
        else:
            cmd = [self.trivy_path, "fs", target]

        # 严重级别筛选（可选，默认输出所有级别）
        if self.severity:
            cmd.extend(["--severity", self.severity])

        # 漏洞类型筛选（仅对 fs 模式有意义）
        if self.scan_type == "fs":
            if self.vuln_type == "library":
                cmd.extend(["--vuln-type", "library"])
            elif self.vuln_type == "os":
                cmd.extend(["--vuln-type", "os"])

        # 离线（断网）模式：禁止更新库，并指定缓存目录（库由离线包提供）
        if self._prefer_local_db():
            cmd.extend(["--skip-db-update", "--skip-java-db-update"])
        if self.cache_dir:
            cmd.extend(["--cache-dir", self.cache_dir])
        if self.db_repository:
            cmd.extend(["--db-repository", self.db_repository])

        # JSON 格式输出（不使用 --output 写文件，直接解析 stdout）
        cmd.extend(["--format", "json"])

        return cmd

    def _prefer_local_db(self) -> bool:
        """是否直接用本地已就绪的漏洞库（不联网更新）。

        为什么不能只看 offline：内网/受限网络下 ``mirror.gcr.io`` 常常不可达，trivy 会因
        「下载漏洞库失败」直接 FATAL、整个扫描无输出（实测）；而 libpack 里通常已带着可用的
        trivy.db。所以判据是“本地有没有库”，而不是“是不是离线模式”：有库就用库，缺库才联网下。
        """
        if self.offline:
            return True
        from opensca_scanner.core.runtime_mode import trivy_db_present

        return trivy_db_present(self.cache_dir or "")

    def dependency_document(self, target: str) -> dict[str, Any]:
        """用 CycloneDX 输出取依赖关系（供应链拓扑的边来源）。

        为什么要单独跑一次：trivy 一次只能出一种格式——漏洞扫描用的是 json，
        而依赖关系只在 cyclonedx 输出里。相比“自己解析 lockfile”，这条路改动最小，
        且覆盖 trivy 已支持的全部生态。

        Args:
            target: 项目路径（fs 模式）

        Returns:
            解析后的 CycloneDX 文档；取不到或不可解析时返回空 dict（调用方据此回落，
            绝不用推断出来的“假边”充数）。
        """
        cmd = [self.trivy_path, "fs", "--format", "cyclonedx", "--quiet", target]
        if self._prefer_local_db():
            cmd.extend(["--skip-db-update", "--skip-java-db-update"])
        if self.cache_dir:
            cmd.extend(["--cache-dir", self.cache_dir])
        timeout = getattr(self, "timeout", 300)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("trivy 依赖关系获取失败: %s", exc)
            scan_degradations.record(
                "trivy", "依赖解析未执行：trivy 进程异常终止，依赖清单可能不完整", str(exc), "error"
            )
            return {}
        stdout = proc.stdout or ""
        if not stdout.strip():
            stderr = (proc.stderr or "").strip()
            logger.warning("trivy 依赖关系输出为空: %s", stderr[:300])
            # 缺陷 D9：上游仓库限流（如 Maven Central 429）时 trivy 会返回空结果，
            # 之前只是 warning 日志，任务仍算成功、报告也不提示 → 这里登记为降级项
            reason = (
                "依赖解析被上游仓库限流，依赖清单不完整（建议配置私服或预置依赖缓存）"
                if "429" in stderr or "Too Many Requests" in stderr
                else "依赖解析无输出，依赖清单可能不完整"
            )
            scan_degradations.record("trivy", reason, stderr, "warning")
            return {}
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as exc:
            logger.warning("trivy 依赖关系输出无法解析: %s", exc)
            scan_degradations.record(
                "trivy", "依赖解析结果无法解析，依赖清单可能不完整", str(exc), "warning"
            )
            return {}

    def scan_config(self, target: str) -> list[dict[str, Any]]:
        """IaC/镜像配置合规扫描（G-14）：trivy config，检测 Dockerfile/K8s/Terraform 等配置错误。

        为什么单独一个方法：trivy 一次只能一种扫描器——漏洞（fs）与配置（config）
        是两条命令；此前平台只开 fs，T/CSAC 021 要求的“镜像配置合规检测”缺口在此补齐。

        Returns:
            统一发现列表：{rule_id: misconfig.AVD-xxxx, title, severity, component_name(目标文件),
            description, recommendation, source: "trivy-config"}；失败返回空列表并登记降级。
        """
        cmd = [self.trivy_path, "config", "--format", "json", "--quiet", target]
        if self.cache_dir:
            cmd.extend(["--cache-dir", self.cache_dir])
        timeout = getattr(self, "timeout", 300)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("trivy config 扫描失败: %s", exc)
            scan_degradations.record(
                "trivy", "配置合规扫描未执行：trivy 进程异常终止", str(exc), "warning"
            )
            return []
        stdout = proc.stdout or ""
        if not stdout.strip():
            # config 扫描无输出通常是“没有可检测的配置文件”，属正常情形，不登记降级
            return []
        try:
            doc = json.loads(stdout)
        except json.JSONDecodeError as exc:
            logger.warning("trivy config 输出无法解析: %s", exc)
            return []
        findings: list[dict[str, Any]] = []
        for result in doc.get("Results") or []:
            target_file = str(result.get("Target") or "")
            for mis in result.get("Misconfigurations") or []:
                if not isinstance(mis, dict):
                    continue
                mid = str(mis.get("ID") or "")
                if not mid:
                    continue
                findings.append({
                    "rule_id": f"misconfig.{mid}",
                    "title": str(mis.get("Title") or mid),
                    "severity": self._normalize_severity(str(mis.get("Severity") or "medium")),
                    "component_name": target_file,
                    "description": str(mis.get("Description") or mis.get("Title") or "")[:500],
                    "recommendation": str(mis.get("Resolution") or "")[:300],
                    "source": "trivy-config",
                    "references": [r.get("URL") for r in (mis.get("References") or []) if isinstance(r, dict) and r.get("URL")][:3],
                })
        return findings

    def _parse_output(self, stdout: str) -> list[dict[str, Any]]:
        """解析 Trivy JSON 输出。

        Args:
            stdout: trivy CLI 的 stdout 输出

        Returns:
            标准化漏洞列表
        """
        findings: list[dict[str, Any]] = []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as e:
            logger.error(f"解析 Trivy JSON 输出失败: {e}")
            # 不能静默返回空列表（会被当作“无漏洞”）；上抛给 TrivyStage 记为跳过 + 降级。
            raise ValueError(f"解析 Trivy JSON 输出失败: {e}") from e

        for result in data.get("Results", []):
            target = result.get("Target", "")
            pkg_type = result.get("Type", "")

            for vuln in result.get("Vulnerabilities", []):
                finding = {
                    "id": vuln.get("VulnerabilityID", ""),
                    "title": vuln.get("Title", ""),
                    "description": vuln.get("Description", ""),
                    "severity": self._normalize_severity(
                        vuln.get("Severity", "")
                    ),
                    "cvss_score": self._extract_cvss(vuln),
                    "package_name": vuln.get("PkgName", ""),
                    "package_version": vuln.get("InstalledVersion", ""),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "source": "trivy",
                    "pkg_path": target or "",
                    "pkg_type": pkg_type or "",
                    "references": vuln.get("References", []),
                }
                findings.append(finding)

        return findings

    def _normalize_severity(self, severity: str) -> str:
        """标准化严重级别为小写。

        Args:
            severity: Trivy 输出的严重级别（CRITICAL/HIGH/MEDIUM/LOW）

        Returns:
            小写标准化后的级别
        """
        mapping = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "INFO": "info",
        }
        return mapping.get(severity.upper(), severity.lower())

    def _extract_cvss(self, vuln: dict) -> float:
        """从漏洞数据中提取 CVSS 评分。

        优先使用 CVSS 3.x 分数，然后 2.0，最后从 severity 估算。

        Args:
            vuln: Trivy 漏洞条目

        Returns:
            CVSS 评分
        """
        # 尝试从 CVSS 评分源提取
        cvss_sources = vuln.get("CVSS", {})
        for source in ["nvd", "redhat", "github"]:
            if source in cvss_sources:
                score = cvss_sources[source].get("V3Score", 0)
                if score:
                    return float(score)
                score = cvss_sources[source].get("V2Score", 0)
                if score:
                    return float(score)

        # 从 severity 估算
        severity_map = {
            "CRITICAL": 9.0, "HIGH": 7.0,
            "MEDIUM": 5.0, "LOW": 2.5,
        }
        return severity_map.get(vuln.get("Severity", "").upper(), 0.0)

    def is_available(self) -> bool:
        """检查 trivy CLI 是否可用。

        Returns:
            True 如果 trivy 可执行
        """
        try:
            result = subprocess.run(
                [self.trivy_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
            return False

    def scan_fs_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 Trivy 扫描结果（用于测试/演示）。

        Returns:
            模拟的漏洞列表
        """
        return [
            {
                "id": "CVE-2024-9999",
                "title": "Sample vulnerability for testing",
                "description": "This is a mock finding for Trivy integration testing.",
                "severity": "high",
                "cvss_score": 7.5,
                "package_name": "mock-package",
                "package_version": "1.0.0",
                "fixed_version": "1.0.1",
                "source": "trivy",
                "pkg_path": "node_modules/mock-package",
                "pkg_type": "npm",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-9999"],
            }
        ]
