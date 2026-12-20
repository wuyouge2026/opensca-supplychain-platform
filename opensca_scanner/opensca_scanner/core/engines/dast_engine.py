"""DAST（动态应用安全测试）引擎封装。

提供外部 DAST 工具的集成，支持两种运行模式：
1. 本地二进制模式（直接调用 nuclei/zap CLI）
2. Docker 容器模式（自动拉取镜像并运行）

当前支持的工具有：
- Nuclei（默认，推荐：github.com/projectdiscovery/nuclei）
- OWASP ZAP（备用，API 模式交互）

注意：DAST 需要目标应用处于运行状态。
"""

import contextlib
import json
import logging
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class DASTEngine:
    """DAST 引擎封装，支持本地和容器化运行。

    自动检测运行环境：
    1. 如果 tool_path 指向本地可执行文件 → 直接运行
    2. 如果 tool_path 为空且 Docker 可用 → 使用 Docker 容器
    3. 如果既无本地又无 Docker → 返回不可用
    """

    # Nuclei Docker 镜像
    NUCLEI_IMAGE = "projectdiscovery/nuclei:latest"
    # ZAP Docker 镜像
    ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
    # ZAP 容器内必须监听所有网卡，否则 docker 端口转发无法命中；
    # 对宿主机的暴露面由 -p 127.0.0.1:... 收敛（见 _zap_docker_scan）
    _ZAP_CONTAINER_BIND_HOST = "0.0.0.0"

    def __init__(
        self,
        tool_path: str = "",
        target_url: str = "",
        tool_type: str = "nuclei",
        timeout: int = 300,
        use_docker: bool = False,
        templates_dir: str = "",
    ):
        """初始化 DAST 引擎。

        Args:
            tool_path: DAST 工具路径（空则尝试 Docker）
            target_url: 目标应用 URL
            tool_type: 工具类型（"nuclei" 或 "zap"）
            timeout: 扫描超时时间（秒）
            use_docker: 强制使用 Docker 模式
            templates_dir: nuclei 本地模板目录（R-06：设置后离线运行，不拉远程
                模板库 —— 实测出口代理会据断大文件下载，远程拉取不可依赖）
        """
        self.tool_path = tool_path
        self.target_url = target_url
        self.tool_type = tool_type
        self.timeout = timeout
        self._force_docker = use_docker
        self.templates_dir = templates_dir

    def is_available(self) -> bool:
        """检查 DAST 工具是否可用。

        Returns:
            True 如果任意模式可用
        """
        if not self.target_url:
            logger.warning("未指定目标 URL，跳过 DAST 扫描")
            return False

        # 检查本地路径
        if self.tool_path and os.path.isfile(self.tool_path):
            try:
                result = subprocess.run(
                    [self.tool_path, "-version"],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    return True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        # 尝试 Docker 模式
        if self._force_docker or not self.tool_path:
            return self._check_docker_available()

        return False

    def _check_docker_available(self) -> bool:
        """检查 Docker 是否可用。

        Returns:
            True 如果 docker 命令可用
        """
        try:
            result = subprocess.run(
                ["docker", "--version"],
                capture_output=True, text=True, timeout=10,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            logger.warning("Docker 不可用，DAST 扫描无法执行")
            return False

    def scan(self, target_url: str = "") -> list[dict[str, Any]]:
        """执行 DAST 扫描。

        优先本地模式，如果不可用且 Docker 可用则使用 Docker 模式。

        Args:
            target_url: 目标 URL（覆盖初始化时设置的 URL）

        Returns:
            扫描发现的漏洞列表
        """
        url = target_url or self.target_url
        if not url:
            logger.error("未指定 DAST 扫描目标 URL")
            return []

        # 决定运行模式
        local_available = self.tool_path and os.path.isfile(self.tool_path)

        if local_available and not self._force_docker:
            return self._run_local(url)
        if self._check_docker_available():
            return self._run_docker(url)
        logger.error("DAST 扫描不可用：既无本地 CLI 也无 Docker")
        return []

    def _run_local(self, url: str) -> list[dict[str, Any]]:
        """本地模式运行 DAST 扫描。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if self.tool_type == "nuclei":
            return self._scan_with_nuclei(url)
        if self.tool_type == "zap":
            return self._scan_with_zap(url)
        logger.warning(f"不支持的 DAST 工具类型: {self.tool_type}")
        return []

    def _run_docker(self, url: str) -> list[dict[str, Any]]:
        """Docker 容器模式运行 DAST 扫描。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if self.tool_type == "nuclei":
            return self._scan_with_nuclei_docker(url)
        if self.tool_type == "zap":
            return self._scan_with_zap_docker(url)
        logger.warning(f"不支持的 DAST 工具类型: {self.tool_type}")
        return []

    # ─────────────────────────────────────────────
    # Nuclei 本地模式
    # ─────────────────────────────────────────────

    def _scan_with_nuclei(self, url: str) -> list[dict[str, Any]]:
        """使用 Nuclei CLI 执行 DAST 扫描。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if not self.is_available():
            return []

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as tmp:
            output_path = tmp.name

        try:
            cmd = [
                self.tool_path,
                "-target", url,
                "-j",                # R-06 实测：nuclei v3.x 用 -j（JSONL），v2.x 用 -json
                "-o", output_path,
                "-severity", "critical,high,medium",
                "-nc",               # -no-color 的短别名（v3.x）
            ]
            # R-06：本地模板离线运行 + 禁用在线更新检查（出口不可控时更新检查会挂住扫描）
            if getattr(self, "templates_dir", ""):
                cmd.extend(["-t", self.templates_dir])
            cmd.extend(["-duc"])
            logger.info(f"执行 Nuclei 扫描: {' '.join(cmd)}")

            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout,
            )

            return self._parse_nuclei_output(output_path, result.returncode)

        except subprocess.TimeoutExpired:
            logger.error(f"Nuclei 扫描超时 ({self.timeout}s)")
            return []
        except Exception as e:
            logger.error(f"Nuclei 扫描失败: {e}")
            return []
        finally:
            self._cleanup_temp(output_path)

    # ─────────────────────────────────────────────
    # Nuclei Docker 模式
    # ─────────────────────────────────────────────

    def _scan_with_nuclei_docker(self, url: str) -> list[dict[str, Any]]:
        """使用 Docker 容器运行 Nuclei。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if not self._check_docker_available():
            return []

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as tmp:
            output_path = tmp.name

        try:
            # 确保镜像已拉取
            self._docker_pull(self.NUCLEI_IMAGE)

            # 运行容器：将输出目录挂载到容器
            output_dir = os.path.dirname(os.path.abspath(output_path))
            output_file = os.path.basename(output_path)

            cmd = [
                "docker", "run", "--rm",
                "-v", f"{output_dir}:/output",
                self.NUCLEI_IMAGE,
                "-target", url,
                "-json",
                "-o", f"/output/{output_file}",
                "-severity", "critical,high,medium",
                "-no-color",
            ]
            logger.info(f"执行 Docker Nuclei 扫描: {url}")

            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout,
            )

            return self._parse_nuclei_output(output_path, result.returncode)

        except subprocess.TimeoutExpired:
            logger.error(f"Docker Nuclei 扫描超时 ({self.timeout}s)")
            return []
        except Exception as e:
            logger.error(f"Docker Nuclei 扫描失败: {e}")
            return []
        finally:
            self._cleanup_temp(output_path)

    def _parse_nuclei_output(
        self, output_path: str, returncode: int
    ) -> list[dict[str, Any]]:
        """解析 Nuclei JSON 输出文件。

        Args:
            output_path: 输出文件路径
            returncode: 子进程返回码

        Returns:
            规范化后的漏洞列表
        """
        findings = []
        if os.path.isfile(output_path):
            raw = Path(output_path).read_text(encoding="utf-8")
            # v3.x -j 输出 JSON 数组（带 -o 时写文件）或 JSONL（stdout）——两种都兼容
            raw_stripped = raw.strip()
            if raw_stripped.startswith("["):
                try:
                    findings.extend(json.loads(raw_stripped))
                except ValueError:
                    pass
            else:
                # JSONL：一行一 JSON
                for line in raw_stripped.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        findings.append(json.loads(line))
                    except ValueError:
                        continue

        # 规范化：Nuclei 原始字段（template-id / info.severity / matched-at）与 merger
        # 期望的 id/title/severity/url 不一致；不归一会被全部归为 DAST_UNKNOWN 并被去重成一条。
        findings = [self._normalize_nuclei(entry) for entry in findings if isinstance(entry, dict)]
        logger.info(
            f"Nuclei 扫描完成: {len(findings)} 个发现 (返回码: {returncode})"
        )
        return findings

    # ─────────────────────────────────────────────
    # ZAP 本地 API 模式
    # ─────────────────────────────────────────────

    def _scan_with_zap(self, url: str) -> list[dict[str, Any]]:
        """使用 OWASP ZAP API 执行 DAST 扫描。

        需要通过 ZAP 守护进程的 REST API 进行交互。
        ZAP 需先启动并暴露 API 端口。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        logger.info("开始 OWASP ZAP 扫描...")
        return self._zap_api_scan(url)

    # ─────────────────────────────────────────────
    # ZAP Docker 模式
    # ─────────────────────────────────────────────

    def _scan_with_zap_docker(self, url: str) -> list[dict[str, Any]]:
        """使用 Docker 容器运行 OWASP ZAP。

        启动 ZAP 容器作为守护进程，通过 API 交互，
        扫描完成后自动清理容器。

        Args:
            url: 目标 URL

        Returns:
            漏洞列表
        """
        if not self._check_docker_available():
            return []

        container_name = f"opensca-zap-{int(time.time())}"
        # 每次运行生成随机 API key，不再硬编码口令；
        # 必须与 _zap_api_scan 中传入的 apikey 参数保持一致
        zap_api_key = secrets.token_urlsafe(24)

        try:
            # 确保镜像已拉取
            self._docker_pull(self.ZAP_IMAGE)

            # 启动 ZAP 容器（守护进程模式）
            # -p 仅发布到宿主机回环地址，ZAP API 端口不对宿主机外网暴露；
            # 原先同时设置 api.key 与 api.disablekey=true，会关闭密钥校验使 api.key 失效，
            # 这里只保留 api.key，调用方在 _zap_api_scan 中按 key 鉴权。
            run_cmd = [
                "docker", "run", "-d", "--rm",
                "--name", container_name,
                "-p", "127.0.0.1:8090:8090",
                self.ZAP_IMAGE,
                "zap.sh", "-daemon",
                "-port", "8090",
                "-host", self._ZAP_CONTAINER_BIND_HOST,
                "-config", f"api.key={zap_api_key}",
            ]
            logger.info(f"启动 ZAP 容器: {container_name}")
            subprocess.run(run_cmd, capture_output=True, text=True, timeout=30)

            # 等待 ZAP 就绪
            zap_ready = False
            for attempt in range(12):  # 最多等 60 秒
                try:
                    import requests
                    health = requests.get(
                        "http://localhost:8090/JSON/core/view/version/",
                        timeout=5,
                    )
                    if health.status_code == 200:
                        zap_ready = True
                        break
                except Exception as exc:
                    logger.debug("ZAP 就绪探测失败: %s", exc)
                time.sleep(5)
                logger.debug(f"等待 ZAP 就绪... ({attempt + 1}/12)")

            if not zap_ready:
                logger.error("ZAP 容器未在 60 秒内就绪")
                self._docker_cleanup(container_name)
                return []

            # 执行 ZAP API 扫描
            return self._zap_api_scan(
                url, base_url="http://localhost:8090",
                api_key=zap_api_key,
            )


        except Exception as e:
            logger.error(f"ZAP Docker 扫描失败: {e}")
            return []
        finally:
            # 清理容器
            self._docker_cleanup(container_name)

    def _zap_api_scan(
        self, url: str, base_url: str = "",
        api_key: str = "",
    ) -> list[dict[str, Any]]:
        """通过 ZAP API 执行完整扫描流程。

        流程：spider → active scan → 获取结果

        Args:
            url: 目标 URL
            base_url: ZAP API 基础 URL
            api_key: ZAP API key

        Returns:
            漏洞列表
        """
        import requests as _req

        zap_base = base_url or "http://localhost:8090"
        params = {"apikey": api_key} if api_key else {}
        findings = []

        try:
            # 1. Spider 爬取
            logger.info(f"ZAP Spider 开始: {url}")
            spider_resp = _req.get(
                f"{zap_base}/JSON/spider/action/scan/",
                params={**params, "url": url},
                timeout=30,
            )
            if spider_resp.status_code == 200:
                spider_id = spider_resp.json().get("scan", "")
                # 等待 spider 完成
                self._wait_zap_scan(
                    f"{zap_base}/JSON/spider/view/status/",
                    {**params, "scanId": spider_id},
                )

            # 2. Active Scan
            logger.info(f"ZAP Active Scan 开始: {url}")
            scan_resp = _req.get(
                f"{zap_base}/JSON/ascan/action/scan/",
                params={**params, "url": url, "recurse": "true"},
                timeout=30,
            )
            if scan_resp.status_code == 200:
                scan_id = scan_resp.json().get("scan", "")
                # 等待扫描完成
                self._wait_zap_scan(
                    f"{zap_base}/JSON/ascan/view/status/",
                    {**params, "scanId": scan_id},
                )

            # 3. 获取告警结果
            alerts_resp = _req.get(
                f"{zap_base}/JSON/alert/view/alerts/",
                params={**params, "baseurl": url, "start": "0", "count": "100"},
                timeout=30,
            )
            if alerts_resp.status_code == 200:
                alerts = alerts_resp.json().get("alerts", [])
                for alert in alerts:
                    findings.append(self._normalize_zap(alert))

            logger.info(f"ZAP 扫描完成: {len(findings)} 个告警")

        except Exception as e:
            logger.error(f"ZAP API 调用失败: {e}")

        return findings

    @staticmethod
    def _wait_zap_scan(status_url: str, params: dict, timeout: int = 300) -> None:
        """等待 ZAP 扫描完成。

        Args:
            status_url: 状态查询 URL
            params: 查询参数
            timeout: 超时秒数
        """
        import requests as _req
        start = time.time()
        while time.time() - start < timeout:
            try:
                resp = _req.get(status_url, params=params, timeout=10)
                if resp.status_code == 200:
                    status = resp.json().get("status", "0")
                    if status == "100":
                        return
            except Exception as exc:
                logger.debug("ZAP 扫描状态轮询失败: %s", exc)
            time.sleep(3)

    # ─────────────────────────────────────────────
    # Docker 辅助方法
    # ─────────────────────────────────────────────

    @staticmethod
    def _docker_pull(image: str) -> None:
        """拉取 Docker 镜像（静默执行）。

        Args:
            image: 镜像名称
        """
        try:
            subprocess.run(
                ["docker", "pull", image, "--quiet"],
                capture_output=True, text=True, timeout=120,
            )
            logger.debug(f"Docker 镜像已就绪: {image}")
        except Exception as e:
            logger.warning(f"Docker 镜像拉取失败 {image}: {e}")

    @staticmethod
    def _docker_cleanup(container_name: str) -> None:
        """清理 Docker 容器。

        Args:
            container_name: 容器名称
        """
        with contextlib.suppress(Exception):
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True, text=True, timeout=10,
            )

    @staticmethod
    def _cleanup_temp(path: str) -> None:
        """清理临时文件。

        Args:
            path: 文件路径
        """
        if os.path.isfile(path):
            with contextlib.suppress(PermissionError):
                os.unlink(path)

    # ─────────────────────────────────────────────
    # 结果规范化
    # ─────────────────────────────────────────────

    def _normalize_nuclei(self, entry: dict) -> dict[str, Any]:
        """将 Nuclei 输出规范化。

        Args:
            entry: Nuclei JSON 行

        Returns:
            规范化后的漏洞字典
        """
        severity = entry.get("info", {}).get("severity", "medium")
        severity_map = {
            "critical": "critical", "high": "high",
            "medium": "medium", "low": "low", "info": "info",
        }
        normalized_severity = severity_map.get(severity, "medium")

        return {
            "id": entry.get("template-id", "DAST-UNKNOWN"),
            "name": entry.get("info", {}).get("name", "未知漏洞"),
            "description": entry.get("info", {}).get(
                "description", entry.get("matched-at", "")
            ),
            "severity": normalized_severity,
            "url": entry.get("matched-at", ""),
            "type": "dast",
            "extra_data": {
                "template_id": entry.get("template-id", ""),
                "matcher_name": entry.get("matcher-name", ""),
                "type": entry.get("type", ""),
                "cwe_id": (
                    entry.get("info", {}).get("classification", {}).get("cwe-id", "")
                ),
                "cvss_score": self._extract_cvss(entry),
                "source": "nuclei",
                "run_mode": "docker" if self._force_docker or not self.tool_path else "local",
            },
        }

    def _normalize_zap(self, alert: dict) -> dict[str, Any]:
        """将 ZAP 告警规范化。

        Args:
            alert: ZAP API 告警对象

        Returns:
            规范化后的漏洞字典
        """
        risk_map = {
            "3": "high", "2": "medium",
            "1": "low", "0": "info",
        }
        risk_code = alert.get("riskcode", "1")
        severity = risk_map.get(str(risk_code), "medium")

        cwe_id = alert.get("cweid", "")
        if cwe_id:
            cwe_id = f"CWE-{cwe_id}"

        return {
            "id": alert.get("pluginid", "ZAP-UNKNOWN"),
            "name": alert.get("name", "未知告警"),
            "description": alert.get("description", ""),
            "severity": severity,
            "url": alert.get("url", ""),
            "type": "dast",
            "extra_data": {
                "plugin_id": alert.get("pluginid", ""),
                "risk_code": alert.get("riskcode", "0"),
                "confidence": alert.get("confidence", ""),
                "param": alert.get("param", ""),
                "attack": alert.get("attack", ""),
                "evidence": alert.get("evidence", ""),
                "solution": alert.get("solution", ""),
                "reference": alert.get("reference", ""),
                "cwe_id": cwe_id,
                "source": "zap",
                "run_mode": "docker" if self._force_docker or not self.tool_path else "local",
            },
        }

    @staticmethod
    def _extract_cvss(entry: dict) -> float:
        """从 Nuclei 条目提取 CVSS 评分。"""
        classification = entry.get("info", {}).get("classification", {})
        cvss_score = classification.get("cvss-score", 0)
        if cvss_score:
            try:
                return float(cvss_score)
            except (ValueError, TypeError):
                pass
        return 0.0
