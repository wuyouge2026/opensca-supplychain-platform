"""DepReach 扫描引擎封装（增强版）。

DepReach 是 SCA+可达性分析工具，通过 Python 模块直接调用。
程序化调用 depreach.run()，解析返回的漏洞列表。

增强功能：
1. Java 调用图预处理增强
2. LLM 辅助高危漏洞可达性判断
3. 不可分析语言 disclaimer 标注
"""

import importlib
import importlib.util
import logging
import os
import sys
import tempfile
from typing import Any

from opensca_scanner.core.llm_egress import LlmEgressError, assert_egress_allowed

logger = logging.getLogger(__name__)

# ── 语言支持矩阵 ─────────────────────────

LANGUAGE_SUPPORT_MATRIX: dict[str, dict[str, Any]] = {
    "java": {
        "supported": True,
        "depreach_support": "good",
        "note": "DepReach 对 Maven/Gradle 项目有完整的调用图分析支持",
        "preprocess": "compile + call graph generation",
    },
    "javascript": {
        "supported": True,
        "depreach_support": "partial",
        "note": "DepReach 支持 npm/yarn 项目的可达性分析，但动态 import 场景受限",
        "preprocess": "dependency tree analysis",
    },
    "python": {
        "supported": True,
        "depreach_support": "partial",
        "note": "DepReach 对 Python 的可达性分析依赖类型注解和静态分析能力",
        "preprocess": "import graph analysis",
    },
    "go": {
        "supported": False,
        "depreach_support": "none",
        "note": "DepReach 未实现 Go 的可达性分析",
    },
    "rust": {
        "supported": False,
        "depreach_support": "none",
        "note": "DepReach 未实现 Rust 的可达性分析",
    },
    "csharp": {
        "supported": False,
        "depreach_support": "none",
        "note": "DepReach 未实现 C# 的可达性分析",
    },
    "ruby": {
        "supported": False,
        "depreach_support": "none",
        "note": "DepReach 未实现 Ruby 的可达性分析",
    },
    "php": {
        "supported": False,
        "depreach_support": "none",
        "note": "DepReach 未实现 PHP 的可达性分析",
    },
}

# ── LLM 可达性分析 Prompt ─────────────────

REACHABILITY_PROMPT = """你是一个软件安全分析师。请根据以下漏洞信息和代码上下文，判断该漏洞是否可被利用（可达）。

漏洞信息：
- CVE: {cve_id}
- 组件: {package}@{version}
- 严重级别: {severity}
- 描述: {description}

代码上下文（调用路径摘要）：
{call_context}

请返回 JSON 格式：
{{"is_reachable": true/false, "confidence": 0.0-1.0, "reasoning": "简要分析原因"}}
只返回 JSON，不要其他文字。"""


class DepReachEngine:
    """DepReach 扫描引擎封装（增强版）。

    支持 LLM 辅助的可达性分析和 Java 调用图预处理。
    """

    def __init__(
        self,
        depreach_path: str = "",
        timeout: int = 600,
        skip_update: bool = False,
        use_cache: bool = False,
        jobs: int = 0,
        enable_llm: bool = False,
        llm_api_key: str = "",
        llm_endpoint: str = "https://api.deepseek.com/v1/chat/completions",
        llm_model: str = "deepseek-chat",
        enable_callgraph_preprocess: bool = True,
    ):
        """初始化 DepReachEngine。

        Args:
            depreach_path: DepReach 项目根目录路径
            timeout: 超时秒数
            skip_update: 是否跳过漏洞库更新
            use_cache: 是否使用可达性缓存
            jobs: 并行任务数（0=默认 6）
            enable_llm: 是否启用 LLM 辅助分析（仅用于高危漏洞）
            llm_api_key: LLM API 密钥
            llm_endpoint: LLM API 端点
            llm_model: LLM 模型名称
            enable_callgraph_preprocess: 是否启用调用图预处理
        """
        self.depreach_path = depreach_path
        self.timeout = timeout
        self.skip_update = skip_update
        self.use_cache = use_cache
        self.jobs = jobs
        self.enable_llm = enable_llm
        self.llm_api_key = llm_api_key
        self.llm_endpoint = llm_endpoint
        self.llm_model = llm_model
        self.enable_callgraph_preprocess = enable_callgraph_preprocess
        self._module = None  # 延迟加载

    def _import_depreach(self):
        """动态导入 depreach 模块。

        depreach_path 为空时自动从 sys.path 发现已安装的 depreach
        包（pip 安装场景），发现不到才视为未配置。
        """
        if self._module is not None:
            return self._module

        if self.depreach_path:
            depreach_dir = os.path.abspath(self.depreach_path)
            # 防呆（G-02 实测踩坑）：把 console 脚本/depreach.py 文件路径当目录传入时，
            # 回退到其所在目录——只要有任一 sys.path 目录能 find 到模块即可用
            if os.path.isfile(depreach_dir):
                depreach_dir = os.path.dirname(depreach_dir)
            if not os.path.isdir(depreach_dir):
                raise FileNotFoundError(f"DepReach 目录不存在: {depreach_dir}")
            # 确保 depreach 所在目录在 sys.path
            if depreach_dir not in sys.path:
                sys.path.insert(0, depreach_dir)
            spec = importlib.util.find_spec("depreach")
        else:
            # 自动发现：已通过 pip 安装到 site-packages 的情况
            spec = importlib.util.find_spec("depreach")

        if spec is None:
            raise ValueError(
                "depreach_path 未设置且 autodiscover 未找到 depreach 模块"
            )

        try:
            self._module = importlib.import_module("depreach")
            logger.info(f"成功导入 DepReach 模块: {spec.origin}")
        except ImportError as e:
            logger.error(f"导入 DepReach 模块失败: {e}")
            raise

        return self._module

    def scan(
        self,
        project_path: str,
        output_file: str = "",
    ) -> list[dict[str, Any]]:
        """执行 DepReach 扫描。

        Args:
            project_path: 待扫描的项目目录
            output_file: 输出 JSON 路径（留空则用临时文件）

        Returns:
            标准化发现列表，每项包含：
            - id: CVE ID
            - title: CVE 标题
            - description: 漏洞描述
            - severity: critical/high/medium/low/info
            - cvss_score: CVSS 评分
            - package_name: 包名
            - package_version: 安装版本
            - fixed_version: 修复版本（affected_version）
            - source: "depreach"
            - purl: 包 PURL
            - cwe: CWE 编号
            - reachability: 可达性分析结果
            - references: 参考链接列表
        """
        mod = self._import_depreach()

        if not output_file:
            fd, output_file = tempfile.mkstemp(suffix="_depreach_results.json")
            os.close(fd)

        try:
            logger.info(f"执行 DepReach 扫描: {project_path}")

            # 调用 depreach.run()
            vulns, exit_code = mod.run(
                input_dir=project_path,
                output_file=output_file,
                skip_update=self.skip_update,
                cache=self.use_cache,
                jobs=self.jobs or 6,
            )

            logger.info(
                f"DepReach 扫描完成: {len(vulns)} 个发现, "
                f"exit_code={exit_code}"
            )

            return self._normalize(vulns)

        except SystemExit as e:
            # G-02 实测踩坑：depreach 模块内部用 sys.exit(1) 表达"无可分析目标"，
            # SystemExit 不是 Exception 子类，直接穿透会把后台任务线程整个击穿，
            # 任务永久停留在 RUNNING（D1 同型缺陷的引擎侧变体）。必须降级吞掉。
            from opensca_scanner.core import scan_degradations

            logger.warning("DepReach 分析退出（exit=%s），按不可达降级处理", e.code)
            scan_degradations.record(
                "depreach",
                "DepReach 可达性分析未能完成（目标无可分析内容或工具内部失败），本次结果不含可达性数据",
                f"exit={e.code} project={project_path}",
                "warning",
            )
            return []

        except Exception as e:
            logger.error(f"DepReach 扫描失败: {e}")
            raise

    def _normalize(self, vulns: list[dict]) -> list[dict[str, Any]]:
        """标准化 DepReach 输出为统一格式。

        Args:
            vulns: DepReach 原始漏洞列表

        Returns:
            标准化后的发现列表
        """
        findings = []

        for v in vulns:
            severity_raw = v.get("severity", "UNKNOWN")
            cve = v.get("cve", "")

            finding = {
                "id": cve or f"DEPREACH-{v.get('purl', 'unknown')}",
                "title": f"{v.get('package', '')} - {cve}",
                "description": v.get("description", ""),
                "severity": self._normalize_severity(severity_raw),
                "cvss_score": float(v.get("score", 0)) if v.get("score") else 0.0,
                "package_name": v.get("package", ""),
                "package_version": v.get("installed_version", ""),
                "fixed_version": v.get("affected_version", ""),
                "source": "depreach",
                "purl": v.get("purl", ""),
                "cwe": v.get("CWE", ""),
                "reachability": v.get("reachability", {}),
                "references": v.get("references", []),
            }
            findings.append(finding)

        return findings

    def _normalize_severity(self, severity: str) -> str:
        """标准化严重级别。

        DepReach 级别: CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN/NONE
        """
        mapping = {
            "CRITICAL": "critical", "HIGH": "high",
            "MEDIUM": "medium", "LOW": "low",
            "UNKNOWN": "info", "NONE": "info",
        }
        return mapping.get(severity.upper().strip(), severity.lower().strip())

    def is_available(self) -> bool:
        """检查 DepReach 模块是否可导入。"""
        try:
            self._import_depreach()
            return True
        except (ImportError, FileNotFoundError, ValueError):
            return False

    # ── 新增：语言支持检查 ───────────────────

    @staticmethod
    def check_language_support(detected_languages: list[str]) -> list[dict[str, Any]]:
        """检查检测到的语言的可达性分析支持情况。

        Args:
            detected_languages: 检测到的项目语言列表

        Returns:
            每门语言的支持状态列表，包含 disclaimer 信息
        """
        results = []
        for lang in detected_languages:
            lang = lang.lower()
            info = LANGUAGE_SUPPORT_MATRIX.get(lang, {
                "supported": False,
                "depreach_support": "unknown",
                "note": f"DepReach 未实现 {lang} 的可达性分析",
            })

            entry = {
                "language": lang,
                "reachability_analyzed": info["supported"],
                "note": info["note"],
            }

            if not info["supported"]:
                entry["disclaimer"] = (
                    f"⚠️ {lang} 语言未进行可达性分析。"
                    f"漏洞严重性基于 CVSS 评分，未验证是否在代码路径中被实际调用。"
                )

            results.append(entry)
        return results

    # ── 新增：Java 调用图预处理 ─────────────

    def _preprocess_java_callgraph(self, project_path: str) -> dict[str, Any]:
        """Java 项目调用图预处理。

        检测项目构建工具（Maven/Gradle），尝试生成调用图，
        帮助 DepReach 提高可达性分析精度。

        Args:
            project_path: 项目目录路径

        Returns:
            {"has_build_tool": bool, "build_type": "maven|gradle|none",
             "callgraph_ready": bool, "class_files_found": int}
        """
        import glob as glob_mod
        result = {
            "has_build_tool": False,
            "build_type": "none",
            "callgraph_ready": False,
            "class_files_found": 0,
        }

        pom_files = glob_mod.glob(os.path.join(project_path, "**", "pom.xml"), recursive=True)
        gradle_files = glob_mod.glob(os.path.join(project_path, "**", "build.gradle"), recursive=True)
        class_files = glob_mod.glob(os.path.join(project_path, "**", "*.class"), recursive=True)

        result["class_files_found"] = len(class_files)

        if pom_files:
            result["build_type"] = "maven"
            result["has_build_tool"] = True
            result["callgraph_ready"] = len(class_files) > 0 or self._try_maven_compile(project_path, pom_files[0])
        elif gradle_files:
            result["build_type"] = "gradle"
            result["has_build_tool"] = True
            result["callgraph_ready"] = len(class_files) > 0

        logger.info(
            f"Java 调用图预处理: build={result['build_type']}, "
            f"class_files={result['class_files_found']}, "
            f"ready={result['callgraph_ready']}"
        )
        return result

    @staticmethod
    def _maven_compile_enabled() -> bool:
        """是否允许在扫描期执行 ``mvn compile``（默认关闭）。

        为什么默认关闭：本工具会指向客户/第三方的源码目录，执行构建等于**在被测方
        代码上跑它自己的构建脚本**——pom 里的 exec/antrun 插件、私有仓库地址、外网
        下载都会真实发生。这必须是显式 opt-in，不能是扫描的默认副作用。

        关闭时只用已有 class 文件；拿不到就如实回传 ``callgraph_ready=False``，
        而不是偷偷构建出一个结果。
        """
        return (os.environ.get("OPENSCA_ALLOW_MAVEN_COMPILE") or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }

    @staticmethod
    def _maven_compile_timeout() -> int:
        """mvn compile 超时秒数（默认 120，可用环境变量调整）。"""
        raw = (os.environ.get("OPENSCA_MAVEN_COMPILE_TIMEOUT") or "").strip()
        if not raw:
            return 120
        try:
            value = int(raw)
        except ValueError:
            logger.warning("OPENSCA_MAVEN_COMPILE_TIMEOUT 不是整数(%r)，回退 120s", raw)
            return 120
        return value if value > 0 else 120

    @staticmethod
    def _try_maven_compile(project_path: str, pom_path: str) -> bool:
        """尝试执行 Maven 编译（需显式开启，见 :meth:`_maven_compile_enabled`）。

        Args:
            project_path: 项目根目录（保留参数，便于未来切换工作目录）
            pom_path: pom.xml 路径

        Returns:
            True 仅当编译成功；未开启、缺 mvn、超时、非零退出均返回 False。
        """
        if not DepReachEngine._maven_compile_enabled():
            logger.info(
                "跳过 mvn compile：扫描期执行被测方构建需显式开启 "
                "OPENSCA_ALLOW_MAVEN_COMPILE=1，本次仅使用已有 class 文件"
            )
            return False

        import subprocess

        timeout = DepReachEngine._maven_compile_timeout()
        logger.warning(
            "已开启扫描期 Maven 构建：将执行 mvn compile（pom=%s, timeout=%ss），"
            "这会执行被测方构建脚本",
            pom_path,
            timeout,
        )
        try:
            result = subprocess.run(
                ["mvn", "-q", "-f", pom_path, "compile", "-DskipTests"],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError:
            # mvn 未安装：正常降级，不是错误
            logger.info("未找到 mvn，跳过 Maven 编译，使用已有 class 文件")
            return False
        except subprocess.TimeoutExpired:
            logger.warning("mvn compile 超时(%ss)，使用已有 class 文件", timeout)
            return False
        except OSError as exc:
            # 权限不足、可执行文件损坏等
            logger.warning("mvn compile 无法启动: %s", exc)
            return False

        if result.returncode != 0:
            logger.warning(
                "mvn compile 返回非零退出码(%s)，使用已有 class 文件", result.returncode
            )
        return result.returncode == 0

    # ── 新增：LLM 辅助可达性分析 ───────────

    def _llm_reachability_analysis(
        self, finding: dict[str, Any], call_context: str = ""
    ) -> dict[str, Any]:
        """使用 LLM 分析高危漏洞的可达性。

        仅对 severity 为 critical 或 high 的漏洞启用，
        通过 LLM 分析调用路径和代码上下文判断漏洞是否可达。

        Args:
            finding: 漏洞发现字典
            call_context: 调用路径上下文信息

        Returns:
            增强后的 reachability 信息
        """
        if not self.enable_llm or not self.llm_api_key:
            return {
                "llm_analyzed": False,
                "reason": "LLM 未启用或 API Key 未配置",
            }
        # 出口门禁（问题清单第 9 项）：会把 CVE 描述与调用路径发给第三方端点，
        # 默认拒绝外发，必须由部署方显式放行。
        try:
            assert_egress_allowed(self.llm_endpoint)
        except LlmEgressError as exc:
            return {
                "llm_analyzed": False,
                "reason": f"LLM 出口未放行：{exc}",
            }

        severity = finding.get("severity", "").lower()
        if severity not in ("critical", "high"):
            return {
                "llm_analyzed": False,
                "reason": f"严重级别 {severity} 低于阈值 (critical/high)",
            }

        prompt = REACHABILITY_PROMPT.format(
            cve_id=finding.get("id", "unknown"),
            package=finding.get("package_name", "unknown"),
            version=finding.get("package_version", "unknown"),
            severity=severity,
            description=finding.get("description", "")[:500],
            call_context=call_context or "无可用的调用路径上下文",
        )

        payload = {
            "model": self.llm_model,
            "messages": [
                {"role": "system", "content": "你是一个安全分析专家，输出严格的 JSON。"},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.3,
            "max_tokens": 500,
            "response_format": {"type": "json_object"},
        }

        try:
            import requests
            resp = requests.post(
                self.llm_endpoint,
                json=payload,
                headers={
                    "Authorization": f"Bearer {self.llm_api_key}",
                    "Content-Type": "application/json",
                },
                timeout=15,
            )
            if resp.status_code == 200:
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                import json
                analysis = json.loads(content)
                return {
                    "llm_analyzed": True,
                    "is_reachable": analysis.get("is_reachable", False),
                    "confidence": analysis.get("confidence", 0.0),
                    "reasoning": analysis.get("reasoning", ""),
                    "llm_model": self.llm_model,
                }
            logger.warning(f"LLM API 返回 {resp.status_code}: {resp.text[:200]}")
        except Exception as e:
            logger.debug(f"LLM 可达性分析失败: {e}")

        return {"llm_analyzed": False, "reason": "LLM 调用失败"}

    # ── 新增：增强的 scan 方法 ─────────────

    def scan_enhanced(
        self,
        project_path: str,
        detected_languages: list[str] | None = None,
    ) -> dict[str, Any]:
        """增强扫描：基础扫描 + 语言支持检查 + 调用图预处理 + LLM 分析。

        Args:
            project_path: 待扫描的项目路径
            detected_languages: 检测到的项目语言列表

        Returns:
            {
                "findings": [...],          # 基础扫描结果
                "language_support": [...],   # 各语言的支持状态和 disclaimer
                "callgraph": {...},          # Java 调用图预处理结果
                "llm_analysis": [...]        # LLM 辅助可达性分析结果
            }
        """
        result: dict[str, Any] = {
            "findings": [],
            "language_support": [],
            "callgraph": {},
            "llm_analysis": [],
        }

        # 1. 语言支持检查
        if detected_languages:
            result["language_support"] = self.check_language_support(detected_languages)

        # 2. 检测 Java 项目并预处理调用图
        if detected_languages and "java" in [lang.lower() for lang in (detected_languages or [])]:
            if self.enable_callgraph_preprocess:
                result["callgraph"] = self._preprocess_java_callgraph(project_path)

        # 3. 执行基础扫描
        try:
            base_findings = self.scan(project_path)
            result["findings"] = base_findings
        except Exception as e:
            logger.error(f"DepReach 基础扫描失败: {e}")
            result["error"] = str(e)
            return result

        # 4. LLM 辅助分析（仅对高危漏洞）
        if self.enable_llm and self.llm_api_key:
            for finding in base_findings:
                if finding.get("severity", "").lower() in ("critical", "high"):
                    llm_result = self._llm_reachability_analysis(finding)
                    if llm_result.get("llm_analyzed"):
                        finding["llm_reachability"] = llm_result
                        result["llm_analysis"].append(llm_result)

        # 5. 对未分析语言添加 disclaimer 到每个 finding
        unsupported = [
            ls for ls in result["language_support"]
            if not ls.get("reachability_analyzed")
        ]
        if unsupported:
            disclaimer_text = " | ".join([u["disclaimer"] for u in unsupported])
            for finding in result["findings"]:
                if "disclaimer" not in finding:
                    finding["disclaimer"] = disclaimer_text

        return result

    def scan_mock(self) -> list[dict[str, Any]]:
        """返回模拟的 DepReach 扫描结果（用于测试/演示）。

        Returns:
            模拟的发现列表（含 reachability）
        """
        return [
            {
                "id": "CVE-2025-0001",
                "title": "flask - CVE-2025-0001",
                "description": (
                    "Flask session does not add Vary: Cookie header "
                    "when accessed in some ways."
                ),
                "severity": "medium",
                "cvss_score": 5.5,
                "package_name": "flask",
                "package_version": "0.12.2",
                "fixed_version": "<3.1.3",
                "source": "depreach",
                "purl": "pkg:pypi/flask@0.12.2",
                "cwe": "CWE-200",
                "reachability": {
                    "https://github.com/pallets/flask/commit/abc123": {
                        "is_reachable": True,
                        "functions": ["session.session_accessed", "app.handle_request"],
                        "url": "https://github.com/pallets/flask/commit/abc123",
                    }
                },
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0001"],
            },
            {
                "id": "CVE-2025-0002",
                "title": "requests - CVE-2025-0002",
                "description": "Requests package redirect handling issue.",
                "severity": "high",
                "cvss_score": 7.5,
                "package_name": "requests",
                "package_version": "2.25.0",
                "fixed_version": ">=2.32.0",
                "source": "depreach",
                "purl": "pkg:pypi/requests@2.25.0",
                "cwe": "CWE-601",
                "reachability": {
                    "https://github.com/psf/requests/commit/xyz789": {
                        "is_reachable": False,
                        "functions": [],
                        "url": "https://github.com/psf/requests/commit/xyz789",
                    }
                },
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0002"],
            },
        ]
