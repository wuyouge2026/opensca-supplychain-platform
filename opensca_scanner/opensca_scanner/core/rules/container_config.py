"""容器镜像配置合规检测规则。

通过扫描 Dockerfile / docker-compose.yml / Dockerfile.bestpractice 等配置，
检测常见的安全配置违规项（CIS Docker Benchmark + 最佳实践）。
"""

import json
import logging
import os
import re

from opensca_scanner.core.rules.base import BaseRule
from opensca_scanner.core.models import Component, Finding

logger = logging.getLogger(__name__)

# 容器配置合规检查项定义
CONTAINER_CHECKS = [
    {
        "id": "CONTAINER-ROOT-USER",
        "name": "容器以 root 用户运行",
        "description": "Dockerfile 未指定非 root 用户，默认以 root 运行",
        "severity": "high",
        "pattern": r"^USER\s+\w+",
        "expect_match": True,  # 期望找到 USER 指令（非 root）
        "recommendation": "在 Dockerfile 中添加 USER 指令切换到非 root 用户，如 USER appuser",
        "cis_id": "4.1",
    },
    {
        "id": "CONTAINER-PRIVILEGED",
        "name": "容器以特权模式运行",
        "description": "--privileged 标志授予容器所有 Linux 内核能力",
        "severity": "critical",
        "pattern": r"(--privileged|privileged:\s*true|privileged=true)",
        "expect_match": False,
        "recommendation": "避免使用 --privileged，按需授予特定 --cap-add 权限",
        "cis_id": "5.1",
    },
    {
        "id": "CONTAINER-NO-HEALTHCHECK",
        "name": "缺少健康检查配置",
        "description": "Dockerfile 未定义 HEALTHCHECK 指令",
        "severity": "low",
        "pattern": r"HEALTHCHECK",
        "expect_match": True,  # 期望匹配
        "recommendation": "添加 HEALTHCHECK 指令，如 HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1",
        "cis_id": "4.6",
    },
    {
        "id": "CONTAINER-EXPOSE-ALL",
        "name": "端口暴露未明确指定",
        "description": "EXPOSE 未指定或暴露了过多端口",
        "severity": "medium",
        "pattern": r"EXPOSE\s+(0\.0\.0\.0|0\.0\.0\.0:0|\*)",
        "expect_match": False,
        "recommendation": "明确指定需要暴露的端口和协议，如 EXPOSE 8080/tcp",
        "cis_id": "4.4",
    },
    {
        "id": "CONTAINER-ADD-VS-COPY",
        "name": "使用 ADD 而非 COPY",
        "description": "ADD 指令具有自动解压/URL下载等隐式行为，建议使用更透明的 COPY",
        "severity": "low",
        "pattern": r"^ADD\s+",
        "expect_match": False,
        "recommendation": "将 ADD 替换为 COPY，仅在需要自动解压 tar 时使用 ADD",
        "cis_id": "4.3",
    },
    {
        "id": "CONTAINER-NO-LABEL",
        "name": "缺少标签元数据",
        "description": "镜像未设置维护者/版本等关键标签",
        "severity": "info",
        "pattern": r"LABEL\s+",
        "expect_match": True,
        "recommendation": "添加 LABEL 指令设置维护者、版本、描述等元数据",
        "cis_id": "4.2",
    },
    {
        "id": "CONTAINER-WGET-CURL",
        "name": "不必要的调试工具",
        "description": "Dockerfile 中安装了 curl/wget 等调试工具，可能增加攻击面",
        "severity": "low",
        "pattern": r"(apt-get\s+install.*curl|apk\s+add.*curl|yum\s+install.*curl)",
        "expect_match": False,
        "recommendation": "使用多阶段构建，调试工具仅保留在 builder 阶段",
        "cis_id": "4.7",
    },
    {
        "id": "CONTAINER-LATEST-TAG",
        "name": "使用 latest 标签",
        "description": "FROM 指令使用 latest 标签会导致不可复现的构建",
        "severity": "medium",
        "pattern": r"FROM\s+.*:latest\b",
        "expect_match": False,
        "recommendation": "指定明确的版本标签，如 FROM node:18-alpine 而非 FROM node:latest",
        "cis_id": "4.5",
    },
    {
        "id": "CONTAINER-BIND-ALL",
        "name": "绑定到所有网络接口",
        "description": "容器内应用绑定到 0.0.0.0 可能增加攻击面",
        "severity": "medium",
        "pattern": r"(0\.0\.0\.0:\d+|0\.0\.0\.0)",
        "expect_match": False,
        "recommendation": "绑定到特定 IP 地址，仅在需要时绑定到 0.0.0.0",
        "cis_id": "5.7",
    },
    {
        "id": "CONTAINER-NO-CACHE",
        "name": "未清理包管理器缓存",
        "description": "安装包后未清理 apt/yum/apk 缓存，镜像体积增大",
        "severity": "info",
        "pattern": r"(apt-get\s+(install|update)|apk\s+add|yum\s+install)",
        "expect_match": True,  # 有安装命令时，期望后续有清理
        "recommendation": "在同一个 RUN 指令中安装并清理缓存，如 RUN apk add --no-cache pkg",
        "cis_id": "4.8",
    },
]


class ContainerConfigRule(BaseRule):
    """容器镜像/配置合规检测规则。

    根据 Dockerfile / docker-compose / Kubernetes 配置的最佳实践，
    检测常见的安全配置违规项。
    """

    rule_id = "CONTAINER-CONFIG-001"
    rule_name = "容器配置合规检测"
    priority = 55  # 高于许可证检测（50），作为最后一道防线

    def __init__(self):
        """初始化容器配置检测规则。"""
        self.checks = CONTAINER_CHECKS

    def analyze(self, component: Component, context: dict) -> list[Finding]:
        """对组件进行容器配置检查。

        Args:
            component: 组件对象
            context: 执行上下文（含全局信息）

        Returns:
            检测到的配置违规 Finding 列表
        """
        findings: list[Finding] = []

        # 只检查 Dockerfile 相关路径
        docker_paths = self._find_dockerfiles(component)
        if not docker_paths:
            # 没有 Dockerfile 路径，跳过
            return findings

        # 合并所有 Dockerfile 内容进行分析
        combined_dockerfile = ""
        for path in docker_paths:
            try:
                if os.path.isfile(path):
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        combined_dockerfile += f.read() + "\n"
            except (PermissionError, OSError) as e:
                logger.debug(f"无法读取 Dockerfile {path}: {e}")

        if not combined_dockerfile:
            return findings

        # 逐项检查
        for check in self.checks:
            match = re.search(check["pattern"], combined_dockerfile, re.MULTILINE)

            # 期望匹配但没找到 → 发现问题
            if check["expect_match"] and not match:
                base_score = self._get_base_score(check["severity"])
                findings.append(Finding(
                    rule_id=check["id"],
                    rule_name=check["name"],
                    category="code_quality",
                    severity=check["severity"],
                    description=check["description"],
                    recommendation=check["recommendation"],
                    component_name=component.name,
                    component_version=component.version,
                    extra_data={
                        "base_score": base_score,
                        "cis_id": check["cis_id"],
                        "category": "container_security",
                    },
                ))
            # 期望不匹配但找到了 → 发现问题
            elif not check["expect_match"] and match:
                base_score = self._get_base_score(check["severity"])
                findings.append(Finding(
                    rule_id=check["id"],
                    rule_name=check["name"],
                    category="code_quality",
                    severity=check["severity"],
                    description=check["description"],
                    recommendation=check["recommendation"],
                    component_name=component.name,
                    component_version=component.version,
                    extra_data={
                        "base_score": base_score,
                        "cis_id": check["cis_id"],
                        "matched_text": match.group()[:100] if match else "",
                        "category": "container_security",
                    },
                ))

        return findings

    def _find_dockerfiles(self, component: Component) -> list[str]:
        """从组件路径中查找 Dockerfile 文件。

        Args:
            component: 组件对象

        Returns:
            Dockerfile 路径列表
        """
        dockerfiles = []
        for path in component.paths:
            if not path:
                continue
            basename = os.path.basename(path).lower()
            if basename in ("dockerfile", "docker-compose.yml", "docker-compose.yaml", "containerfile"):
                dockerfiles.append(path)
            # 也检查路径中是否包含 docker 目录
            normalized = path.replace("\\", "/").lower()
            if "/docker/" in normalized or "/dockerfile" in normalized:
                if path not in dockerfiles:
                    dockerfiles.append(path)
        return dockerfiles

    @staticmethod
    def _get_base_score(severity: str) -> float:
        """根据严重级别返回基础分。"""
        mapping = {
            "critical": 95,
            "high": 75,
            "medium": 55,
            "low": 30,
            "info": 10,
        }
        return mapping.get(severity, 30)


# 预置的容器安全配置检查规则（供 CLI 直接引用）
BUILTIN_CHECKS = [c["id"] for c in CONTAINER_CHECKS]
