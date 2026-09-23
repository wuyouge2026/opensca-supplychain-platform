"""pytest 公共 fixtures。"""

import json
import os
from pathlib import Path
from typing import Any

import pytest

# 服务已改为 fail-closed：缺少必需密钥时导入即失败（与 Java/compose/Helm 一致）。
# 测试环境显式提供测试用密钥，并保持"认证关闭"模式（现有用例按未认证调用编写）。
os.environ.setdefault("OPENSCA_JWT_SECRET", "pytest-secret-0123456789abcdefghijklmn")
os.environ.setdefault("OPENSCA_REQUIRE_AUTH", "false")
# 加固后应用不再内置默认/弱口令用户，而认证类用例需要真实用户才能登录：
# 这里提供测试用户表（仅测试环境生效，生产由部署方通过环境变量注入真实用户）
os.environ.setdefault(
    "OPENSCA_USERS",
    json.dumps({"admin": {"password": "pytest-admin-Passw0rd", "role": "admin", "name": "测试管理员"}}),
)

from opensca_scanner.cli.opensca_wrapper import OpenSCAWrapper
from opensca_scanner.core.models import Component, Vulnerability
from opensca_scanner.core.pipeline import Pipeline
from opensca_scanner.core.rules.cn_vuln import CNVulnRule


@pytest.fixture
def sample_opensca_json() -> dict[str, Any]:
    """返回 OpenSCA CLI 输出样例数据字典。

    模拟一个 Java 项目的扫描输出，包含 log4j-core 等多个组件和漏洞。
    """
    return {
        "info": {
            "tool": "opensca-cli",
            "version": "v3.0.11",
            "time": "2025-07-18T14:30:00Z",
        },
        "depends": [
            {
                "name": "log4j-core",
                "vendor": "org.apache.logging.log4j",
                "version": "2.14.1",
                "language": "java",
                "path": ["/project/pom.xml"],
                "licenses": [{"name": "Apache-2.0"}],
                "vulnerabilities": [
                    {
                        "id": "CUSTOM-ID-0003",
                        "cve_id": "CVE-2021-44228",
                        "cnnvd_id": "CNNVD-202112-799",
                        "cnvd_id": "CNVD-2021-100238",
                        "name": "Apache Log4j2 远程代码执行漏洞",
                        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features...",
                        "suggestion": "升级至 2.15.0 或更高版本",
                        "security_level_id": 1,
                        "exploit_level_id": 1,
                        "version": "[2.0-beta9,2.12.2)||[2.13.0,2.15.0)",
                    },
                    {
                        "id": "CUSTOM-ID-0005",
                        "cve_id": "CVE-2021-45105",
                        "cnnvd_id": "CNNVD-202112-1493",
                        "cnvd_id": "CNVD-2021-101661",
                        "name": "Apache Log4j2 拒绝服务漏洞",
                        "description": "Uncontrolled recursion from self-referential lookups...",
                        "suggestion": "升级至 2.17.0 或 2.12.3",
                        "security_level_id": 2,
                        "exploit_level_id": 0,
                        "version": "[2.0.0,2.12.3)||[2.13.0,2.17.0)",
                    },
                ],
            },
            {
                "name": "jackson-databind",
                "vendor": "com.fasterxml.jackson.core",
                "version": "2.9.8",
                "language": "java",
                "path": ["/project/pom.xml"],
                "licenses": [{"name": "Apache-2.0"}],
                "vulnerabilities": [],
            },
            {
                "name": "guava",
                "vendor": "com.google.guava",
                "version": "30.0-jre",
                "language": "java",
                "path": ["/project/pom.xml"],
                "licenses": [{"name": "Apache-2.0"}],
                "vulnerabilities": [],
            },
            {
                "name": "log4j-core",
                "vendor": "org.apache.logging.log4j",
                "version": "2.14.1",
                "language": "java",
                "path": ["/project/lib/log4j-core.jar"],
                "licenses": [{"name": "Apache-2.0"}],
                "vulnerabilities": [
                    {
                        "id": "CUSTOM-ID-0003",
                        "cve_id": "CVE-2021-44228",
                        "cnnvd_id": "CNNVD-202112-799",
                        "cnvd_id": "CNVD-2021-100238",
                        "name": "Apache Log4j2 远程代码执行漏洞",
                        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features...",
                        "suggestion": "升级至 2.15.0 或更高版本",
                        "security_level_id": 1,
                        "exploit_level_id": 1,
                        "version": "[2.0-beta9,2.12.2)||[2.13.0,2.15.0)",
                    },
                ],
            },
        ],
    }


@pytest.fixture
def sample_component() -> Component:
    """返回一个 Component 实例用于测试。"""
    return Component(
        name="log4j-core",
        vendor="org.apache.logging.log4j",
        version="2.14.1",
        language="java",
        paths=["/project/pom.xml"],
        license_name="Apache-2.0",
        license_spdx_id="Apache-2.0",
    )


@pytest.fixture
def sample_vulnerability() -> Vulnerability:
    """返回一个 Vulnerability 实例用于测试。"""
    return Vulnerability(
        id="CUSTOM-ID-0003",
        cve_id="CVE-2021-44228",
        cnnvd_id="CNNVD-202112-799",
        cnvd_id="CNVD-2021-100238",
        name="Apache Log4j2 远程代码执行漏洞",
        description="Log4Shell 远程代码执行漏洞",
        suggestion="升级至 2.15.0 或更高版本",
        attack_type="远程",
        release_date="2021-12-10",
        security_level_id=1,
        exploit_level_id=1,
        source="opensca",
        affected_version="[2.0-beta9,2.12.2)||[2.13.0,2.15.0)",
    )


@pytest.fixture
def mock_opensca_wrapper() -> OpenSCAWrapper:
    """返回一个 mock 模式的 OpenSCAWrapper 实例。"""
    return OpenSCAWrapper(
        cli_path="opensca-cli",
        timeout=30,
        mock=True,
    )


@pytest.fixture
def cn_vuln_rule() -> CNVulnRule:
    """返回初始化的 CNVulnRule（使用测试数据路径）。"""
    rules_dir = (
        Path(__file__).parent.parent
        / "opensca_scanner"
        / "rules"
        / "cn_vuln_db.json"
    )
    return CNVulnRule(db_path=str(rules_dir))


@pytest.fixture
def pipeline_with_cn_vuln(cn_vuln_rule: CNVulnRule) -> Pipeline:
    """返回注册了 CNVulnRule 的 Pipeline 实例。"""
    pipeline = Pipeline()
    pipeline.register_rule(cn_vuln_rule)
    return pipeline


@pytest.fixture
def demo_data_file() -> str:
    """创建临时 demo 数据 JSON 文件。"""
    import json
    import tempfile

    demo_data = [
        {
            "id": "CUSTOM-ID-0003",
            "cve_id": "CVE-2021-44228",
            "cnnvd_id": "CNNVD-202112-799",
            "cnvd_id": "CNVD-2021-100238",
            "name": "Apache Log4j2 远程代码执行漏洞",
            "description": "Log4Shell 远程代码执行漏洞",
            "suggestion": "升级至 2.15.0 或更高版本",
            "attack_type": "远程",
            "release_date": "2021-12-10",
            "security_level_id": 1,
            "exploit_level_id": 1,
            "product": "log4j-core",
            "version": "2.14.1",
            "vendor": "org.apache.logging.log4j",
            "language": "java",
        },
        {
            "id": "CUSTOM-ID-0005",
            "cve_id": "CVE-2021-45105",
            "cnnvd_id": "CNNVD-202112-1493",
            "cnvd_id": "CNVD-2021-101661",
            "name": "Apache Log4j2 拒绝服务漏洞",
            "description": "Uncontrolled recursion from self-referential lookups",
            "suggestion": "升级至 2.17.0 或 2.12.3",
            "security_level_id": 2,
            "exploit_level_id": 0,
            "product": "log4j-core",
            "version": "2.14.1",
            "vendor": "org.apache.logging.log4j",
            "language": "java",
        },
        {
            "id": "CUSTOM-ID-0010",
            "cve_id": "CVE-2020-25649",
            "name": "Jackson XML 外部实体注入漏洞",
            "description": "A flaw was found in FasterXML Jackson XML",
            "suggestion": "升级至 2.10.5.1 或更高版本",
            "security_level_id": 2,
            "exploit_level_id": 1,
            "product": "jackson-databind",
            "version": "2.9.8",
            "vendor": "com.fasterxml.jackson.core",
            "language": "java",
        },
    ]
    # 使用 NamedTemporaryFile 创建临时文件
    tmp = tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        delete=False,
        encoding="utf-8",
    )
    json.dump(demo_data, tmp, ensure_ascii=False)
    tmp_path = tmp.name
    tmp.close()
    yield tmp_path
    # 清理
    import os
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
