"""容器镜像配置合规检测规则测试。"""


from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.container_config import (
    CONTAINER_CHECKS,
    ContainerConfigRule,
)


class TestContainerConfigRule:
    """ContainerConfigRule 单元测试。"""

    def test_rule_id(self):
        """规则 ID 正确。"""
        rule = ContainerConfigRule()
        assert rule.rule_id == "CONTAINER-CONFIG-001"

    def test_priority(self):
        """优先级应高于许可证违规。"""
        rule = ContainerConfigRule()
        assert rule.priority == 55  # LicenseCheck 为 50

    def test_no_dockerfile_paths_returns_empty(self):
        """无 Dockerfile 路径时返回空列表。"""
        comp = Component(name="test-pkg", version="1.0", paths=["/src/main.py"])
        rule = ContainerConfigRule()
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_dockerfile_root_user_detected(self):
        """检测到 root 用户运行。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            df_path = os.path.join(tmpdir, "Dockerfile")
            with open(df_path, "w") as f:
                f.write("FROM ubuntu:22.04\nRUN apt-get update\n")
                # 没有 USER 指令 → 默认 root

            comp = Component(name="my-image", version="1.0", paths=[df_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            # 应该检测到缺少健康检查 + root 用户
            finding_ids = {f.rule_id for f in findings}
            assert "CONTAINER-ROOT-USER" in finding_ids

    def test_dockerfile_no_healthcheck_detected(self):
        """检测到缺少 HEALTHCHECK。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            df_path = os.path.join(tmpdir, "Dockerfile")
            with open(df_path, "w") as f:
                f.write("FROM node:18-alpine\nUSER appuser\nEXPOSE 8080\n")

            comp = Component(name="my-image", version="1.0", paths=[df_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            finding_ids = {f.rule_id for f in findings}
            assert "CONTAINER-NO-HEALTHCHECK" in finding_ids

    def test_dockerfile_healthcheck_present(self):
        """有 HEALTHCHECK 时不报告缺失。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            df_path = os.path.join(tmpdir, "Dockerfile")
            with open(df_path, "w") as f:
                f.write("FROM node:18-alpine\nHEALTHCHECK --interval=30s CMD curl -f http://localhost || exit 1\nUSER appuser\n")

            comp = Component(name="my-image", version="1.0", paths=[df_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            finding_ids = {f.rule_id for f in findings}
            assert "CONTAINER-NO-HEALTHCHECK" not in finding_ids

    def test_latest_tag_detected(self):
        """检测到 latest 标签使用。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            df_path = os.path.join(tmpdir, "Dockerfile")
            with open(df_path, "w") as f:
                f.write("FROM python:latest\nUSER appuser\n")

            comp = Component(name="my-image", version="1.0", paths=[df_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            finding_ids = {f.rule_id for f in findings}
            assert "CONTAINER-LATEST-TAG" in finding_ids

    def test_all_checks_have_valid_config(self):
        """所有检查项配置完整。"""
        for check in CONTAINER_CHECKS:
            assert "id" in check
            assert "name" in check
            assert "severity" in check
            assert check["severity"] in ("critical", "high", "medium", "low", "info")
            assert isinstance(check["expect_match"], bool)
            assert "recommendation" in check
            assert check["recommendation"]

    def test_findings_have_extra_data(self):
        """Findings 包含 cis_id 和 category。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            df_path = os.path.join(tmpdir, "Dockerfile")
            with open(df_path, "w") as f:
                f.write("FROM ubuntu:22.04\n")

            comp = Component(name="img", version="1.0", paths=[df_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            for finding in findings:
                assert "cis_id" in finding.extra_data
                assert finding.extra_data["category"] == "container_security"

    def test_priileged_detected(self):
        """检测特权模式。"""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            cf_path = os.path.join(tmpdir, "docker-compose.yml")
            with open(cf_path, "w") as f:
                f.write("version: '3'\nservices:\n  app:\n    privileged: true\n")

            comp = Component(name="compose", version="1.0", paths=[cf_path])
            rule = ContainerConfigRule()
            findings = rule.analyze(comp, {})

            finding_ids = {f.rule_id for f in findings}
            assert "CONTAINER-PRIVILEGED" in finding_ids


class TestContainerConfigIntegration:
    """容器配置集成测试。"""

    def test_enable_via_cli_flag(self):
        """验证 CLI --enable-container-check 标志可识别。"""
        from typer.main import get_command

        from opensca_scanner.cli.entry import app

        # 断言参数表而非渲染文本：--help 的折行受终端宽度影响，CI 上会假失败
        scan = get_command(app).commands["scan"]
        flags = {opt for param in scan.params for opt in param.opts}
        assert "--enable-container-check" in flags or "--enable-container" in flags
        assert "--dast-url" in flags
        assert "--dast-path" in flags
