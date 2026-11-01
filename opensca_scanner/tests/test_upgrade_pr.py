"""R-02 升级 PR 生成器单元测试（HTTP 全 mock，不依赖任何外部平台）。"""

import pytest

from opensca_scanner.core.upgrade_pr import (
    GitLabProvider,
    GitHubProvider,
    build_patch_plan,
    render_pr_text,
)


LOG4J_VULNS = [
    {"affected_version": "[2.0.0,2.15.0)", "cve_id": "CVE-2021-44228"},
]


class TestBuildPatchPlan:
    def test_maven_pom_plan(self):
        plan = build_patch_plan(
            "pom.xml", "org.apache.logging.log4j:log4j-core", "2.14.1", LOG4J_VULNS,
            {"project_name": "demo", "scan_id": 77},
        )
        assert plan["strategy"] == "minimal-bump"
        assert plan["suggested_version"] == "2.15.0"
        assert plan["manifest_type"] == "maven"
        assert "log4j-core" in plan["branch"]
        assert "<version>2.14.1</version>" in plan["old_snippet"]
        assert "<version>2.15.0</version>" in plan["new_snippet"]
        assert plan["commit_message"].startswith("fix(deps):")

    def test_npm_plan_caret_version(self):
        plan = build_patch_plan(
            "web/package.json", "lodash", "4.17.20",
            [{"affected_version": "<4.17.21", "cve_id": "CVE-2020-8203"}],
        )
        assert plan["manifest_type"] == "npm"
        assert plan["new_snippet"] == '"lodash": "^4.17.21"'

    def test_manual_strategy_no_patch(self):
        plan = build_patch_plan("pom.xml", "x", "1.0",
                                [{"affected_version": "*", "cve_id": "CVE-1"}])
        assert plan["strategy"] == "manual"
        assert plan["patch"] is None


class TestRenderPrText:
    def test_conventional_commit_and_verdict_note(self):
        pr = render_pr_text("lodash", "4.17.20", "4.17.21", "首个不受影响版本",
                            ["CVE-2020-8203"], {"scan_id": 77, "project_name": "demo"})
        assert pr["commit_message"].startswith("fix(deps): upgrade lodash")
        assert "CVE-2020-8203" in pr["body"]
        assert "#77" in pr["body"]
        assert "verdict" in pr["body"]
        assert pr["title"].startswith("fix(deps):")


class TestGitHubProvider:
    def test_create_pull_request(self):
        calls = []

        def fake_http(method, url, token, body=None, gitlab=False):
            calls.append((method, url, token, body))
            return 201, {"html_url": "https://github.com/o/r/pull/1", "number": 1}

        provider = GitHubProvider("token-1", "o/r", http=fake_http)
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)
        out = provider.create_pull_request(plan, base_branch="develop")
        assert out["number"] == 1
        method, url, token, body = calls[0]
        assert url.endswith("/repos/o/r/pulls")
        assert token == "token-1"
        assert body["head"].startswith("opensca-upgrade/")
        assert body["base"] == "develop"

    def test_http_error_raises(self):
        provider = GitHubProvider("t", "o/r", http=lambda *a, **k: (422, {"message": "bad"}))
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)
        with pytest.raises(RuntimeError, match="422"):
            provider.create_pull_request(plan)


class TestGitLabProvider:
    def test_create_merge_request(self):
        calls = []

        def fake_http(method, url, token, body=None, gitlab=False):
            calls.append((method, url, token, body, gitlab))
            return 201, {"web_url": "https://gitlab.com/g/p/-/mr/2", "iid": 2}

        provider = GitLabProvider("gl-token", "42", base_url="https://gitlab.example.com/api/v4",
                                  http=fake_http)
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)
        out = provider.create_merge_request(plan, target_branch="main")
        assert out["iid"] == 2
        method, url, token, body, gitlab = calls[0]
        assert "/projects/42/merge_requests" in url
        assert gitlab is True
        assert body["source_branch"].startswith("opensca-upgrade/")
