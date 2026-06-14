"""Webhook 处理器单元测试。"""

import json

from opensca_scanner.core.analysis.webhook_handler import (
    _normalize_ref,
    _verify_github_signature,
    extract_repo_path,
    parse_payload,
)


class TestParseGitLabPayload:
    """GitLab Webhook payload 解析测试。"""

    GITLAB_PUSH_PAYLOAD = {
        "object_kind": "push",
        "ref": "refs/heads/main",
        "checkout_sha": "abc123def456",
        "commits": [{"id": "abc123def456", "message": "Fix bug"}],
        "project": {
            "name": "my-project",
            "git_http_url": "https://gitlab.example.com/team/my-project.git",
            "git_ssh_url": "git@gitlab.example.com:team/my-project.git",
        },
    }

    def test_parse_gitlab_push(self):
        """解析 GitLab push 事件。"""
        payload = parse_payload(
            "gitlab",
            json.dumps(self.GITLAB_PUSH_PAYLOAD).encode(),
            {"x-gitlab-event": "Push Hook"},
        )
        assert payload is not None
        assert payload["provider"] == "gitlab"
        assert payload["event"] == "Push Hook"
        assert payload["branch"] == "main"
        assert payload["commit_id"] == "abc123def456"
        assert "my-project" in payload["repo_url"]

    def test_parse_gitlab_push_with_token(self):
        """GitLab push 事件带 token 验证。"""
        payload = parse_payload(
            "gitlab",
            json.dumps(self.GITLAB_PUSH_PAYLOAD).encode(),
            {"x-gitlab-event": "Push Hook", "x-gitlab-token": "mysecret"},
            secret="mysecret",
        )
        assert payload is not None

    def test_parse_gitlab_push_wrong_token(self):
        """GitLab push 事件 token 错误应返回 None。"""
        payload = parse_payload(
            "gitlab",
            json.dumps(self.GITLAB_PUSH_PAYLOAD).encode(),
            {"x-gitlab-event": "Push Hook", "x-gitlab-token": "wrong"},
            secret="mysecret",
        )
        assert payload is None

    def test_parse_gitlab_merge_request(self):
        """解析 GitLab MR 事件。"""
        mr_payload = {
            "object_kind": "merge_request",
            "object_attributes": {
                "iid": 42,
                "title": "Add new feature",
                "source_branch": "feature-1",
                "source": {
                    "name": "my-project",
                    "git_http_url": "https://gitlab.example.com/team/my-project.git",
                    "path_with_namespace": "team/my-project",
                },
                "last_commit": {"id": "def789"},
            },
        }
        payload = parse_payload(
            "gitlab",
            json.dumps(mr_payload).encode(),
            {"x-gitlab-event": "Merge Request Hook"},
        )
        assert payload is not None
        assert payload["event"] == "Merge Request Hook"
        assert payload["branch"] == "feature-1"
        assert payload["mr_id"] == 42


class TestParseGitHubPayload:
    """GitHub Webhook payload 解析测试。"""

    GITHUB_PUSH_PAYLOAD = {
        "ref": "refs/heads/main",
        "head_commit": {"id": "abc123", "message": "Update code"},
        "repository": {
            "name": "my-repo",
            "full_name": "org/my-repo",
            "clone_url": "https://github.com/org/my-repo.git",
            "ssh_url": "git@github.com:org/my-repo.git",
        },
    }

    def test_parse_github_push(self):
        """解析 GitHub push 事件。"""
        payload = parse_payload(
            "github",
            json.dumps(self.GITHUB_PUSH_PAYLOAD).encode(),
            {"x-github-event": "push"},
        )
        assert payload is not None
        assert payload["provider"] == "github"
        assert payload["branch"] == "main"
        assert payload["commit_id"] == "abc123"

    def test_parse_github_pull_request(self):
        """解析 GitHub PR 事件。"""
        pr_payload = {
            "action": "opened",
            "pull_request": {
                "number": 7,
                "title": "Fix critical bug",
                "head": {
                    "ref": "fix-bug",
                    "sha": "fix789",
                    "repo": {
                        "name": "my-repo",
                        "full_name": "org/my-repo",
                        "clone_url": "https://github.com/org/my-repo.git",
                    },
                },
            },
        }
        payload = parse_payload(
            "github",
            json.dumps(pr_payload).encode(),
            {"x-github-event": "pull_request"},
        )
        assert payload is not None
        assert payload["event"] == "pull_request"
        assert payload["branch"] == "fix-bug"
        assert payload["pr_id"] == 7


class TestSignatureVerification:
    """签名验证测试。"""

    def test_github_signature_valid(self):
        """有效签名验证通过。"""
        body = b'{"test": true}'
        secret = "mysecret"
        import hashlib
        import hmac
        expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        assert _verify_github_signature(body, expected, secret)

    def test_github_signature_invalid(self):
        """无效签名验证失败。"""
        body = b'{"test": true}'
        assert not _verify_github_signature(body, "sha256=wrong", "secret")
        assert not _verify_github_signature(body, "", "secret")

    def test_parse_github_with_signature(self):
        """带签名验证的 GitHub payload 解析。"""
        body = json.dumps({"ref": "refs/heads/main", "head_commit": {"id": "a"}, "repository": {"name": "r", "clone_url": "https://github.com/o/r.git"}})
        import hashlib
        import hmac
        sig = "sha256=" + hmac.new(b"secret", body.encode(), hashlib.sha256).hexdigest()
        payload = parse_payload(
            "github",
            body.encode(),
            {"x-github-event": "push", "x-hub-signature-256": sig},
            secret="secret",
        )
        assert payload is not None


class TestHelpers:
    """辅助函数测试。"""

    def test_normalize_ref_branch(self):
        assert _normalize_ref("refs/heads/feature-x") == "feature-x"

    def test_normalize_ref_tag(self):
        assert _normalize_ref("refs/tags/v1.0") == "v1.0"

    def test_extract_repo_path_https(self):
        path = extract_repo_path("https://github.com/org/my-repo.git")
        assert path == "org/my-repo"

    def test_extract_repo_path_ssh(self):
        path = extract_repo_path("git@github.com:org/my-repo.git")
        assert path == "org/my-repo"

    def test_parse_unsupported_provider(self):
        payload = parse_payload("bitbucket", b"{}", {})
        assert payload is None

    def test_parse_invalid_json(self):
        payload = parse_payload("gitlab", b"not json", {})
        assert payload is None
