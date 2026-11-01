"""``core.scan_guard`` 单元测试（仅依赖标准库，可直接 ``python -m unittest`` 运行）。"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from opensca_scanner.core.scan_guard import (  # noqa: E402
    UnsafeInputError,
    assert_allowed_input_path,
    assert_allowed_module_path,
    assert_allowed_tool_path,
    assert_safe_outbound_url,
    safe_audit_log_path,
    select_verified_webhook_config,
    validate_scan_request_paths,
)


class TestOutboundUrlGuard(unittest.TestCase):
    """出站 URL 护栏：只放行公网 http(s)。"""

    def test_public_ip_literal_Allowed(self):
        assert_safe_outbound_url("https://8.8.8.8/api", purpose="回调")

    def test_allowlisted_host_Allowed(self):
        with mock.patch.dict(
            os.environ, {"OPENSCA_ALLOWED_OUTBOUND_HOSTS": "gitlab.corp,10.0.0.9"}, clear=False
        ):
            assert_safe_outbound_url("http://gitlab.corp/hook", purpose="Webhook")
            assert_safe_outbound_url("http://10.0.0.9/hook", purpose="Webhook")

    def test_non_http_scheme_Rejected(self):
        for url in ("file:///etc/passwd", "ftp://example.com/x", "gopher://127.0.0.1:1/"):
            with self.subTest(url=url), self.assertRaises(UnsafeInputError):
                assert_safe_outbound_url(url)

    def test_loopback_and_private_Rejected(self):
        for url in (
            "http://127.0.0.1:8000/x",
            "http://[::1]:8000/x",
            "http://10.0.0.5/x",
            "http://192.168.1.10/x",
            "http://172.16.3.4/x",
            "http://localhost/x",
        ):
            with self.subTest(url=url), self.assertRaises(UnsafeInputError):
                assert_safe_outbound_url(url)

    def test_metadata_address_Rejected(self):
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
        ):
            with self.subTest(url=url), self.assertRaises(UnsafeInputError):
                assert_safe_outbound_url(url)

    def test_empty_url_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_safe_outbound_url("   ")


class TestPathGuard(unittest.TestCase):
    """工具路径与输入路径护栏。"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.allowed_dir = self.root / "tools"
        self.outside_dir = self.root / "outside"
        self.allowed_dir.mkdir()
        self.outside_dir.mkdir()
        self.tool = self.allowed_dir / "trivy"
        self.tool.write_text("#!/bin/sh\n", encoding="utf-8")
        self.tool.chmod(0o755)
        self.outside_tool = self.outside_dir / "evil"
        self.outside_tool.write_text("#!/bin/sh\n", encoding="utf-8")
        self.outside_tool.chmod(0o755)
        self._env = mock.patch.dict(
            os.environ,
            {
                "OPENSCA_TOOL_ROOTS": str(self.allowed_dir),
                "OPENSCA_INPUT_ROOTS": str(self.allowed_dir),
            },
            clear=False,
        )
        self._env.start()

    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    def test_empty_path_Allowed(self):
        assert_allowed_tool_path("")
        assert_allowed_input_path("")

    def test_tool_inside_root_Allowed(self):
        assert_allowed_tool_path(str(self.tool), field="trivy_path")

    def test_tool_outside_root_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_allowed_tool_path(str(self.outside_tool), field="trivy_path")

    def test_tool_relative_path_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_allowed_tool_path("tools/trivy")

    def test_tool_missing_file_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_allowed_tool_path(str(self.allowed_dir / "nope"))

    def test_tool_traversal_Rejected(self):
        traversal = str(self.allowed_dir / ".." / "outside" / "evil")
        with self.assertRaises(UnsafeInputError):
            assert_allowed_tool_path(traversal)

    @unittest.skipIf(os.name == "nt", "Windows 上 os.access(X_OK) 对任意存在文件均返回 True")
    def test_tool_not_executable_Rejected(self):
        plain = self.allowed_dir / "not-exec.sh"
        plain.write_text("data\n", encoding="utf-8")
        plain.chmod(0o644)
        with self.assertRaises(UnsafeInputError):
            assert_allowed_tool_path(str(plain))

    def test_input_outside_root_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_allowed_input_path(str(self.outside_dir / "rules.yaml"), field="custom_rules_path")

    def test_input_inside_root_Allowed(self):
        assert_allowed_input_path(str(self.allowed_dir / "rules.yaml"), field="custom_rules_path")


class TestValidateScanRequestPaths(unittest.TestCase):
    """扫描请求整体校验。"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self._env = mock.patch.dict(
            os.environ,
            {
                "OPENSCA_TOOL_ROOTS": str(self.root),
                "OPENSCA_INPUT_ROOTS": str(self.root),
            },
            clear=False,
        )
        self._env.start()
    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    class _Req:
        def __init__(self, **kwargs):
            self.trivy_path = ""
            self.semgrep_path = ""
            self.depreach_path = ""
            self.osvscanner_path = ""
            self.jelly_path = ""
            self.dast_path = ""
            self.iast_path = ""
            self.fuzzing_path = ""
            self.custom_rules_path = ""
            self.cn_vuln_db = ""
            self.ai_model_path = ""
            self.jelly_vulns_path = ""
            self.iast_report_path = ""
            self.fuzzing_corpus_path = ""
            self.fingerprint_db_path = ""
            for key, value in kwargs.items():
                setattr(self, key, value)

    def test_all_empty_Allowed(self):
        validate_scan_request_paths(self._Req())

    def test_paths_inside_root_Allowed(self):
        tool = self.root / "trivy"
        tool.write_text("#!/bin/sh\n", encoding="utf-8")
        tool.chmod(0o755)
        validate_scan_request_paths(
            self._Req(
                trivy_path=str(tool),
                custom_rules_path=str(self.root / "rules"),
                ai_model_path=str(self.root / "model"),
            )
        )

    def test_path_outside_root_Rejected(self):
        outside = str(Path(os.path.realpath(os.sep)) / "proc" / "self" / "root")
        with self.assertRaises(UnsafeInputError):
            validate_scan_request_paths(self._Req(depreach_path=outside))


class TestSafeAuditLogPath(unittest.TestCase):
    """审计日志路径必须收敛到任务输出目录。"""

    def test_disabled_returns_empty(self):
        self.assertEqual(safe_audit_log_path("", "/app/output/x"), "")

    def test_client_path_is_ignored(self):
        out = safe_audit_log_path("/etc/cron.d/evil", "/app/output/x")
        self.assertTrue(out.startswith(os.path.realpath("/app/output/x") + os.sep))
        self.assertEqual(os.path.basename(out), "scan-audit.log")

    def test_relative_output_dir_resolved(self):
        out = safe_audit_log_path("./audit.log", "./output")
        self.assertEqual(out, os.path.join(os.path.realpath("./output"), "scan-audit.log"))


class TestWebhookConfigSelection(unittest.TestCase):
    """Webhook 配置选择必须 fail-closed。"""

    def test_no_config_ReturnsNone(self):
        config, payload = select_verified_webhook_config([], "github", b"{}", {}, lambda *a: {"ok": 1})
        self.assertIsNone(config)
        self.assertIsNone(payload)

    def test_empty_secret_never_skips_verification(self):
        calls = []

        def fake_parse(provider, body, headers, secret):
            calls.append(secret)
            return {"repo_url": "http://x"}

        config, payload = select_verified_webhook_config(
            [{"id": "c1", "provider": "github", "secret": ""}], "github", b"{}", {}, fake_parse
        )
        self.assertEqual(calls, [], "密钥为空时不得调用验签（也就不得跳过校验）")
        self.assertIsNone(config)
        self.assertIsNone(payload)

    def test_valid_secret_ReturnsPayload(self):
        def fake_parse(provider, body, headers, secret):
            return {"repo_url": "http://x"} if secret == "good" else None

        configs = [{"id": "c1", "provider": "github", "secret": "good"}]
        config, payload = select_verified_webhook_config(configs, "github", b"{}", {}, fake_parse)
        self.assertIsNotNone(config)
        self.assertEqual(config["id"], "c1")
        self.assertIsNotNone(payload)

    def test_wrong_signature_ReturnsNone(self):
        configs = [{"id": "c1", "provider": "github", "secret": "good"}]
        config, payload = select_verified_webhook_config(configs, "github", b"{}", {}, lambda *a: None)
        self.assertIsNone(config)
        self.assertIsNone(payload)

    def test_skips_empty_secret_and_picks_valid_config(self):
        seen = []

        def fake_parse(provider, body, headers, secret):
            seen.append(secret)
            return {"repo_url": "http://x"} if secret == "second" else None

        configs = [
            {"id": "empty", "provider": "gitlab", "secret": "  "},
            {"id": "second", "provider": "gitlab", "secret": "second"},
        ]
        config, payload = select_verified_webhook_config(configs, "gitlab", b"{}", {}, fake_parse)
        self.assertEqual(seen, ["second"])
        self.assertEqual(config["id"], "second")

    def test_wrong_provider_ReturnsNone(self):
        configs = [{"id": "c1", "provider": "github", "secret": "good"}]
        config, payload = select_verified_webhook_config(configs, "gitlab", b"{}", {}, lambda *a: {"x": 1})
        self.assertIsNone(config)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestModulePathGuard(unittest.TestCase):
    """G-02：depreach_path 是 Python 模块位置，走独立模块根白名单。"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self._env = mock.patch.dict(
            os.environ,
            {"OPENSCA_MODULE_ROOTS": str(self.root)},
            clear=False,
        )
        self._env.start()

    def tearDown(self):
        self._env.stop()
        self._tmp.cleanup()

    def test_module_dir_inside_root_Allowed(self):
        assert_allowed_module_path(str(self.root / "depreach"), field="depreach_path")

    def test_module_file_falls_back_to_parent_Allowed(self):
        # 实测踩坑：console 脚本 / depreach.py 文件路径传入时按其所在目录校验
        f = self.root / "depreach.py"
        f.write_text("def run(*a, **k):\n    return {}\n", encoding="utf-8")
        assert_allowed_module_path(str(f), field="depreach_path")

    def test_module_outside_root_Rejected(self):
        with self.assertRaises(UnsafeInputError):
            assert_allowed_module_path(str(Path(os.path.realpath(os.sep)) / "proc" / "self" / "root"), field="depreach_path")

    def test_validate_request_uses_module_roots(self):
        validate_scan_request_paths(
            TestValidateScanRequestPaths._Req(depreach_path=str(self.root / "depreach"))
        )
