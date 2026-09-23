"""本轮安全加固的"守卫测试"（仅用标准库，可直接 ``python -m unittest`` 运行）。

不依赖 fastapi/pytest，通过源码级断言锁定关键安全属性，防止整改被回退：

- 内部扫描接口必须要求服务间凭据，且对回调地址/路径参数做校验
- 服务层不得再出现 ``get_current_user if is_auth_required() else ...`` 这类
  "认证开启时仍允许匿名"的 fail-open 依赖写法
- Webhook 必须走"含密钥且验签通过"的 fail-closed 选择逻辑
- 交付配置（compose / Helm / .env.example）的安全默认值必须为 fail-closed
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]  # opensca/
PY_PKG = REPO / "opensca_scanner" / "opensca_scanner"


def read(relative: str) -> str:
    return (PY_PKG / relative).read_text(encoding="utf-8")


def read_repo(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


class TestInternalScannerApi(unittest.TestCase):
    """N-2：内部扫描接口必须 fail-closed。"""

    def setUp(self):
        self.source = read("service/routers/scanner.py")

    def test_router_requires_internal_token(self):
        self.assertIn("dependencies=[Depends(require_internal_token)]", self.source)

    def test_imports_internal_token_dependency(self):
        self.assertIn("require_internal_token", self.source)

    def test_validates_callback_url_and_paths(self):
        self.assertIn("assert_safe_outbound_url(req.callback_url", self.source)
        self.assertIn("validate_scan_request_paths(req)", self.source)

    def test_no_anonymous_endpoints_left(self):
        self.assertNotIn('APIRouter(prefix="/internal/scanner", tags=["scanner"])', self.source)

    def test_auth_module_fails_closed_without_token(self):
        auth = read("service/auth.py")
        self.assertIn("OPENSCA_INTERNAL_TOKEN", auth)
        self.assertIn("HTTP_503_SERVICE_UNAVAILABLE", auth)
        self.assertIn("hmac.compare_digest(x_internal_token, expected)", auth)
        self.assertIn("_internal_token()", auth)

    def test_auth_module_has_no_hardcoded_jwt_default(self):
        auth = read("service/auth.py")
        self.assertNotIn("opensca-dev-secret-change-in-production", auth)
        self.assertIn('or os.environ.get("OPESCA_REQUIRE_AUTH", "true")', auth)


class TestNoFailOpenAuthDependency(unittest.TestCase):
    """V-2：认证开启时不得允许匿名的依赖写法。"""

    def test_service_modules_have_no_get_current_user_dependency(self):
        offenders: list[str] = []
        for path in (PY_PKG / "service").rglob("*.py"):
            if path.name.endswith(".bak"):
                continue
            text = path.read_text(encoding="utf-8")
            if "get_current_user if is_auth_required()" in text:
                offenders.append(str(path.relative_to(PY_PKG)))
        self.assertEqual(offenders, [], f"仍存在认证开启时可匿名的依赖写法: {offenders}")

    def test_registry_and_webhooks_use_require_auth(self):
        for relative in ("service/registry.py", "service/routers/webhooks.py"):
            text = read(relative)
            self.assertIn("require_auth if is_auth_required()", text, relative)
            self.assertNotIn("get_current_user", text, relative)


class TestWebhookFailClosed(unittest.TestCase):
    """V-1：Webhook 必须"未配置密钥即拒绝"。"""

    def setUp(self):
        self.source = read("service/routers/webhooks.py")

    def test_uses_verified_config_selection(self):
        self.assertIn("select_verified_webhook_config", self.source)
        self.assertNotIn("_find_matching_config", self.source)

    def test_handlers_go_through_common_verified_path(self):
        self.assertIn("_handle_webhook(\"gitlab\"", self.source)
        self.assertIn("_handle_webhook(\"github\"", self.source)
        self.assertIn("HTTPException(status_code=401", self.source)

    def test_repo_url_guarded(self):
        self.assertIn("assert_safe_outbound_url(repo_url", self.source)
        handler = read("core/analysis/webhook_handler.py")
        self.assertIn("assert_safe_outbound_url(repo_url", handler)

    def test_secret_not_echoed(self):
        self.assertIn('masked["secret"] = "***"', self.source)

    def test_scan_request_uses_correct_field_name(self):
        self.assertIn("ScanRequest(project_path=clone_dir, formats=formats)", self.source)


class TestScanPathGuardsWired(unittest.TestCase):
    """V-5：工具/输入路径护栏必须接入两个执行入口。"""

    def test_public_scan_api_validates(self):
        text = read("service/fastapi_app.py")
        self.assertIn("validate_scan_request_paths(req)", text)
        self.assertIn("safe_audit_log_path(req.audit_log, req.output_dir)", text)
        self.assertIn("status_code=400, detail=str(exc)", text)

    def test_internal_runtime_validates(self):
        text = read("service/scanner_runtime.py")
        self.assertIn("validate_scan_request_paths(req)", text)
        self.assertIn("safe_audit_log_path(req.audit_log, output_dir)", text)


class TestDeliveryConfigFailClosed(unittest.TestCase):
    """③：交付配置默认值与必填项。"""

    def test_compose_defaults_are_safe(self):
        compose = read_repo("docker-compose.yml")
        self.assertIn("OPENSCA_REQUIRE_AUTH: ${OPENSCA_REQUIRE_AUTH:-true}", compose)
        self.assertIn("OPENSCA_ALLOW_DEFAULT_USERS: ${OPENSCA_ALLOW_DEFAULT_USERS:-false}", compose)
        self.assertIn("OPENSCA_ENABLE_MOCK_DATA: ${OPENSCA_ENABLE_MOCK_DATA:-false}", compose)
        self.assertNotIn("-dev-secret-do-not-use-in-prod", compose)
        self.assertNotIn("OPENSCA_ADMIN_PASSWORD:-admin123", compose)
        self.assertIn("${OPENSCA_JWT_SECRET:?", compose)
        self.assertIn("${OPENSCA_INTERNAL_TOKEN:?", compose)

    def test_compose_api_defaults_are_safe(self):
        compose = read_repo("docker-compose.api.yml")
        self.assertIn("OPENSCA_REQUIRE_AUTH: ${OPENSCA_REQUIRE_AUTH:-true}", compose)
        self.assertIn("OPENSCA_ALLOW_DEFAULT_USERS: ${OPENSCA_ALLOW_DEFAULT_USERS:-false}", compose)

    def test_env_example_is_fail_closed(self):
        example = read_repo(".env.example")
        self.assertIn("OPENSCA_REQUIRE_AUTH=true", example)
        self.assertIn("OPENSCA_ALLOW_DEFAULT_USERS=false", example)
        self.assertIn("OPENSCA_JWT_SECRET=", example)
        self.assertIn("OPENSCA_INTERNAL_TOKEN=", example)

    def test_helm_requires_secrets(self):
        values = read_repo("deploy/helm/opensca-scanner/values.yaml")
        self.assertIn('jwtSecret: ""', values)
        self.assertIn('internalToken: ""', values)
        self.assertIn("requireAuth: true", values)
        self.assertIn("allowDefaultUsers: false", values)
        template = read_repo("deploy/helm/opensca-scanner/templates/deployment.yaml")
        self.assertIn("required \"auth.jwtSecret", template)
        self.assertIn("required \"auth.internalToken", template)


class TestP0P1Batch(unittest.TestCase):
    """④ P0-3 / P1-6 / P1-7 的守卫断言。"""

    def test_java_internal_paths_are_not_public(self):
        config = read_repo("spring-api/src/main/java/com/opensca/api/config/AppConfig.java")
        self.assertNotIn('"/api/internal/**"', config)
        self.assertIn('.excludePathPatterns("/api/auth/login", "/api/health")', config)

    def test_java_interceptor_enforces_internal_token(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertIn('path.startsWith("/api/internal/")', text)
        self.assertIn("X-Internal-Token", text)
        self.assertIn("MessageDigest.isEqual", text)
        self.assertIn("503", text)
        self.assertNotIn('|| path.startsWith("/api/internal/")', text)

    def test_java_error_response_uses_json_serialization(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertIn("objectMapper.writeValueAsString", text)
        self.assertNotIn('\"{\\\"error\\\":\\\"\" + message', text)

    def test_python_callback_sends_internal_token(self):
        text = read("service/routers/scanner.py")
        self.assertIn('headers["X-Internal-Token"] = internal_token', text)
        self.assertIn("headers=headers", text)

    def test_scope_check_is_fail_closed(self):
        text = read("service/fastapi_app.py")
        self.assertIn("缺失即拒绝", text)
        self.assertIn("if not user:\n        return False", text)
        self.assertNotIn("if user_tenant and item_tenant and item_tenant != user_tenant:", text)
        self.assertNotIn("return not (project_ids and write and not item_project)", text)

    def test_cli_script_has_no_runtime_download(self):
        script = read_repo("docker/cli/opensca-cli")
        for forbidden in ("DOWNLOAD_URL", "curl", "tar -xzf", "OPENSCA_VERSION"):
            self.assertNotIn(forbidden, script)
        self.assertIn("OPENSCA_LINUX_CLI_SHA256", script)
        self.assertIn("sha256_file()", script)


class TestTokenNotInUrl(unittest.TestCase):
    """P1-3：令牌不得再经 URL query 传递。"""

    def test_backends_reject_query_token(self):
        java = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertNotIn('getParameter("access_token")', java)
        self.assertNotIn('getParameter("token")', java)
        self.assertNotIn("firstNonBlank", java)
        self.assertNotIn('Query("", alias="access_token")', read("service/auth.py"))

    def test_frontend_does_not_put_token_in_url(self):
        scanned = 0
        for path in (REPO / "web" / "src").rglob("*"):
            if not path.is_file() or path.suffix not in {".js", ".jsx", ".ts", ".tsx"}:
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("access_token", text, f"{path}: 仍存在令牌入 URL")
            self.assertNotIn("?token=", text, f"{path}: 仍存在令牌入 URL")
        self.assertGreater(scanned, 20, "前端源码扫描数量异常")

    def test_frontend_download_uses_auth_header_helper(self):
        client = (REPO / "web" / "src" / "api" / "client.js").read_text(encoding="utf-8")
        self.assertIn("export async function downloadWithAuth", client)
        self.assertIn("Authorization: `Bearer ${token}`", client)


class TestP1TenantScope(unittest.TestCase):
    """P1-1：Java 资源归属（多租户）机制与各资源过滤。"""

    def test_jwt_carries_tenant_and_context_is_wired(self):
        auth = read_repo("spring-api/src/main/java/com/opensca/api/auth/AuthService.java")
        self.assertIn('tokenBuilder.claim("tenantId", tenantId)', auth)
        self.assertIn("Long tenantId", auth)
        interceptor = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertIn("TenantContext.set(user)", interceptor)
        self.assertIn("TenantContext.clear()", interceptor)

    def test_migration_and_rollback_exist(self):
        migration = read_repo("spring-api/src/main/resources/db/migration/V3__add_tenant_scope.sql")
        self.assertIn("ALTER TABLE sys_user", migration)
        self.assertIn("tenant_id", migration)
        rollback = read_repo("spring-api/src/main/resources/db/rollback/V3__add_tenant_scope.rollback.sql")
        self.assertIn("DROP COLUMN tenant_id", rollback)

    def test_scope_is_fail_closed(self):
        scope = read_repo("spring-api/src/main/java/com/opensca/api/security/TenantScope.java")
        self.assertIn("ForbiddenException", scope)
        self.assertIn("user.tenantId() == null", scope)

    def test_every_business_service_filters_by_tenant(self):
        services = {
            "project/ProjectService.java": "WHERE tenant_id = ?",
            "asset/AssetService.java": "a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
            "supplier/SupplierService.java": "s.tenant_id = ?",
            "finding/FindingService.java": "f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
            # 扫描任务已按自身 tenant_id 判定归属（V4 迁移），不再依赖 project 间接推导
            "scan/ScanService.java": "WHERE tenant_id = ?",
            "report/ReportService.java": "p.tenant_id = ?",
            "sbom/SbomService.java": "s.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
            "enterprise/EnterpriseController.java": "WHERE p.tenant_id = ?",
        }
        for relative, needle in services.items():
            text = read_repo(f"spring-api/src/main/java/com/opensca/api/{relative}")
            self.assertIn(needle, text, f"{relative} 缺少租户过滤")

    def test_scan_callback_path_is_not_tenant_scoped(self):
        # 内部回调没有登录用户，必须保持可用（不得加 requireTenantId）
        findings = read_repo("spring-api/src/main/java/com/opensca/api/finding/FindingService.java")
        ingest = findings.split("public void ingestFindings")[1].split("private String stringOr")[0]
        self.assertNotIn("requireTenantId", ingest)

    def test_audit_actor_uses_current_user(self):
        audit = read_repo("spring-api/src/main/java/com/opensca/api/audit/AuditService.java")
        self.assertIn("resolveActor", audit)
        self.assertIn("TenantContext.get()", audit)


class TestP2P3Batch(unittest.TestCase):
    """P2/P3 批：报告离线化、端口暴露、CORS/CSP、前端会话校验、依赖单一来源、死代码。"""

    def test_report_templates_have_no_external_cdn(self):
        for relative in ("templates/report.html", "templates/evaluation/index.html"):
            text = (PY_PKG / relative).read_text(encoding="utf-8")
            self.assertNotIn("cdn.jsdelivr.net", text, relative)
            self.assertNotIn("fonts.googleapis.com", text, relative)
            self.assertIn("assets/echarts.min.js", text, relative)

    def test_echarts_is_vendored_and_assets_copied(self):
        self.assertTrue((PY_PKG / "templates" / "assets" / "echarts.min.js").is_file())
        renderer = read("core/report/html_renderer.py")
        self.assertIn("_copy_assets", renderer)
        self.assertIn("shutil.copytree", renderer)

    def test_infra_ports_bound_to_loopback(self):
        compose = read_repo("docker-compose.yml")
        for port in ("3307:3306", "6379:6379", "9000:9000", "9001:9001", "8000:8000", "8080:8080"):
            self.assertNotIn(f'"{port}"', compose, f"{port} 未绑定回环地址")
            self.assertIn(f'"127.0.0.1:{port}"', compose)

    def test_nginx_has_no_wildcard_cors_and_has_csp(self):
        nginx = read_repo("nginx.conf")
        self.assertNotIn('Access-Control-Allow-Origin "*"', nginx)
        self.assertIn("Content-Security-Policy", nginx)
        self.assertIn("frame-ancestors 'none'", nginx)

    def test_java_cors_is_opt_in(self):
        config = read_repo("spring-api/src/main/java/com/opensca/api/config/AppConfig.java")
        self.assertNotIn('.allowedOriginPatterns("*")', config)
        self.assertIn("opensca.web.allowed-origins", config)
        yml = read_repo("spring-api/src/main/resources/application.yml")
        self.assertIn("allowed-origins: ${OPENSCA_ALLOWED_ORIGINS:}", yml)

    def test_frontend_verifies_session_server_side(self):
        app = (REPO / "web" / "src" / "App.jsx").read_text(encoding="utf-8")
        self.assertIn("verifySession", app)
        self.assertNotIn("useState(() => !!localStorage.getItem('token'))", app)
        client = (REPO / "web" / "src" / "api" / "client.js").read_text(encoding="utf-8")
        self.assertIn("export async function verifySession", client)

    def test_python_dependencies_have_single_source(self):
        dockerfile = read_repo("Dockerfile")
        self.assertNotIn("pip install --no-cache-dir \\\n    fastapi", dockerfile)
        self.assertIn('[postgres]"', dockerfile)
        self.assertIn("PIP_CONSTRAINTS", dockerfile)

    def test_dead_code_removed(self):
        self.assertFalse((PY_PKG / "service" / "fastapi_app.py.bak").exists())
        self.assertFalse((REPO / "_migrate_routes.py").exists())

    def test_reports_use_safe_filename(self):
        renderer = read("core/report/docx_renderer.py")
        self.assertIn("_safe_filename", renderer)
        self.assertNotIn('.replace("/", "_").replace("\\\\", "_")', renderer)

    def test_model_loading_is_integrity_checked(self):
        detector = read("core/nlp/false_positive_detector.py")
        self.assertNotIn("pickle", detector.replace("``pickle.load``", ""))
        self.assertIn("joblib.dump", detector)
        self.assertIn("_sha256_file", detector)


class TestJavaHardening(unittest.TestCase):
    """③：Java 侧去掉默认密钥/口令与补齐逻辑。"""

    def test_auth_service_rejects_missing_secret(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/auth/AuthService.java")
        self.assertNotIn("change_this_to_a_long_secret!", text)
        self.assertIn("IllegalStateException", text)
        self.assertIn("secret.isBlank()", text)

    def test_data_initializer_rejects_default_password(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/bootstrap/DataInitializer.java")
        self.assertIn('"admin123".equals(admin.getPassword())', text)
        self.assertIn("IllegalStateException", text)

    def test_scanner_client_sends_internal_token(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/scanner/ScannerClient.java")
        # 结构性断言：出站调用有几处，带内部凭据的 header 就必须有几处。
        # 原先写死 == 3；后来新增出站调用（supplyChainGraph / cancelTask）时忘了同步，
        # 于是测试变红 —— 它断言的是"过期的数字"，而不是"每个出站调用都带凭据"这个真正要守的性质。
        outbound = len(re.findall(r"restClient\s*\.?\s*(?:get|post|put|delete)\s*\(", text))
        headers = text.count('header("X-Internal-Token", internalToken())')
        self.assertGreater(outbound, 0, "至少应有一处出站调用")
        self.assertEqual(headers, outbound, "每个出站调用都必须带内部凭据")
        self.assertIn("private String internalToken()", text)
        self.assertIn("IllegalStateException", text)
    def test_application_yml_has_no_plaintext_defaults(self):
        text = read_repo("spring-api/src/main/resources/application.yml")
        self.assertNotIn("admin123", text)
        self.assertNotIn("change_this_to_a_long_secret_key_for_jwt!", text)
        self.assertNotIn("opensca_mysql_2026", text)
        self.assertNotIn("opensca_minio_2026", text)
        self.assertIn("internal-token: ${OPENSCA_INTERNAL_TOKEN:}", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
